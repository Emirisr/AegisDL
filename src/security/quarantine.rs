use crate::security::filename_guard::resolve_unique_safe_path;
use crate::security::SecurityError;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Isolated per-job quarantine directory inside `<output_dir>/.aegisdl_quarantine/<uuid>`.
/// Implements RAII `Drop` so ALL untrusted intermediate/malicious files are AUTOMATICALLY wiped
/// even on error, panic, or user cancellation!
#[derive(Debug)]
pub struct QuarantineJob {
    root: PathBuf,
    raw_dir: PathBuf,
    clean_dir: PathBuf,
}

impl QuarantineJob {
    pub fn create(base_output_dir: &Path) -> Result<Self, SecurityError> {
        fs::create_dir_all(base_output_dir)?;
        assert_not_symlink_or_reparse(base_output_dir)?;

        let quarantine_parent = base_output_dir.join(".aegisdl_quarantine");
        fs::create_dir_all(&quarantine_parent)?;
        assert_not_symlink_or_reparse(&quarantine_parent)?;

        let job_id = Uuid::new_v4().to_string();
        let root = quarantine_parent.join(job_id);
        let raw_dir = root.join("raw");
        let clean_dir = root.join("clean");

        fs::create_dir_all(&raw_dir)?;
        fs::create_dir_all(&clean_dir)?;

        Ok(Self {
            root,
            raw_dir,
            clean_dir,
        })
    }

    pub fn raw_dir(&self) -> &Path {
        &self.raw_dir
    }

    pub fn clean_dir(&self) -> &Path {
        &self.clean_dir
    }

    /// Recursively collects all regular files inside `raw_dir`, strictly refusing symlinks,
    /// Windows junctions/reparse points, and enforcing the configured maximum byte size.
    pub fn collect_raw_files(&self, max_file_bytes: u64) -> Result<Vec<PathBuf>, SecurityError> {
        let mut out = Vec::new();
        collect_regular_files_safe(&self.raw_dir, max_file_bytes, &mut out)?;
        out.sort();
        Ok(out)
    }

    /// Atomically releases a fully verified & Defender-scanned file from `clean_dir`
    /// into the final user `output_dir` under a collision-free sanitized filename.
    pub fn release_clean_file(
        &self,
        clean_file: &Path,
        output_dir: &Path,
        safe_filename: &str,
    ) -> Result<PathBuf, SecurityError> {
        // Ensure clean_file actually lives inside this quarantine job
        let canonical_clean = fs::canonicalize(clean_file)?;
        let canonical_root = fs::canonicalize(&self.root)?;
        if !canonical_clean.starts_with(&canonical_root) {
            return Err(SecurityError::QuarantineViolation(
                "Attempted to release a file outside the active quarantine sandbox".into(),
            ));
        }

        assert_not_symlink_or_reparse(clean_file)?;
        fs::create_dir_all(output_dir)?;
        assert_not_symlink_or_reparse(output_dir)?;

        let dest = resolve_unique_safe_path(output_dir, safe_filename)?;
        // Prefer atomic rename (same volume); fallback to copy+delete across drives
        if fs::rename(&canonical_clean, &dest).is_err() {
            fs::copy(&canonical_clean, &dest)?;
            let _ = fs::remove_file(&canonical_clean);
        }

        // Write standard Windows Mark-of-the-Web (ZoneId=3) ADS (<0.1ms, zero speed cost, extra OS SmartScreen layer)
        write_mark_of_the_web(&dest);

        Ok(dest)
    }
}

#[cfg(windows)]
fn write_mark_of_the_web(path: &Path) {
    let mut ads = path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    let _ = fs::write(ads, "[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(not(windows))]
fn write_mark_of_the_web(_path: &Path) {}

impl Drop for QuarantineJob {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        // Clean up empty parent `.aegisdl_quarantine` folder if no other active jobs remain
        if let Some(parent) = self.root.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

/// Sweeps any orphaned `.aegisdl_quarantine` directory left behind if the app was force-closed mid-job.
pub fn cleanup_stale_quarantine(base_output_dir: &Path) {
    let q_dir = base_output_dir.join(".aegisdl_quarantine");
    if q_dir.is_dir() && assert_not_symlink_or_reparse(&q_dir).is_ok() {
        let _ = fs::remove_dir_all(&q_dir);
    }
}

pub fn assert_not_symlink_or_reparse(path: &Path) -> Result<(), SecurityError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(SecurityError::QuarantineViolation(format!(
            "Symlink blocked for security: {}",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(SecurityError::QuarantineViolation(format!(
                "Windows reparse point / junction blocked: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn collect_regular_files_safe(
    dir: &Path,
    max_file_bytes: u64,
    out: &mut Vec<PathBuf>,
) -> Result<(), SecurityError> {
    assert_not_symlink_or_reparse(dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        assert_not_symlink_or_reparse(&path)?;
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_regular_files_safe(&path, max_file_bytes, out)?;
        } else if meta.is_file() {
            if meta.len() > max_file_bytes {
                return Err(SecurityError::QuarantineViolation(format!(
                    "File '{}' ({:.1} MB) exceeds safety size cap ({:.1} MB)",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    meta.len() as f64 / (1024.0 * 1024.0),
                    max_file_bytes as f64 / (1024.0 * 1024.0),
                )));
            }
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_drops_and_wipes_unreleased_files() {
        let tmp = std::env::temp_dir().join(format!("aegisdl_qtest_{}", Uuid::new_v4()));
        let raw_file;
        {
            let job = QuarantineJob::create(&tmp).unwrap();
            raw_file = job.raw_dir().join("evil.bin");
            fs::write(&raw_file, b"payload").unwrap();
            assert!(raw_file.exists());
        }
        assert!(!raw_file.exists(), "Quarantine Drop MUST auto-wipe all temporary files!");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn quarantine_enforces_byte_cap() {
        let tmp = std::env::temp_dir().join(format!("aegisdl_qcap_{}", Uuid::new_v4()));
        let job = QuarantineJob::create(&tmp).unwrap();
        let raw_file = job.raw_dir().join("huge.mp4");
        fs::write(&raw_file, vec![0u8; 2048]).unwrap();
        assert!(job.collect_raw_files(1024).is_err());
        assert_eq!(job.collect_raw_files(4096).unwrap().len(), 1);
        drop(job);
        let _ = fs::remove_dir_all(&tmp);
    }
}
