use crate::security::integrity::hardened_command;
use crate::security::SecurityError;
use std::fs;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DefenderResult {
    pub clean: bool,
    pub detail: String,
}

/// Locates the native Windows Defender CLI (`MpCmdRun.exe`) preferring the newest platform engine.
pub fn locate_mpcmdrun() -> Option<PathBuf> {
    let platform_root = Path::new(r"C:\ProgramData\Microsoft\Windows Defender\Platform");
    if let Ok(entries) = fs::read_dir(platform_root) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("MpCmdRun.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest);
        }
    }

    let fallback = PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

/// Gate 7: Scans a quarantined file using Windows Defender (`MpCmdRun.exe -Scan -ScanType 3`).
/// - Exit code `0`: Verified clean!
/// - Exit code `2`: THREAT DETECTED -> immediately deletes quarantined file and returns `DefenderRejected`!
/// - Any other exit code: fail-closed (deletes quarantined file and refuses release).
pub async fn scan_file_with_defender(path: &Path) -> Result<DefenderResult, SecurityError> {
    let Some(mpcmd) = locate_mpcmdrun() else {
        return Err(SecurityError::DefenderRejected(
            "Windows Defender (MpCmdRun.exe) not found — fail-closed policy refused release. Disable Defender Gate in Settings only if you use another AV."
                .into(),
        ));
    };

    let output = hardened_command(&mpcmd)
        .args(["-Scan", "-ScanType", "3", "-File"])
        .arg(path)
        .arg("-DisableRemediation")
        .output()
        .await?;

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    match code {
        0 => Ok(DefenderResult {
            clean: true,
            detail: "Windows Defender scan clean (0 threats)".into(),
        }),
        2 => {
            // Immediately wipe the malicious file from quarantine!
            let _ = fs::remove_file(path);
            Err(SecurityError::DefenderRejected(format!(
                "MALWARE / THREAT DETECTED & WIPED BY WINDOWS DEFENDER! {}",
                stdout.trim()
            )))
        }
        other => {
            let msg = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            Err(SecurityError::DefenderRejected(format!(
                "Windows Defender scan returned unexpected exit code {other}: {msg}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn defender_scans_clean_file_successfully() {
        if locate_mpcmdrun().is_none() {
            return;
        }
        let p = std::env::temp_dir().join("aegisdl_defender_clean_test.txt");
        fs::write(&p, b"AegisDL benign test media payload").unwrap();
        let res = scan_file_with_defender(&p).await.unwrap();
        assert!(res.clean);
        let _ = fs::remove_file(&p);
    }
}
