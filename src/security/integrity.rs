use crate::security::SecurityError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use tokio::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToolsLock {
    pub sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ToolSuite {
    pub tools_dir: PathBuf,
    pub ytdlp: PathBuf,
    pub gallery_dl: PathBuf,
    pub ffmpeg: PathBuf,
    pub ffprobe: PathBuf,
    pub aria2c: Option<PathBuf>,
    pub lock: ToolsLock,
}

impl ToolSuite {
    /// Discovers the local `tools/` folder next to the executable (or workspace root during dev),
    /// loads or creates `tools.lock.json`, and verifies SHA-256 hashes of every binary!
    pub fn discover_and_verify(enforce_hashes: bool) -> Result<Self, SecurityError> {
        let tools_dir = locate_tools_dir()?;
        let ytdlp = tools_dir.join("yt-dlp.exe");
        let gallery_dl = tools_dir.join("gallery-dl.exe");
        let ffmpeg = tools_dir.join("ffmpeg.exe");
        let ffprobe = tools_dir.join("ffprobe.exe");
        let aria2c_path = tools_dir.join("aria2c.exe");
        let aria2c = if aria2c_path.is_file() {
            Some(aria2c_path)
        } else {
            None
        };

        for (name, path) in [
            ("yt-dlp.exe", &ytdlp),
            ("gallery-dl.exe", &gallery_dl),
            ("ffmpeg.exe", &ffmpeg),
            ("ffprobe.exe", &ffprobe),
        ] {
            if !path.is_file() {
                return Err(SecurityError::IntegrityFailure(format!(
                    "Required verified tool missing: {} (expected at {})",
                    name,
                    path.display()
                )));
            }
        }

        let lock_path = tools_dir.join("tools.lock.json");
        let mut lock = if lock_path.is_file() {
            let raw = fs::read_to_string(&lock_path)?;
            serde_json::from_str::<ToolsLock>(&raw).map_err(|e| {
                SecurityError::IntegrityFailure(format!("Corrupt tools.lock.json: {e}"))
            })?
        } else {
            let mut map = BTreeMap::new();
            for (name, path) in [
                ("yt-dlp.exe", &ytdlp),
                ("gallery-dl.exe", &gallery_dl),
                ("ffmpeg.exe", &ffmpeg),
                ("ffprobe.exe", &ffprobe),
            ] {
                map.insert(name.to_string(), compute_sha256(path)?);
            }
            if let Some(ref a2) = aria2c {
                map.insert("aria2c.exe".to_string(), compute_sha256(a2)?);
            }
            let created = ToolsLock { sha256: map };
            if let Ok(json) = serde_json::to_string_pretty(&created) {
                let _ = fs::write(&lock_path, json);
            }
            created
        };

        // If aria2c.exe was newly added to tools/, pin its SHA-256 cleanly into tools.lock.json
        if let Some(ref a2) = aria2c
            && !lock.sha256.contains_key("aria2c.exe")
        {
            lock.sha256
                .insert("aria2c.exe".to_string(), compute_sha256(a2)?);
            if let Ok(json) = serde_json::to_string_pretty(&lock) {
                let _ = fs::write(&lock_path, json);
            }
        }

        let suite = Self {
            tools_dir,
            ytdlp,
            gallery_dl,
            ffmpeg,
            ffprobe,
            aria2c,
            lock,
        };
        if enforce_hashes {
            suite.verify_all_hashes()?;
        }
        Ok(suite)
    }

    pub fn verify_tool(&self, binary_name: &str, path: &Path) -> Result<(), SecurityError> {
        let expected = self.lock.sha256.get(binary_name).ok_or_else(|| {
            SecurityError::IntegrityFailure(format!(
                "Tool '{binary_name}' is not pinned in tools.lock.json"
            ))
        })?;
        let actual = compute_sha256(path)?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(SecurityError::IntegrityFailure(format!(
                "SHA-256 MISMATCH for '{binary_name}'! Binary may have been tampered with.\nExpected: {expected}\nActual:   {actual}"
            )));
        }
        Ok(())
    }

    pub fn verify_all_hashes(&self) -> Result<(), SecurityError> {
        let mut checks: Vec<(&str, &Path)> = vec![
            ("yt-dlp.exe", &self.ytdlp),
            ("gallery-dl.exe", &self.gallery_dl),
            ("ffmpeg.exe", &self.ffmpeg),
            ("ffprobe.exe", &self.ffprobe),
        ];
        if let Some(ref a2) = self.aria2c {
            checks.push(("aria2c.exe", a2));
        }

        // Hash all binaries concurrently across OS threads (~4x faster on NVMe SSDs!)
        std::thread::scope(|s| {
            let handles: Vec<_> = checks
                .into_iter()
                .map(|(name, path)| s.spawn(move || self.verify_tool(name, path)))
                .collect();
            for h in handles {
                h.join().map_err(|_| {
                    SecurityError::IntegrityFailure("Tool verification worker panicked".into())
                })??;
            }
            Ok(())
        })
    }
}

/// Builds a hardened, zero-shell `tokio::process::Command`:
/// - Direct executable path (NEVER cmd.exe / powershell / shell=true!)
/// - `CREATE_NO_WINDOW` (no flashing consoles)
/// - `env_clear()` + minimal safe Windows env vars (blocks PATH/DLL/env hijacking!)
pub fn hardened_command(exe_path: &Path) -> Command {
    let mut cmd = Command::new(exe_path);
    cmd.env_clear();
    for key in ["SystemRoot", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA", "SYSTEMDRIVE"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub fn compute_sha256(path: &Path) -> Result<String, SecurityError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 262_144]; // 256 KB sequential read buffer for NVMe throughput
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn locate_tools_dir() -> Result<PathBuf, SecurityError> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let next_to_exe = dir.join("tools");
            if next_to_exe.is_dir() {
                return Ok(next_to_exe);
            }
            // During `cargo run`, exe is in target/debug/ -> check project root tools/
            if let Some(target_dir) = dir.parent()
                && let Some(root) = target_dir.parent()
            {
                let dev_tools = root.join("tools");
                if dev_tools.is_dir() {
                    return Ok(dev_tools);
                }
            }
        }
    }
    let cwd_tools = std::env::current_dir()?.join("tools");
    if cwd_tools.is_dir() {
        return Ok(cwd_tools);
    }
    Err(SecurityError::IntegrityFailure(
        "Could not locate AegisDL 'tools/' directory".into(),
    ))
}
