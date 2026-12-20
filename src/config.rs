use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DownloadMode {
    AutoBest,
    VideoMp4,
    AudioMp3,
    AudioFlac,
    ImageOriginal,
    Gif,
}

impl DownloadMode {
    pub fn label(self) -> &'static str {
        match self {
            DownloadMode::AutoBest => "Auto (Best Quality)",
            DownloadMode::VideoMp4 => "Video (MP4)",
            DownloadMode::AudioMp3 => "Audio (MP3 320k)",
            DownloadMode::AudioFlac => "Audio (FLAC Lossless)",
            DownloadMode::ImageOriginal => "Images / Gallery",
            DownloadMode::Gif => "Animated GIF",
        }
    }

    pub const ALL: [DownloadMode; 6] = [
        DownloadMode::AutoBest,
        DownloadMode::VideoMp4,
        DownloadMode::AudioMp3,
        DownloadMode::AudioFlac,
        DownloadMode::ImageOriginal,
        DownloadMode::Gif,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VideoQuality {
    Best,
    Uhd4k,
    Qhd1440,
    Fhd1080,
    Hd720,
    Sd480,
}

impl VideoQuality {
    pub fn label(self) -> &'static str {
        match self {
            VideoQuality::Best => "Max Available (4K/8K)",
            VideoQuality::Uhd4k => "2160p (4K)",
            VideoQuality::Qhd1440 => "1440p",
            VideoQuality::Fhd1080 => "1080p",
            VideoQuality::Hd720 => "720p",
            VideoQuality::Sd480 => "480p",
        }
    }

    pub fn max_height(self) -> Option<u32> {
        match self {
            VideoQuality::Best => None,
            VideoQuality::Uhd4k => Some(2160),
            VideoQuality::Qhd1440 => Some(1440),
            VideoQuality::Fhd1080 => Some(1080),
            VideoQuality::Hd720 => Some(720),
            VideoQuality::Sd480 => Some(480),
        }
    }

    pub const ALL: [VideoQuality; 6] = [
        VideoQuality::Best,
        VideoQuality::Uhd4k,
        VideoQuality::Qhd1440,
        VideoQuality::Fhd1080,
        VideoQuality::Hd720,
        VideoQuality::Sd480,
    ];
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub output_dir: PathBuf,
    pub max_file_size_mb: u64,
    pub max_gallery_items: usize,
    pub enable_defender_scan: bool,
    pub enable_ffmpeg_sanitize: bool,
    pub enable_image_reencode: bool,
    pub verify_tool_hashes: bool,
    pub default_mode: DownloadMode,
    pub default_quality: VideoQuality,
}

impl Default for AppConfig {
    fn default() -> Self {
        let output_dir = directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(|p| p.join("AegisDL")))
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public\Downloads\AegisDL"));
        Self {
            output_dir,
            max_file_size_mb: 8192, // Up to 8 GB (handles 2-hour 4K films safely while capping zip/stream bombs)
            max_gallery_items: 100,
            enable_defender_scan: true,
            enable_ffmpeg_sanitize: true,
            enable_image_reencode: true,
            verify_tool_hashes: true,
            default_mode: DownloadMode::AutoBest,
            default_quality: VideoQuality::Best,
        }
    }
}

impl AppConfig {
    pub fn config_path() -> PathBuf {
        directories::ProjectDirs::from("com", "emirisr", "AegisDL")
            .map(|d| d.config_dir().join("config.json"))
            .unwrap_or_else(|| PathBuf::from("aegisdl_config.json"))
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(cfg) = serde_json::from_str::<AppConfig>(&raw)
        {
            return cfg;
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(path, json);
        }
    }
}
