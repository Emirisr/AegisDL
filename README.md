# AegisDL

**AegisDL** is a zero-trust, ultra-low-memory, pure-Rust Windows desktop universal media downloader built with `eframe`/`egui` and a hardened 3-tier extraction engine.

Download videos, audio, photos, GIFs, and multi-item galleries from virtually any public platform or webpage — while enforcing **7 automated security gates** so executables, trojans, scripts, polyglot files, SSRF redirects, and spoofed extensions can never reach your Downloads folder.

---

## 7-Gate Zero-Trust Security Architecture

Every single downloaded file passes through all 7 gates before atomic release:

1. **Gate 1 — Strict URL Syntax & Live DNS SSRF Guard**
   - Allows strictly `http://` and `https://` schemes. Rejects `file://`, `javascript:`, `data:`, embedded credentials, control/BiDi characters, and leading `-` argument injection payloads.
   - Performs live DNS resolution on the initial URL **and every single HTTP redirect hop**, blocking loopback (`127.0.0.0/8`, `::1`), private LAN (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), cloud metadata (`169.254.169.254`), ULA (`fc00::/7`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
2. **Gate 2 — Strict Media Extension Allowlist & Filename Scrubber**
   - Strips Unicode BiDi/RLO spoofing characters (`U+202E`), path traversal (`..`, `/`, `\`), NTFS Alternate Data Streams (`:`), double-extension tricks (`video.exe.mp4`), and Windows reserved device names (`CON`, `NUL`, `COM1`, etc.).
   - Enforces a strict media-only extension allowlist (`.mp4`, `.mkv`, `.webm`, `.mov`, `.m4v`, `.mp3`, `.m4a`, `.flac`, `.wav`, `.ogg`, `.opus`, `.aac`, `.jpg`, `.jpeg`, `.png`, `.webp`, `.avif`, `.bmp`, `.gif`). Executables, scripts, archives, `.lnk`, `.svg`, and `.html` are permanently banned.
3. **Gate 3 — Binary Magic-Byte & Polyglot Tail Verification**
   - Inspects raw file headers and rejects Windows PE (`MZ`), Linux ELF, Mach-O, ZIP/JAR/APK, RAR, 7z, GZIP, `.LNK`, OLE/MSI, PDF, shebangs, and HTML/SVG/script payloads regardless of file extension.
   - Scans image tails for embedded ZIP/PE/script polyglot payloads appended after image end markers.
4. **Gate 4 — SHA-256 Binary Integrity Lock & Zero-Shell Execution**
   - Pins and verifies SHA-256 hashes of `yt-dlp.exe`, `gallery-dl.exe`, `ffmpeg.exe`, and `ffprobe.exe` in `tools/tools.lock.json` before execution.
   - Spawns tools directly via `Command::new(exact_path)` with `CREATE_NO_WINDOW`, `env_clear()`, `--no-config`, `--no-exec`, `--no-netrc`, and `--` argument terminators — never through `cmd.exe` or PowerShell.
5. **Gate 5 — Isolated Per-Job UUID Quarantine Sandbox**
   - Downloads exclusively into `<output_dir>/.aegisdl_quarantine/<uuid>/raw/`.
   - Refuses symlinks and Windows reparse points/junctions, enforces configurable file size caps, and automatically wipes the entire sandbox via RAII `Drop` on completion, error, or cancellation.
6. **Gate 6 — Active Sanitization (`ffprobe` + FFmpeg Clean Remux + Raw Pixel Re-encode)**
   - **Video & Audio:** Validates stream structure with `ffprobe`, then remuxes or transcodes via `ffmpeg` using `-dn -sn -map_metadata -1` to strip all metadata, attachments, scripts, and data streams.
   - **Static Images (`jpg`, `png`, `webp`, `bmp`):** Decodes to raw RGB/RGBA pixels in pure Rust and re-encodes from scratch — mathematically destroying EXIF/ICC exploits and appended polyglots.
7. **Gate 7 — Native Windows Defender Real-Time Scan**
   - Scans every sanitized file inside quarantine using `MpCmdRun.exe -Scan -ScanType 3 -DisableRemediation` before atomic release into your output folder. Any threat detection (exit code `2`) immediately deletes the file and aborts the job.

---

## 3-Tier Universal Media Extraction

- **Tier 1 (`yt-dlp`):** Supports 1,000+ video & audio platforms (YouTube, Reddit, X, Vimeo, Twitch clips, HLS/DASH `.m3u8`/`.mpd` streams, up to 4K/8K).
- **Streaming Playlist Engine:** Handles full music playlists and 200+ episode series playlists (no 100-item cap) one item at a time into a numbered playlist subfolder, with automatic resume (skips already-downloaded tracks) and per-item fault tolerance so a single unavailable video never aborts the rest of the playlist.
- **Tier 2 (`gallery-dl`):** Handles multi-photo posts, carousels, image boards, Reddit/X galleries, and GIF albums.
- **Tier 3 (Zero-JS Web Sniffer + Hardened Direct HTTP):** Safely inspects static HTML (`<video>`, `<audio>`, `<source>`, OpenGraph/Twitter tags, `srcset`, JSON-LD, inline `.m3u8`/`.mp4` URLs) on any public website (municipal portals, news sites, blogs, embedded players) without executing JavaScript, ads, or popups.

> **Policy Note:** AegisDL strictly respects DRM and anti-bot/CAPTCHA gates. It detects and reports them cleanly without attempting to bypass them.

---

## Building from Source (Windows)

### Prerequisites
- Rust toolchain (`stable-x86_64-pc-windows-msvc`)
- Verified binaries placed in `tools/`: `yt-dlp.exe`, `gallery-dl.exe`, `ffmpeg.exe`, `ffprobe.exe` (automated via `.\scripts\setup-tools.ps1`)

### Commands
```powershell
# Fetch official verified media binaries into tools/
powershell -ExecutionPolicy Bypass -File .\scripts\setup-tools.ps1

# Run security & unit test suite
cargo test

# Build optimized native Windows release binary (~25-35 MB RAM footprint)
cargo build --release
```

Run `target\release\aegisdl.exe` (keep the `tools/` folder next to the executable or project root).

---

## License

All Rights Reserved. Proprietary software by Emirisr.
