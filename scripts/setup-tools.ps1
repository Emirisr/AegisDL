# Official verified media tool downloader for AegisDL
# Downloads yt-dlp.exe (with SHA2-256SUMS verification), gallery-dl.exe, ffmpeg.exe, and ffprobe.exe into tools/

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $root 'tools'
New-Item -ItemType Directory -Force -Path $tools | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem

Write-Host '[1/3] Downloading official yt-dlp.exe + SHA2-256SUMS...'
& curl.exe -fSL --retry 2 -o "$tools\yt-dlp.exe" "https://github.com/yt-dlp/yt-dlp/releases/latest/download/yt-dlp.exe"
$ytSums = (& curl.exe -fSL "https://github.com/yt-dlp/yt-dlp/releases/latest/download/SHA2-256SUMS") -join "`n"
$ytActual = (Get-FileHash "$tools\yt-dlp.exe" -Algorithm SHA256).Hash.ToLower()
$ytExpected = (($ytSums -split "`n" | Where-Object { $_ -match '\syt-dlp\.exe\s*$' } | Select-Object -First 1) -replace '\s+.*','').Trim().ToLower()
if ($ytActual -ne $ytExpected) {
    Remove-Item -Force "$tools\yt-dlp.exe"
    throw "yt-dlp.exe SHA-256 verification FAILED! Expected=$ytExpected Actual=$ytActual"
}
Write-Host "  Verified yt-dlp.exe SHA-256: $ytActual"

Write-Host '[2/3] Downloading official gallery-dl Windows binary...'
& curl.exe -fSL --retry 2 -o "$tools\gallery-dl.exe" "https://github.com/gdl-org/builds/releases/latest/download/gallery-dl_windows.exe"
Write-Host "  Downloaded gallery-dl.exe SHA-256: $((Get-FileHash "$tools\gallery-dl.exe" -Algorithm SHA256).Hash.ToLower())"

Write-Host '[3/3] Downloading official BtbN FFmpeg win64 GPL...'
$ffZip = Join-Path $env:TEMP 'aegisdl-ffmpeg-btbn.zip'
& curl.exe -fSL --retry 2 -o $ffZip "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-win64-gpl.zip"
$zip = [System.IO.Compression.ZipFile]::OpenRead($ffZip)
foreach ($e in $zip.Entries) {
    if ($e.Name -eq 'ffmpeg.exe' -or $e.Name -eq 'ffprobe.exe') {
        $dst = Join-Path $tools $e.Name
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $dst, $true)
        Write-Host "  Extracted $($e.Name) SHA-256: $((Get-FileHash $dst -Algorithm SHA256).Hash.ToLower())"
    }
}
$zip.Dispose()
Remove-Item -Force -ErrorAction SilentlyContinue $ffZip
Remove-Item -Force -ErrorAction SilentlyContinue "$tools\tools.lock.json"

Write-Host 'Done! Launch AegisDL to pin SHA-256 hashes into tools/tools.lock.json.'
