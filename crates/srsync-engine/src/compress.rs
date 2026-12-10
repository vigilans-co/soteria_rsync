/// Built-in suffixes whose contents are already compressed (§8.5).
const INCOMPRESSIBLE: &[&str] = &[
    "7z", "avi", "br", "bz2", "deb", "dmg", "flac", "gif", "gz", "heic", "heif", "iso", "jpeg",
    "jpg", "lz4", "lzma", "m4a", "m4v", "mkv", "mov", "mp3", "mp4", "ogg", "opus", "pdf", "png",
    "rar", "rpm", "tbz2", "tgz", "txz", "webm", "webp", "wmv", "woff2", "xz", "zip", "zst",
];

pub fn should_compress_name(name: &[u8], extra_skip: &[String]) -> bool {
    let Some(dot) = name.iter().rposition(|&b| b == b'.') else {
        return true;
    };
    let ext = &name[dot + 1..];
    if ext.is_empty() {
        return true;
    }
    let Ok(ext_str) = std::str::from_utf8(ext) else {
        return true;
    };
    let lower = ext_str.to_ascii_lowercase();
    if INCOMPRESSIBLE.contains(&lower.as_str()) {
        return false;
    }
    !extra_skip
        .iter()
        .any(|s| s.trim_start_matches('.').eq_ignore_ascii_case(&lower))
}
