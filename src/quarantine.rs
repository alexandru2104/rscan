use std::fs;
use std::path::{Path, PathBuf};

fn unique_dest_path(quarantine_dir: &Path, file_name: &str) -> PathBuf {
    let candidate = quarantine_dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }

    let path = Path::new(file_name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|s| s.to_str());

    let mut idx = 1;
    loop {
        let name = match ext {
            Some(e) => format!("{}_{}.{}", stem, idx, e),
            None => format!("{}_{}", stem, idx),
        };
        let next = quarantine_dir.join(name);
        if !next.exists() {
            return next;
        }
        idx += 1;
    }
}

pub fn move_to_quarantine(src_path: &Path, quarantine_folder: &str) -> std::io::Result<PathBuf> {
    let q_dir = Path::new(quarantine_folder);
    fs::create_dir_all(q_dir)?;

    let file_name = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("suspect");

    let dest = unique_dest_path(q_dir, file_name);

    if fs::rename(src_path, &dest).is_ok() {
        return Ok(dest);
    }

    fs::copy(src_path, &dest)?;
    fs::remove_file(src_path)?;
    Ok(dest)
}
