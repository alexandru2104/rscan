use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];

    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }

    let result = hasher.finalize();
    let hex: String = result.iter().map(|b| format!("{:02x}", b)).collect();
    Ok(hex)
}

pub fn run_scan(folder: &str, bad_hashes: &HashSet<String>) -> (usize, usize) {
    let mut scanned = 0;
    let mut detected = 0;

    for entry in WalkDir::new(folder) {
        let e = match entry {
            Ok(e) => e,
            Err(err) => {
                eprintln!("avertisment: {}", err);
                continue;
            }
        };

        if !e.file_type().is_file() {
            continue;
        }

        match hash_file(e.path()) {
            Ok(h) => {
                scanned += 1;
                if bad_hashes.contains(&h) {
                    detected += 1;
                    println!("[DETECTAT] {}", e.path().display());
                } else {
                    println!("ok         {}", e.path().display());
                }
            }
            Err(err) => {
                eprintln!("avertisment: nu pot citi {}: {}", e.path().display(), err);
            }
        }
    }

    (scanned, detected)
}
