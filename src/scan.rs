use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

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

fn has_eicar(path: &Path) -> std::io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 8192];
    let overlap_len = EICAR.len().saturating_sub(1);
    let mut tail: Vec<u8> = Vec::new();

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }

        let mut chunk = Vec::with_capacity(tail.len() + n);
        chunk.extend_from_slice(&tail);
        chunk.extend_from_slice(&buf[..n]);

        if chunk.windows(EICAR.len()).any(|w| w == EICAR) {
            return Ok(true);
        }

        if chunk.len() >= overlap_len {
            tail = chunk[chunk.len() - overlap_len..].to_vec();
        } else {
            tail = chunk;
        }
    }

    Ok(false)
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

        let path = e.path();
        match has_eicar(path) {
            Ok(true) => {
                scanned += 1;
                detected += 1;
                println!("[DETECTAT - EICAR] {}", path.display());
                continue;
            }
            Ok(false) => {}
            Err(err) => {
                eprintln!("avertisment: nu pot citi {}: {}", path.display(), err);
                continue;
            }
        }

        match hash_file(path) {
            Ok(h) => {
                scanned += 1;
                if bad_hashes.contains(&h) {
                    detected += 1;
                    println!("[DETECTAT - HASH]  {}", path.display());
                } else {
                    println!("ok         {}", path.display());
                }
            }
            Err(err) => {
                eprintln!("avertisment: nu pot citi {}: {}", path.display(), err);
            }
        }
    }

    (scanned, detected)
}
