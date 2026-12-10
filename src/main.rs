use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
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

fn load_hashes(path: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    match fs::read_to_string(path) {
        Ok(content) => {
            for line in content.lines() {
                let line = line.trim();
                if !line.is_empty() {
                    set.insert(line.to_string());
                }
            }
        }
        Err(err) => eprintln!("avertisment: nu pot citi {}: {}", path, err),
    }
    set
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        println!("utilizare: rscan <folder>");
        return;
    }
    let folder = &args[1];

    let bad_hashes = load_hashes("hashes.txt");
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

    println!("Scanned {} files, {} detected", scanned, detected);
}
