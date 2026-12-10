use sha2::{Digest, Sha256};
use std::env;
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

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        println!("utilizare: rscan <folder>");
        return;
    }
    let folder = &args[1];

    for entry in WalkDir::new(folder) {
        match entry {
            Ok(e) => {
                if e.file_type().is_file() {
                    match hash_file(e.path()) {
                        Ok(h) => println!("{}  {}", h, e.path().display()),
                        Err(err) => eprintln!(
                            "avertisment: nu pot citi {}: {}",
                            e.path().display(),
                            err
                        ),
                    }
                }
            }
            Err(err) => {
                eprintln!("avertisment: {}", err);
            }
        }
    }
}
