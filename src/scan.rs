use crate::quarantine;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use walkdir::WalkDir;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

enum Verdict {
    Clean,
    HashMatch,
    Eicar,
}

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

fn check_file(path: &Path, bad_hashes: &HashSet<String>) -> std::io::Result<Verdict> {
    if has_eicar(path)? {
        return Ok(Verdict::Eicar);
    }

    let h = hash_file(path)?;
    if bad_hashes.contains(&h) {
        return Ok(Verdict::HashMatch);
    }

    Ok(Verdict::Clean)
}

pub fn run_scan(folder: &str, bad_hashes: Arc<HashSet<String>>, workers: usize) -> (usize, usize) {
    let (jobs_tx, jobs_rx) = mpsc::channel::<PathBuf>();
    let (res_tx, res_rx) = mpsc::channel::<(PathBuf, Result<Verdict, std::io::Error>)>();

    let root = folder.to_string();
    let walker_handle = thread::spawn(move || {
        for entry in WalkDir::new(&root) {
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

            if jobs_tx.send(e.into_path()).is_err() {
                break;
            }
        }
    });

    let shared_rx = Arc::new(Mutex::new(jobs_rx));
    let mut worker_handles = Vec::new();

    for _ in 0..workers {
        let rx = Arc::clone(&shared_rx);
        let tx = res_tx.clone();
        let hashes = Arc::clone(&bad_hashes);

        let handle = thread::spawn(move || loop {
            let next_path = {
                let guard = match rx.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                guard.recv()
            };

            let path = match next_path {
                Ok(p) => p,
                Err(_) => break,
            };

            let verdict = check_file(&path, &hashes);
            let _ = tx.send((path, verdict));
        });

        worker_handles.push(handle);
    }

    drop(res_tx);

    let mut scanned = 0;
    let mut detected = 0;

    for (path, verdict) in res_rx {
        match verdict {
            Ok(Verdict::Clean) => {
                scanned += 1;
                println!("ok         {}", path.display());
            }
            Ok(Verdict::HashMatch) => {
                scanned += 1;
                detected += 1;
                match quarantine::move_to_quarantine(&path, "quarantine") {
                    Ok(q_path) => println!("[DETECTAT - HASH]  {} -> {}", path.display(), q_path.display()),
                    Err(err) => eprintln!("[DETECTAT - HASH]  {} (eroare carantina: {})", path.display(), err),
                }
            }
            Ok(Verdict::Eicar) => {
                scanned += 1;
                detected += 1;
                match quarantine::move_to_quarantine(&path, "quarantine") {
                    Ok(q_path) => println!("[DETECTAT - EICAR] {} -> {}", path.display(), q_path.display()),
                    Err(err) => eprintln!("[DETECTAT - EICAR] {} (eroare carantina: {})", path.display(), err),
                }
            }
            Err(err) => {
                eprintln!("avertisment: nu pot citi {}: {}", path.display(), err);
            }
        }
    }

    let _ = walker_handle.join();
    for h in worker_handles {
        let _ = h.join();
    }

    (scanned, detected)
}
