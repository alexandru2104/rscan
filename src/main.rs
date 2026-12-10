mod scan;

use std::collections::HashSet;
use std::env;
use std::fs;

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
    let (scanned, detected) = scan::run_scan(folder, &bad_hashes);
    println!("Scanned {} files, {} detected", scanned, detected);
}
