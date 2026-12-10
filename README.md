# rscan

Scanner simplu de fișiere scris în Rust care parcurge recursiv un folder, caută semnătura EICAR pe bucăți, verifică hash-uri SHA-256 din `hashes.txt` folosind thread-uri și mută fișierele detectate în `quarantine/`.

## Cum îl rulezi

Adaugă hash-uri SHA-256 (câte unul pe linie) în `hashes.txt`, apoi rulează:

```bash
cargo run -- <folder>
