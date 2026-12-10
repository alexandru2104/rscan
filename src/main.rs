use std::env;
use walkdir::WalkDir;

fn main(){
	let args: Vec<String> = env::args().collect();
	
	if args.len() < 2{
		println!("utilizare: rscan <folder>");
		return;
	}
	let folder = &args[1];

	for entry in WalkDir::new(folder){
		match entry{
			Ok(e) => {
				if e.file_type().is_file() {
					println!("{}", e.path().display());
				}			
			}
			Err(err) => {	
				eprintln!("avertisment: {}", err);
			}
		}	
	}
}
