mod config;
mod crypto;
mod gui;
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use indicatif::{ProgressBar, ProgressStyle};
use pico_args::Arguments;
use std::fs::{self, File};
use std::io::{self, Write};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::{env, process};
use std::{error::Error, time};
use walkdir::WalkDir;
const RESTRICTED_DIRECTORIES: [&str; 9] = [
    "/root", "/etc", "/bin", "/boot", "/dev", "/proc", "/sys", "/var", "/usr",
];

struct ApplicationDirectoryManager;

impl ApplicationDirectoryManager {
    fn validate_app_directory() -> bool {
        let (app_path, _) = Self::get_application_directory();
        app_path.exists()
    }

    fn validate_master_password_file() -> Result<bool, io::Error> {
        let (_, password_path) = Self::get_application_directory();
        match File::open(password_path.clone()) {
            Ok(_) => Ok(password_path.exists()),
            Err(_) => Ok(false),
        }
    }

    fn get_application_directory() -> (PathBuf, PathBuf) {
        let home_directory =
            PathBuf::from(env::var("HOME").expect("[Error] Failed to get Home dir"));

        let mut encrypt_app_path = home_directory.clone();
        encrypt_app_path.push("encrypt_app");

        let mut master_password_path = encrypt_app_path.clone();
        master_password_path.push("master_password");

        (encrypt_app_path, master_password_path)
    }
}

fn validate_master_password(password_input: &str) -> Result<bool, io::Error> {
    match ApplicationDirectoryManager::validate_master_password_file() {
        Ok(_) => {
            let (_, password_file_path) = ApplicationDirectoryManager::get_application_directory();

            let file = File::open(password_file_path)?;
            let file_reader = BufReader::new(file);

            let mut stored_hash = String::new();
            for line in file_reader.lines() {
                let line = line?;
                stored_hash = line.trim().to_string();
            }

            let parsed_hash = PasswordHash::new(&stored_hash).map_err(|e| {
                eprintln!("[Error] Invalid hash: {}", e);
                io::Error::new(io::ErrorKind::InvalidData, "[Error] Invalid password hash")
            })?;

            match Argon2::default().verify_password(password_input.as_bytes(), &parsed_hash) {
                Ok(_) => Ok(true), // Password is correct
                Err(e) => {
                    eprintln!("[Error] {}", e);
                    Ok(false) // Password is incorrect
                }
            }
        }
        Err(e) => {
            eprintln!("[Error] Can't validate master password file: {e}");
            Err(e)
        }
    }
}

fn generate_password_hash() -> Result<String, std::io::Error> {
    print!("> Enter the Master Password: ");
    io::stdout().flush()?;
    let master_password_input = rpassword::read_password().expect("Error reading password");

    let master_password_input = master_password_input.trim();

    let mut secure_rng = OsRng;
    let password_salt = SaltString::generate(&mut secure_rng);
    let password_hasher = Argon2::default();

    match password_hasher.hash_password(master_password_input.as_bytes(), &password_salt) {
        Ok(password_hash) => Ok(password_hash.to_string()),
        Err(e) => {
            eprintln!("[Error] Couldn't hash the password: {}", e);
            Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "Password hashing failed",
            ))
        }
    }
}

fn initialize_application_directory(hashed_master_password: &[u8]) -> io::Result<()> {
    let (_, master_password_path) = ApplicationDirectoryManager::get_application_directory();
    let (app_directory_path, _) = ApplicationDirectoryManager::get_application_directory();

    if ApplicationDirectoryManager::validate_app_directory() {
        println!(
            "[INFO] Directory already exists at: {:?}",
            app_directory_path
        );
    } else {
        match fs::create_dir(&app_directory_path) {
            Ok(_) => println!("[INFO] Successfully created dir:{:?}", app_directory_path),

            Err(e) => println!(
                "[Error] Failed to create dir:{:?}, {}",
                app_directory_path, e
            ),
        }
    }

    if ApplicationDirectoryManager::validate_master_password_file()? {
        println!("[INFO] File already exists at: {:?}", master_password_path);
    } else {
        match File::create(&master_password_path) {
            Ok(mut password_file) => {
                println!(
                    "[INFO] Successfully created file with MasterPassword:{:?}",
                    master_password_path
                );
                password_file.write_all(hashed_master_password)?;
            }

            Err(e) => println!(
                "[Error] Failed to create file:{:?}, {}",
                master_password_path, e
            ),
        }
    }

    Ok(())
}

fn encrypt_target_file(
    target_file: &str,
    output_path: &str,
    password: &str,
    kdf: config::KdfConfig,
) -> io::Result<()> {
    let input = Path::new(output_path).join(target_file);
    let output = Path::new(output_path).join(format!("{target_file}.enc"));
    crypto::process(&input, &output, password, Some(kdf))
}

fn decrypt_encrypted_file(target_file: &str, output_path: &str, password: &str) -> io::Result<()> {
    let name = target_file
        .strip_suffix(".enc")
        .filter(|s| !matches!(*s, "" | "." | ".."))
        .ok_or_else(|| io::Error::other("Invalid encrypted filename"))?;
    crypto::process(
        &Path::new(output_path).join(target_file),
        &Path::new(output_path).join(name),
        password,
        None,
    )
}

fn validate_directory_access(directory_path: &Path) -> bool {
    let path_string = match directory_path.to_str() {
        Some(path) => path,
        None => {
            eprintln!("[Error] Invalid directory path");
            return false;
        }
    };

    if path_string == "/" {
        println!("Access denied: root directory!");
        return true;
    }

    let is_restricted = RESTRICTED_DIRECTORIES.iter().any(|restricted_path| {
        if path_string == *restricted_path {
            return true;
        }

        if path_string.starts_with(restricted_path) {
            if let Some(path_remainder) = path_string.strip_prefix(restricted_path) {
                if path_remainder.starts_with('/') {
                    return true;
                }
            }
        }

        false
    });

    is_restricted
}

fn display_usage_instructions() {
    println!("Usage:");
    println!("  -f <file>           : Specify a file");
    println!("  -d <dir>            : Specify a directory (default is the current directory)");
    println!("  --encrypt           : Encrypt the file or directory");
    println!("  --decrypt           : Decrypt the file or directory");
    println!("  --depth <level>     : Depth of encryption/decryption");
    println!("  -h or --help        : To print help");
    println!();
    println!("Examples:");
    println!("  ./file_encrypt -f file.txt             --encrypt     # Encrypt a file");
    println!("  ./file_encrypt -f file.txt file2.txt   --decrypt     # decrypt multiple files");
    println!("  ./file_encrypt -d /path/to/dir         --encrypt     # encrypt a directory");
    println!("  ./file_encrypt -d /path/to/dir         --decrypt     # Decrypt a directory");
    println!(
        "  ./file_encrypt -d /path/to/dir --depth 1 --encrypt   # encrypt a directory with depth 1"
    );
    println!(
        "  ./file_encrypt -d /path/to/dir --depth 1 --decrypt   # decrypt a directory with depth 1"
    );
}

fn validate_and_exec<T>(
    input_files: &[String],
    directory_path: &Path,
    opp: T,
) -> Result<(), Box<dyn Error>>
where
    T: Fn(&str, &str, &str) -> Result<(), std::io::Error>,
{
    print!("> Enter your master password: ");
    io::stdout().flush()?;
    let master_password = rpassword::read_password().expect("Error reading password");

    if !ApplicationDirectoryManager::validate_app_directory() {
        eprintln!("[Error] Application directory not found.");
        return Ok(());
    }

    if !ApplicationDirectoryManager::validate_master_password_file()? {
        eprintln!("[Error] Master password file not found.");
        return Ok(());
    }

    if validate_master_password(&master_password)? {
        for (index, file_path) in input_files.iter().enumerate() {
            let spinner = ProgressBar::new_spinner();
            spinner.set_style(
                ProgressStyle::with_template("{spinner} [{elapsed_precise}] {msg}").unwrap(),
            );
            spinner.set_message(format!("Processing - '{}'", file_path.clone()));
            spinner.enable_steady_tick(time::Duration::from_millis(100));

            let result = opp(
                file_path,
                directory_path.to_str().unwrap(),
                &master_password,
            );

            spinner.finish_and_clear();

            match result {
                Ok(_) => {
                    println!(
                        "[{}/{}] Successfully processed - '{}'",
                        index + 1,
                        input_files.len(),
                        file_path
                    );
                }
                Err(e) => {
                    eprintln!(
                        "[{}/{}] Failed to process - '{}': {}",
                        index + 1,
                        input_files.len(),
                        file_path,
                        e
                    );
                }
            }
        }
    }

    Ok(())
}

fn cli_main() -> Result<(), Box<dyn Error>> {
    let config = config::Config::load()?;
    let mut cli_parser = Arguments::from_env();
    let target_directory: Option<String> = cli_parser.opt_value_from_str("-d").unwrap_or(None);
    let perform_encryption = cli_parser.contains("--encrypt");
    let perform_decryption = cli_parser.contains("--decrypt");
    let display_help = cli_parser.contains("--help");
    let depth_limit: Option<usize> = cli_parser.opt_value_from_str("--depth").unwrap_or(None);

    let cli_args: Vec<String> = env::args().collect();
    let mut input_files: Vec<String> = Vec::new();
    let mut is_file_input = false;

    for arg in cli_args.iter().skip(1) {
        if arg == "-f" {
            is_file_input = true;
        } else if is_file_input {
            if arg.starts_with('-') {
                break;
            }

            let path = Path::new(arg);
            let metadata = fs::symlink_metadata(path)?;
            if path.is_dir() {
                println!("[INFO] Skipping directory - {}", arg);
                continue;
            }
            if metadata.is_dir() {
                println!("[INFO] Skipping directory - {}", arg);
                continue;
            }

            input_files.push(arg.clone());
        }
    }

    if cli_args.len() == 1 {
        eprintln!("[Error] No arguments provided.");
        display_usage_instructions();
        return Ok(());
    }

    if !perform_decryption && !perform_encryption {
        display_usage_instructions();
        return Ok(());
    }

    if display_help {
        display_usage_instructions();
        return Ok(());
    }

    if is_file_input && input_files.is_empty() {
        eprintln!("[Error] No files provided for encryption/decryption.");
        return Ok(());
    }

    if let Some(ref dir) = target_directory {
        println!("[INFO] Target Directory: {}", dir);

        for entry in WalkDir::new(dir)
            .max_depth(depth_limit.unwrap_or(usize::MAX))
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
        {
            let path = entry.path();
            let relative_path = path.strip_prefix(dir).unwrap();
            input_files.push(relative_path.display().to_string());
        }
    }

    let working_directory = env::current_dir()?;
    let resolved_directory =
        target_directory.unwrap_or_else(|| working_directory.display().to_string());
    let normalized_path = resolved_directory.trim();
    let directory_path = PathBuf::from(normalized_path);

    match ApplicationDirectoryManager::validate_master_password_file() {
        Ok(true) => {
            println!("[INFO] Master Password File exists, Continuing..");
        }
        Ok(false) => {
            println!("[WARN] Password File doesn't exist, Please set a Master Password to start");

            match generate_password_hash() {
                Ok(hash) => {
                    let hashed_password_bytes = hash.as_bytes();
                    if let Err(e) = initialize_application_directory(hashed_password_bytes) {
                        eprintln!("[ERROR] Couldn't Save Master Password: {}", e);
                    } else {
                        println!("[SUCCESS] Successfully created & saved Master Password");
                    }
                }
                Err(e) => eprintln!("[ERROR] Couldn't hash password: {}", e),
            }
        }
        Err(e) => eprintln!("[ERROR] Couldn't verify password file: {}", e),
    }

    if validate_directory_access(&directory_path) {
        eprintln!("[ERROR] Below dir's cannot be encrypted/decrypted:",);
        for dir in RESTRICTED_DIRECTORIES {
            println!("- {}", dir);
        }
        return Ok(());
    }

    if perform_encryption {
        let files_to_encrypt: Vec<String> = input_files
            .iter()
            .filter(|file| !file.ends_with(".enc"))
            .cloned()
            .collect();

        if files_to_encrypt.is_empty() {
            println!("[ERROR] No files found for encryption");
            process::exit(0);
        } else {
            println!("Encrypting files:");
            for file in &files_to_encrypt {
                println!("- {}", file);
            }
            print!("> Do you want to continue with the operation? (y/n): ");
            io::stdout().flush()?;
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            let input = input.trim().to_lowercase();
            if input == "y" {
                validate_and_exec(&files_to_encrypt, &directory_path, |name, dir, pass| {
                    encrypt_target_file(name, dir, pass, config.kdf)
                })?;
            }
        }
    } else if perform_decryption {
        let files_to_decrypt: Vec<String> = input_files
            .iter()
            .filter(|file| file.ends_with(".enc"))
            .cloned()
            .collect();

        if files_to_decrypt.is_empty() {
            println!("[ERROR] No encrypted files found");
            process::exit(0);
        } else {
            println!("Decrypting files:");
            for file in &files_to_decrypt {
                println!("- {}", file);
            }
            let mut input = String::new();
            print!("> Do you want to continue with the operation? (y/n): ");
            io::stdout().flush()?;
            std::io::stdin().read_line(&mut input)?;
            let input = input.trim().to_lowercase();
            if input.to_lowercase() == "y" {
                validate_and_exec(&files_to_decrypt, &directory_path, decrypt_encrypted_file)?;
            }
        }
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    if env::args_os().len() == 1 || env::args_os().nth(1).is_some_and(|a| a == "--gui") {
        gui::run_gui()
    } else {
        cli_main()
    }
}
