# File Encryption

A secure file encryption and decryption utility written in Rust, powered by AES-256-GCM and Argon2id. It provides both a command-line interface for scripting and automation and a graphical interface for interactive file encryption and decryption.

## Security Features

- **Password Protection**: Argon2id hashing ensures secure password storage with resistance to brute-force and GPU-based attacks.
- **Modern Encryption**: AES-256-GCM provides authenticated encryption, ensuring data confidentiality and integrity while detecting unauthorized modifications.
- **Hardened Key Derivation**: Encryption keys are derived using Argon2id with configurable parameters. The default configuration uses:
  - Memory cost: `512 MB`
  - Iterations: `10`
  - Parallelism: `4 threads`
  - Output length: `32 bytes` (256-bit key)
- **Salted Password Hashing**: Master passwords are hashed with Argon2id using:
  - Algorithm: `Argon2id`
  - Random per-user salt
  - Default Argon2id parameters

## Graphical Interface

The utility includes an optional graphical user interface built with Raylib, providing an interactive alternative to the command-line interface.

- Integrated file selection through a native file dialog.
- Interactive file encryption and decryption.
- Visual feedback during encryption and decryption operations.
- Configurable Argon2id key derivation parameters.
- Multiple selectable color themes.
- Persistent application preferences through `config.toml`.

### Screenshots

![Encryption interface](assets/w1.png)

![Application settings](assets/w2.png)

## Important Notes

- **Master Password is Critical**
  - The tool stores a master password verification file in your `$HOME` directory.
  - There is **no password recovery mechanism**.
  - If the master password file is deleted, the tool will prompt you to create a new one.
  - However, files encrypted with the original password can **still be decrypted** if you remember that password.

- **Always Keep Backups**
  - Before encrypting important files, ensure you maintain backups.
  - This prevents accidental data loss due to forgotten passwords or file corruption.

## Getting Started

### Prerequisites

- Rust (latest stable version)
- Terminal or command prompt
- Git (for cloning the repository)

### Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/vamsi200/file_encrypt.git
   cd file_encrypt
   ```

2. Build the project:

   ```bash
   cargo build --release
   ```

3. The executable will be available in `target/release/`.

## Usage

### Graphical Interface

To launch the application in graphical mode:

```bash
./file_encrypt --gui
```

The graphical interface allows users to select files, perform encryption and decryption operations, and customize application settings without requiring terminal commands.

### Command-Line Interface

The command-line interface supports individual files, multiple files, and directories, making it suitable for both manual usage and automated workflows.

#### Command Reference

```text
Usage:
  -f <file>          Specify one or more files
  -d <dir>           Specify a directory (default is current)
  --encrypt         Encrypt the specified files or directory
  --decrypt         Decrypt the specified files or directory
  --depth <n>       Specify the directory traversal depth
  --gui             Launch the graphical interface
  -h, --help        Display help information
```

#### Examples

```bash
# Encrypt a single file
./file_encrypt -f file.txt --encrypt

# Encrypt multiple files
./file_encrypt -f file.txt file2.txt --encrypt

# Decrypt multiple files
./file_encrypt -f file.txt file2.txt --decrypt

# Encrypt a directory
./file_encrypt -d /path/to/dir --encrypt

# Decrypt a directory
./file_encrypt -d /path/to/dir --decrypt

# Encrypt a directory with a traversal depth of 1
./file_encrypt -d /path/to/dir --depth 1 --encrypt

# Decrypt a directory with a traversal depth of 1
./file_encrypt -d /path/to/dir --depth 1 --decrypt
```

## Configuration

Application preferences are managed through `config.toml` and can be modified directly or through the graphical interface.

The available configuration options include:

- Application color theme.
- Argon2id memory cost.
- Argon2id iteration count.
- Argon2id parallelism.

Higher key derivation costs increase resistance to password-guessing attacks at the expense of additional memory consumption and processing time.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
