//! `keedex`: a thin command-line shell over `vault`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vault::{Credentials, Vault};

#[derive(Parser)]
#[command(
    name = "keedex",
    version,
    about = "KeePass-compatible password manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the entries of a database: group path, title, user name and URL.
    List {
        /// Path of the .kdbx file.
        database: PathBuf,

        /// Key file of the database.
        #[arg(short, long)]
        key_file: Option<PathBuf>,

        /// The database has no password (key file only).
        #[arg(long)]
        no_password: bool,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("keedex: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::List {
            database,
            key_file,
            no_password,
        } => {
            let credentials = credentials(key_file, no_password)?;
            let vault = Vault::open_file(&database, &credentials).map_err(|e| e.to_string())?;
            for entry in vault.entries() {
                let mut path = entry.group_path;
                path.push(entry.title);
                println!("{}\t{}\t{}", path.join("/"), entry.username, entry.url);
            }
            Ok(())
        }
    }
}

/// The password comes from `KEEDEX_PASSWORD` when set (for scripts), otherwise from a prompt.
fn credentials(key_file: Option<PathBuf>, no_password: bool) -> Result<Credentials, String> {
    let mut credentials = Credentials::default();
    if !no_password {
        credentials.password = Some(match std::env::var("KEEDEX_PASSWORD") {
            Ok(password) => password,
            Err(_) => rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?,
        });
    }
    if let Some(path) = key_file {
        let data =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        credentials.key_file = Some(data);
    }
    Ok(credentials)
}
