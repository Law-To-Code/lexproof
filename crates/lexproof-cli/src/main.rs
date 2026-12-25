mod cite;
mod fetch;
mod keys;
mod pack;
mod registry;
mod review;
mod util;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "lexproof",
    version,
    about = "Lexproof — provenance, review and registry for law packs",
    long_about = "Evidence for a human to check. Not legal advice, not a certification."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate an Ed25519 keypair and a public key record
    Keygen {
        #[arg(long)]
        name: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        jurisdiction: String,
        #[arg(long)]
        organisation: Option<String>,
        #[arg(long)]
        contact: Option<String>,
        /// Directory for the key files
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// Overwrite existing key files
        #[arg(long)]
        force: bool,
        /// Read the passphrase from the first line of a file instead of prompting
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Write the private key unencrypted (mode 0600) with a warning
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Key utilities
    Key {
        #[command(subcommand)]
        command: keys::KeyCommand,
    },
    /// Citation records: add, check and list
    Cite {
        #[command(subcommand)]
        command: cite::CiteCommand,
    },
    /// Review records: sign a release
    Review {
        #[command(subcommand)]
        command: review::ReviewCommand,
    },
    /// Pack operations: build, sign, verify, id, diff
    Pack {
        #[command(subcommand)]
        command: pack::PackCommand,
    },
    /// Registry: build a static index and site, or search an index
    Registry {
        #[command(subcommand)]
        command: registry::RegistryCommand,
    },
    /// Currency: re-fetch source URLs and write a currency record
    Currency {
        #[command(subcommand)]
        command: pack::CurrencyCommand,
    },
}

fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Command::Keygen {
            name,
            role,
            jurisdiction,
            organisation,
            contact,
            out,
            force,
            passphrase_file,
            no_passphrase,
        } => {
            keys::run(keys::KeyCommand::Keygen {
                name,
                role,
                jurisdiction,
                organisation,
                contact,
                out,
                force,
                passphrase_file,
                no_passphrase,
            })?;
            Ok(0)
        }
        Command::Key { command } => {
            keys::run(command)?;
            Ok(0)
        }
        Command::Cite { command } => cite::run(command),
        Command::Review { command } => review::run(command),
        Command::Pack { command } => pack::run(command),
        Command::Registry { command } => registry::run(command),
        Command::Currency { command } => pack::run_currency(command),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}
