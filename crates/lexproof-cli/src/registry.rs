use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum RegistryCommand {
    /// Build a static registry (index.json and HTML) from a packs directory
    Build {
        #[arg(long)]
        packs: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Search a built registry index
    Search {
        query: String,
        #[arg(long, default_value = "index.json")]
        index: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

pub fn run(_command: RegistryCommand) -> Result<i32> {
    anyhow::bail!("registry commands are not implemented yet")
}
