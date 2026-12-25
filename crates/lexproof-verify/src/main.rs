use std::path::PathBuf;
use std::process::ExitCode;

use lexproof_core::verify::{CheckStatus, VerdictStatus, verdict_summary};
use lexproof_core::verify_dir;

const USAGE: &str = "lexproof-verify <release-dir> [--json] [--strict]";

fn main() -> ExitCode {
    let mut json = false;
    let mut strict = false;
    let mut path: Option<PathBuf> = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--json" => json = true,
            "--strict" => strict = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("unknown option: {other}\n{USAGE}");
                return ExitCode::from(2);
            }
            other => {
                if path.is_some() {
                    eprintln!("unexpected argument: {other}\n{USAGE}");
                    return ExitCode::from(2);
                }
                path = Some(PathBuf::from(other));
            }
        }
    }
    let path = path.unwrap_or_else(|| PathBuf::from("."));
    let verdict = match verify_dir(&path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if json {
        match serde_json::to_string_pretty(&verdict) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        if let Some(id) = &verdict.release_id {
            println!("release id: {id}");
        }
        for check in &verdict.checks {
            let label = match check.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            println!("{label}  {}", check.name);
            for message in &check.messages {
                println!("      {message}");
            }
        }
        println!("{}", verdict_summary(&verdict));
        println!("Evidence for a human to check. Not legal advice, not a certification.");
    }
    if strict && verdict.status == VerdictStatus::VerifiedWithWarnings {
        return ExitCode::from(1);
    }
    ExitCode::from(verdict.exit_code() as u8)
}
