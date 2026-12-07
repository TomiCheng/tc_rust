mod algo;
mod data;
mod util;

use std::io;
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "tcli",
    version,
    disable_version_flag = true,
    about = "Command-line front end to the tc_* crates"
)]
struct Cli {
    /// Print version
    #[arg(short = 'v', long, action = ArgAction::Version)]
    version: Option<bool>,
    #[command(subcommand)]
    group: Group,
}

#[derive(Subcommand)]
enum Group {
    /// Algorithms of tc_algo, by name
    Algo {
        #[command(subcommand)]
        command: algo::AlgoCommand,
    },
    /// Encodings and other utilities
    Util {
        #[command(subcommand)]
        command: util::UtilCommand,
    },
}

// 0 成功、1 驗證失敗、2 錯誤；clap 的用法錯誤本來就回 2
fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("tcli: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> io::Result<ExitCode> {
    match cli.group {
        Group::Algo { command } => algo::run(command),
        Group::Util { command } => util::run(command).map(|()| ExitCode::SUCCESS),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn the_command_definition_passes_the_clap_debug_assertions() {
        super::Cli::command().debug_assert();
    }
}
