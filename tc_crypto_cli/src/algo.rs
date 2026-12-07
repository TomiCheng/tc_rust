mod digest;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::Subcommand;
use tc_algo::{AlgoBuilder, DefaultAlgoBuilder, EntryBase};

#[derive(Subcommand)]
pub(crate) enum AlgoCommand {
    /// Message digests
    Digest(Box<digest::DigestArgs>),
    /// MACs
    Mac {
        #[command(subcommand)]
        command: ListOnly,
    },
    /// Key derivation functions
    Kdf {
        #[command(subcommand)]
        command: ListOnly,
    },
}

// 還沒有其他命令的分類二
#[derive(Subcommand)]
pub(crate) enum ListOnly {
    /// List the names
    List,
}

pub(crate) fn run(command: AlgoCommand) -> io::Result<ExitCode> {
    let algo = DefaultAlgoBuilder::default().build();
    match command {
        AlgoCommand::Digest(args) => return digest::run(*args),
        AlgoCommand::Mac { command: ListOnly::List } => {
            list(algo.mac().algorithms().map(|e| e as &dyn EntryBase))?
        }
        AlgoCommand::Kdf { command: ListOnly::List } => {
            list(algo.kdf().algorithms().map(|e| e as &dyn EntryBase))?
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn list<'a>(entries: impl Iterator<Item = &'a dyn EntryBase>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    for entry in entries {
        writeln!(out, "{}", entry.name())?;
    }
    Ok(())
}
