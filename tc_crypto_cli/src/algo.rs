mod digest;
mod drbg;
mod xof;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use tc_algo::{AlgoBuilder, AlgoError, DefaultAlgoBuilder, EntryBase};
use tc_asn1::Asn1Oid;

#[derive(Subcommand)]
pub(crate) enum AlgoCommand {
    /// Message digests
    Digest(Box<digest::DigestArgs>),
    /// Extendable-output functions
    Xof(Box<xof::XofArgs>),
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
    /// Deterministic random bit generators
    Drbg(Box<drbg::DrbgArgs>),
}

// 還沒有其他命令的分類二
#[derive(Subcommand)]
pub(crate) enum ListOnly {
    /// List the names
    List(ListArgs),
}

// 一行一組（名稱, 值），每行固定兩欄，grep 第二欄就能反查名稱
#[derive(Args)]
pub(crate) struct ListArgs {
    /// Print one line per alias: the name, then the alias
    #[arg(long, conflicts_with = "oids")]
    aliases: bool,
    /// Print one line per OID: the name, then the OID
    #[arg(long)]
    oids: bool,
}

pub(crate) fn run(command: AlgoCommand) -> io::Result<ExitCode> {
    let algo = DefaultAlgoBuilder::default().build();
    match command {
        AlgoCommand::Digest(args) => return digest::run(*args),
        AlgoCommand::Xof(args) => return xof::run(*args),
        AlgoCommand::Mac {
            command: ListOnly::List(args),
        } => list(algo.mac().algorithms().map(|e| e as &dyn EntryBase), &args)?,
        AlgoCommand::Kdf {
            command: ListOnly::List(args),
        } => list(algo.kdf().algorithms().map(|e| e as &dyn EntryBase), &args)?,
        AlgoCommand::Drbg(args) => return drbg::run(*args),
    }
    Ok(ExitCode::SUCCESS)
}

// -n 可以是名稱、別名或 OID：全是數字與點、且解析得出 OID 時用 OID 查，名稱不會長這樣
fn lookup<T>(
    name: &str,
    by_name: impl FnOnce(&str) -> Result<T, AlgoError>,
    by_oid: impl FnOnce(&Asn1Oid) -> Result<T, AlgoError>,
) -> io::Result<T> {
    let oid = name
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.')
        .then(|| name.parse::<Asn1Oid>().ok())
        .flatten();
    let found = match oid {
        Some(oid) => by_oid(&oid),
        None => by_name(name),
    };
    found.map_err(|error| io::Error::other(format!("{name}: {error}")))
}

fn list<'a>(entries: impl Iterator<Item = &'a dyn EntryBase>, args: &ListArgs) -> io::Result<()> {
    let mut out = io::stdout().lock();
    for entry in entries {
        let name = entry.name();
        if args.aliases {
            for alias in entry.aliases() {
                writeln!(out, "{name} {alias}")?;
            }
        } else if args.oids {
            for oid in entry.oids() {
                writeln!(out, "{name} {oid}")?;
            }
        } else {
            writeln!(out, "{name}")?;
        }
    }
    Ok(())
}
