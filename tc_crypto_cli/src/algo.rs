mod digest;
mod drbg;
mod mac;
mod param;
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
    Mac(Box<mac::MacArgs>),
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

// 一行一組（名稱, 值）：第一個空白之前是名稱，之後全部是值；grep 值就能反查名稱
#[derive(Args)]
#[command(group = clap::ArgGroup::new("detail").args(["aliases", "oids", "params"]))]
pub(crate) struct ListArgs {
    /// List only this algorithm, by name, alias or OID
    #[arg(short, long)]
    name: Option<String>,
    /// Print one line per alias: the name, then the alias
    #[arg(long)]
    aliases: bool,
    /// Print one line per OID: the name, then the OID
    #[arg(long)]
    oids: bool,
    /// Print one line per param that -p takes: the name, then the param
    #[arg(long)]
    params: bool,
}

pub(crate) fn run(command: AlgoCommand) -> io::Result<ExitCode> {
    let algo = DefaultAlgoBuilder::default().build();
    match command {
        AlgoCommand::Digest(args) => return digest::run(*args),
        AlgoCommand::Xof(args) => return xof::run(*args),
        AlgoCommand::Mac(args) => return mac::run(*args),
        AlgoCommand::Kdf {
            command: ListOnly::List(args),
        } => list(
            algo.kdf().algorithms().map(|e| e as &dyn EntryBase),
            &args,
            &[],
        )?,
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
    let found = match parse_oid(name) {
        Some(oid) => by_oid(&oid),
        None => by_name(name),
    };
    found.map_err(|error| io::Error::other(format!("{name}: {error}")))
}

fn parse_oid(name: &str) -> Option<Asn1Oid> {
    name.bytes()
        .all(|b| b.is_ascii_digit() || b == b'.')
        .then(|| name.parse().ok())
        .flatten()
}

// -n 對到的列，比對方式同 lookup
fn matches(entry: &dyn EntryBase, name: &str) -> bool {
    match parse_oid(name) {
        Some(oid) => entry.oids().contains(&oid),
        None => entry.matches_name(name),
    }
}

// 列的正式名稱，給 -p 查表
fn canonical_name<'a>(
    mut entries: impl Iterator<Item = &'a dyn EntryBase>,
    name: &str,
) -> io::Result<&'a str> {
    entries
        .find(|entry| matches(*entry, name))
        .map(|entry| entry.name())
        .ok_or_else(|| io::Error::other(format!("{name}: unknown algorithm")))
}

fn list<'a>(
    entries: impl Iterator<Item = &'a dyn EntryBase>,
    args: &ListArgs,
    params: &[param::AlgoParams],
) -> io::Result<()> {
    let entries: Vec<_> = match &args.name {
        Some(name) => entries.filter(|entry| matches(*entry, name)).collect(),
        None => entries.collect(),
    };
    if let (Some(name), true) = (&args.name, entries.is_empty()) {
        return Err(io::Error::other(format!("{name}: unknown algorithm")));
    }
    let mut out = io::stdout().lock();
    for entry in entries {
        let name = entry.name();
        if args.params {
            for spec in param::find(params, name).map_or(&[][..], |entry| entry.params) {
                writeln!(out, "{name} {spec}")?;
            }
        } else if args.aliases {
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
