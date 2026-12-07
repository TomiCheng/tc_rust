use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgGroup, Args, Subcommand};
use tc_algo::{AlgoBuilder, DefaultAlgoBuilder, EntryBase};

use crate::data::{self, Format, InputArgs};

#[derive(Args)]
#[command(
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    arg_required_else_help = true
)]
pub(crate) struct DigestArgs {
    #[command(subcommand)]
    command: Option<DigestCommand>,
    #[command(flatten)]
    hash: HashArgs,
}

#[derive(Subcommand)]
enum DigestCommand {
    /// Hash the input; the default when no command is given
    Hash(HashArgs),
    /// Hash the input and compare the result with an expected hash
    Verify(VerifyArgs),
    /// List the digest names
    List(super::ListArgs),
}

#[derive(Args)]
struct HashArgs {
    /// Digest name or alias, such as SHA256
    // Option 只因為 subcommand_negates_reqs：有命令時上層這組不填，clap 仍會檢查必填
    #[arg(short, long, required = true)]
    name: Option<String>,
    #[command(flatten)]
    input: InputArgs,
    /// File to write the hash to, instead of standard output
    #[arg(long)]
    output_file: Option<PathBuf>,
    /// Encoding of the hash
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    output_format: Format,
}

#[derive(Args)]
#[command(group = ArgGroup::new("expected").required(true).args(["hash", "hash_file"]))]
struct VerifyArgs {
    /// Expected hash
    #[arg(long)]
    hash: Option<String>,
    /// File to read the expected hash from
    #[arg(long)]
    hash_file: Option<PathBuf>,
    /// Encoding of the expected hash; raw needs --hash-file
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    hash_format: Format,
    /// Digest name or alias, such as SHA256
    #[arg(short, long)]
    name: String,
    #[command(flatten)]
    input: InputArgs,
}

pub(crate) fn run(args: DigestArgs) -> io::Result<ExitCode> {
    match args.command {
        None => hash(args.hash),
        Some(DigestCommand::Hash(args)) => hash(args),
        Some(DigestCommand::Verify(args)) => verify(args),
        Some(DigestCommand::List(args)) => {
            let algo = DefaultAlgoBuilder::default().build();
            super::list(
                algo.digest().algorithms().map(|e| e as &dyn EntryBase),
                &args,
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn hash(args: HashArgs) -> io::Result<ExitCode> {
    let name = args.name.unwrap_or_default();
    let value = compute(&name, &args.input)?;
    data::write_output(
        args.output_file.as_deref(),
        &args.output_format.encode(&value),
    )?;
    Ok(ExitCode::SUCCESS)
}

fn verify(args: VerifyArgs) -> io::Result<ExitCode> {
    let expected = match (args.hash, &args.hash_file) {
        (_, Some(path)) => data::read_file(path)?,
        (_, None) if matches!(args.hash_format, Format::Raw) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a raw hash cannot be given on the command line; use --hash-file",
            ));
        }
        (text, None) => text.unwrap_or_default().into_bytes(),
    };
    let expected = args.hash_format.decode(expected)?;
    if compute(&args.name, &args.input)? == expected {
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("tcli: verification failed");
        Ok(ExitCode::from(1))
    }
}

fn compute(name: &str, input: &InputArgs) -> io::Result<Vec<u8>> {
    let algo = DefaultAlgoBuilder::default().build();
    let mut digest = algo
        .digest()
        .get_by_name(name)
        .map_err(|error| io::Error::other(format!("{name}: {error}")))?;
    input.read_into(&mut |chunk| digest.try_update(chunk).map_err(io::Error::other))?;
    digest.finalize().map_err(io::Error::other)
}
