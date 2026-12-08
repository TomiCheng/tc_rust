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
pub(crate) struct XofArgs {
    #[command(subcommand)]
    command: Option<XofCommand>,
    #[command(flatten)]
    hash: HashArgs,
}

#[derive(Subcommand)]
enum XofCommand {
    /// Hash the input; the default when no command is given
    Hash(HashArgs),
    /// Hash the input to the length of an expected hash and compare the two
    Verify(VerifyArgs),
    /// List the XOF names
    List(super::ListArgs),
}

#[derive(Args)]
struct HashArgs {
    /// XOF name, alias or OID, such as SHAKE256
    // Option 只因為 subcommand_negates_reqs，見 digest
    #[arg(short, long, required = true)]
    name: Option<String>,
    #[command(flatten)]
    input: InputArgs,
    /// Number of bytes to output; the XOF's digest size when left out
    #[arg(long)]
    length: Option<usize>,
    /// A param as NAME=VALUE, repeatable; list --params shows what each XOF takes
    #[arg(short, long, value_name = "NAME=VALUE")]
    param: Vec<String>,
    /// File to write the hash to, instead of standard output
    #[arg(long)]
    output_file: Option<PathBuf>,
    /// Encoding of the hash
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    output_format: Format,
}

// 沒有 --length：輸出長度就是預期值的長度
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
    /// XOF name, alias or OID, such as SHAKE256
    #[arg(short, long)]
    name: String,
    #[command(flatten)]
    input: InputArgs,
    /// A param as NAME=VALUE, repeatable; list --params shows what each XOF takes
    #[arg(short, long, value_name = "NAME=VALUE")]
    param: Vec<String>,
}

pub(crate) fn run(args: XofArgs) -> io::Result<ExitCode> {
    match args.command {
        None => hash(args.hash),
        Some(XofCommand::Hash(args)) => hash(args),
        Some(XofCommand::Verify(args)) => verify(args),
        Some(XofCommand::List(args)) => {
            let algo = DefaultAlgoBuilder::default().build();
            super::list(
                algo.xof().algorithms().map(|e| e as &dyn EntryBase),
                &args,
                super::param::XOF,
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn hash(args: HashArgs) -> io::Result<ExitCode> {
    let name = args.name.unwrap_or_default();
    let value = compute(&name, &args.input, &args.param, args.length)?;
    data::write_output(
        args.output_file.as_deref(),
        &args.output_format.encode(&value),
    )?;
    Ok(ExitCode::SUCCESS)
}

fn verify(args: VerifyArgs) -> io::Result<ExitCode> {
    let expected = data::read_value(
        "hash",
        args.hash,
        args.hash_file.as_deref(),
        args.hash_format,
    )?;
    let actual = compute(&args.name, &args.input, &args.param, Some(expected.len()))?;
    Ok(data::verdict(actual == expected))
}

fn compute(
    name: &str,
    input: &InputArgs,
    params: &[String],
    length: Option<usize>,
) -> io::Result<Vec<u8>> {
    let algo = DefaultAlgoBuilder::default().build();
    let provider = algo.xof();
    let mut xof = super::lookup(
        name,
        |n| provider.get_by_name(n),
        |o| provider.get_by_oid(o),
    )?;
    // 沒有 -p 就不 init，用列的預設
    if !params.is_empty() {
        let canonical =
            super::canonical_name(provider.algorithms().map(|e| e as &dyn EntryBase), name)?;
        let params = super::param::build(super::param::XOF, canonical, params)?;
        xof.init(params.as_ref())
            .map_err(|error| io::Error::other(format!("{name}: {error}")))?;
    }
    input.read_into(&mut |chunk| xof.try_update(chunk).map_err(io::Error::other))?;
    let length = length.unwrap_or_else(|| xof.digest_size());
    xof.finalize_len(length).map_err(io::Error::other)
}
