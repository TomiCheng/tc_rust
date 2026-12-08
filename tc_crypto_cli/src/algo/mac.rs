use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgGroup, Args, Subcommand};
use tc_algo::mac::Mac;
use tc_algo::params::mac::KeyOwned;
use tc_algo::{AlgoBuilder, DefaultAlgoBuilder, EntryBase};

use crate::data::{self, Format, InputArgs};

#[derive(Args)]
#[command(
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    arg_required_else_help = true
)]
pub(crate) struct MacArgs {
    #[command(subcommand)]
    command: Option<MacCommand>,
    #[command(flatten)]
    compute: ComputeArgs,
}

#[derive(Subcommand)]
enum MacCommand {
    /// Compute the tag of the input; the default when no command is given
    Compute(ComputeArgs),
    /// Compute the tag of the input and compare it with an expected tag
    Verify(VerifyArgs),
    /// List the MAC names
    List(super::ListArgs),
}

#[derive(Args)]
struct ComputeArgs {
    /// MAC name, alias or OID, such as HMAC-SHA256
    // Option 只因為 subcommand_negates_reqs，見 digest
    #[arg(short, long, required = true)]
    name: Option<String>,
    #[command(flatten)]
    key: KeyArgs,
    #[command(flatten)]
    input: InputArgs,
    /// File to write the tag to, instead of standard output
    #[arg(long)]
    output_file: Option<PathBuf>,
    /// Encoding of the tag
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    output_format: Format,
}

#[derive(Args)]
#[command(group = ArgGroup::new("key_source").required(true).args(["key", "key_file"]))]
struct KeyArgs {
    /// Key given on the command line; other users may see it in the process list
    #[arg(long)]
    key: Option<String>,
    /// File to read the key from
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Encoding of the key; raw needs --key-file
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    key_format: Format,
}

#[derive(Args)]
#[command(group = ArgGroup::new("expected").required(true).args(["tag", "tag_file"]))]
struct VerifyArgs {
    /// MAC name, alias or OID, such as HMAC-SHA256
    #[arg(short, long)]
    name: String,
    #[command(flatten)]
    key: KeyArgs,
    #[command(flatten)]
    input: InputArgs,
    /// Expected tag
    #[arg(long)]
    tag: Option<String>,
    /// File to read the expected tag from
    #[arg(long)]
    tag_file: Option<PathBuf>,
    /// Encoding of the expected tag; raw needs --tag-file
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    tag_format: Format,
}

pub(crate) fn run(args: MacArgs) -> io::Result<ExitCode> {
    match args.command {
        None => compute(args.compute),
        Some(MacCommand::Compute(args)) => compute(args),
        Some(MacCommand::Verify(args)) => verify(args),
        Some(MacCommand::List(args)) => {
            let algo = DefaultAlgoBuilder::default().build();
            super::list(
                algo.mac().algorithms().map(|e| e as &dyn EntryBase),
                &args,
                &[],
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn compute(args: ComputeArgs) -> io::Result<ExitCode> {
    let name = args.name.unwrap_or_default();
    let tag = absorb(&name, args.key, &args.input)?
        .finalize()
        .map_err(io::Error::other)?;
    data::write_output(
        args.output_file.as_deref(),
        &args.output_format.encode(&tag),
    )?;
    Ok(ExitCode::SUCCESS)
}

// 比對交給 tc_algo 的 Mac::verify，常數時間
fn verify(args: VerifyArgs) -> io::Result<ExitCode> {
    let expected = data::read_value("tag", args.tag, args.tag_file.as_deref(), args.tag_format)?;
    let matches = absorb(&args.name, args.key, &args.input)?
        .verify(&expected)
        .map_err(io::Error::other)?;
    Ok(data::verdict(matches))
}

fn absorb(name: &str, key: KeyArgs, input: &InputArgs) -> io::Result<Box<dyn Mac>> {
    let key = data::read_value("key", key.key, key.key_file.as_deref(), key.key_format)?;
    let algo = DefaultAlgoBuilder::default().build();
    let provider = algo.mac();
    let mut mac = super::lookup(
        name,
        |n| provider.get_by_name(n),
        |o| provider.get_by_oid(o),
    )?;
    mac.init(&KeyOwned::new(key))
        .map_err(|error| io::Error::other(format!("{name}: {error}")))?;
    input.read_into(&mut |chunk| mac.update(chunk).map_err(io::Error::other))?;
    Ok(mac)
}
