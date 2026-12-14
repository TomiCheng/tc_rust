use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use rand_core::TryRng;
use tc_algo::{AlgoBuilder, DefaultAlgoBuilder, EntryBase};

use crate::data::{self, Format};

#[derive(Args)]
#[command(
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    arg_required_else_help = true
)]
pub(crate) struct DrbgArgs {
    #[command(subcommand)]
    command: Option<DrbgCommand>,
    #[command(flatten)]
    generate: GenerateArgs,
}

#[derive(Subcommand)]
enum DrbgCommand {
    /// Generate random bytes; the default when no command is given
    Generate(GenerateArgs),
    /// List the DRBG names
    List(super::ListArgs),
}

#[derive(Args)]
struct GenerateArgs {
    /// DRBG name, alias or OID, such as HMAC/SHA-256
    // Option 只因為 subcommand_negates_reqs，見 digest
    #[arg(short, long, required = true)]
    name: Option<String>,
    /// Number of bytes to generate
    #[arg(long, required = true)]
    length: Option<usize>,
    /// File to write the bytes to, instead of standard output
    #[arg(long)]
    output_file: Option<PathBuf>,
    /// Encoding of the bytes
    #[arg(long, value_enum, default_value_t = Format::Hex)]
    output_format: Format,
}

pub(crate) fn run(args: DrbgArgs) -> io::Result<ExitCode> {
    match args.command {
        None => generate(args.generate),
        Some(DrbgCommand::Generate(args)) => generate(args),
        Some(DrbgCommand::List(args)) => {
            let algo = DefaultAlgoBuilder::default().build();
            super::list(
                algo.drbg().algorithms().map(|e| e as &dyn EntryBase),
                &args,
                &[],
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn generate(args: GenerateArgs) -> io::Result<ExitCode> {
    let name = args.name.unwrap_or_default();
    let algo = DefaultAlgoBuilder::default().build();
    let provider = algo.drbg();
    let mut drbg = super::lookup(
        &name,
        |n| provider.get_by_name(n),
        |o| provider.get_by_oid(o),
    )?;
    let mut bytes = vec![0; args.length.unwrap_or_default()];
    drbg.try_fill_bytes(&mut bytes).map_err(io::Error::other)?;
    data::write_output(
        args.output_file.as_deref(),
        &args.output_format.encode(&bytes),
    )?;
    Ok(ExitCode::SUCCESS)
}
