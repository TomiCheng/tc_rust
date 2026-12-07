use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use tc_encoders::Encoder;
use tc_encoders::base64;
use tc_encoders::hex::Hex;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Format {
    Raw,
    Hex,
    Base64,
}

impl Format {
    // hex、base64 結尾加換行，直接印在終端機時不會黏著提示字元
    pub(crate) fn encode(self, data: &[u8]) -> Vec<u8> {
        let mut encoded = match self {
            Format::Raw => return data.to_vec(),
            Format::Hex => Hex::LOWER.encode_to_vec(data),
            Format::Base64 => base64::DEFAULT.encode_to_vec(data),
        };
        encoded.push(b'\n');
        encoded
    }

    pub(crate) fn decode(self, data: Vec<u8>) -> io::Result<Vec<u8>> {
        let decoded = match self {
            Format::Raw => return Ok(data),
            Format::Hex => Hex::LOWER.decode_to_vec(&data),
            Format::Base64 => base64::DEFAULT.decode_to_vec(&data),
        };
        decoded.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

#[derive(Args)]
pub(crate) struct InputArgs {
    /// Input given on the command line, instead of standard input
    #[arg(short, long, conflicts_with = "input_file")]
    input: Option<String>,
    /// File to read the input from, instead of standard input
    #[arg(long)]
    input_file: Option<PathBuf>,
    /// Encoding of the input
    #[arg(long, value_enum, default_value_t = Format::Raw)]
    input_format: Format,
}

impl InputArgs {
    // raw 分段讀，不整個載入；hex、base64 要先解碼，整個讀進來
    pub(crate) fn read_into(
        &self,
        sink: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut reader: Box<dyn Read> = match (&self.input, &self.input_file) {
            (Some(text), _) => Box::new(text.as_bytes()),
            (None, Some(path)) => Box::new(File::open(path).map_err(with_path(path))?),
            (None, None) => Box::new(io::stdin().lock()),
        };
        if let Format::Raw = self.input_format {
            let mut buffer = vec![0; 64 * 1024];
            loop {
                match reader.read(&mut buffer)? {
                    0 => return Ok(()),
                    n => sink(&buffer[..n])?,
                }
            }
        }
        let mut data = Vec::new();
        reader.read_to_end(&mut data)?;
        sink(&self.input_format.decode(data)?)
    }
}

// --X 或 --X-file 擇一（由 clap 保證）的值，如 verify 的預期值、mac 的金鑰；`what` 是 X
pub(crate) fn read_value(
    what: &str,
    text: Option<String>,
    file: Option<&Path>,
    format: Format,
) -> io::Result<Vec<u8>> {
    let encoded = match (text, file) {
        (_, Some(path)) => read_file(path)?,
        (_, None) if matches!(format, Format::Raw) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("a raw {what} cannot be given on the command line; use --{what}-file"),
            ));
        }
        (text, None) => text.unwrap_or_default().into_bytes(),
    };
    format.decode(encoded)
}

// 相符 0；不符 1，並在 stderr 說明
pub(crate) fn verdict(matches: bool) -> ExitCode {
    if matches {
        ExitCode::SUCCESS
    } else {
        eprintln!("tcli: verification failed");
        ExitCode::from(1)
    }
}

pub(crate) fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path).map_err(with_path(path))
}

pub(crate) fn write_output(path: Option<&Path>, data: &[u8]) -> io::Result<()> {
    match path {
        Some(path) => fs::write(path, data).map_err(with_path(path)),
        None => {
            let mut out = io::stdout().lock();
            out.write_all(data)?;
            out.flush()
        }
    }
}

fn with_path(path: &Path) -> impl FnOnce(io::Error) -> io::Error + '_ {
    move |error| io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}
