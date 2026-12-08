use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;

use tc_algo::Params;
use tc_algo::params::xof::{Blake3Params, CShakeParams};
use tc_encoders::Encoder;
use tc_encoders::base64;
use tc_encoders::hex::Hex;

use crate::data;

// 一張表三處共用：解析 -p、錯誤訊息、list --params，三者不會脫節
pub(crate) struct AlgoParams {
    pub(crate) algorithms: &'static [&'static str],
    pub(crate) params: &'static [ParamSpec],
    build: fn(&mut Values) -> io::Result<Box<dyn Params>>,
}

pub(crate) struct ParamSpec {
    pub(crate) name: &'static str,
    kind: Kind,
    required: bool,
    note: Option<&'static str>,
}

#[derive(Clone, Copy)]
enum Kind {
    Bytes,
    #[allow(dead_code, reason = "ParallelHash 的 block-size 會用到")]
    Number,
}

// list --params 的值：`key: bytes, optional, conflicts with context`
impl fmt::Display for ParamSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            Kind::Bytes => "bytes",
            Kind::Number => "number",
        };
        let required = if self.required {
            "required"
        } else {
            "optional"
        };
        write!(f, "{}: {kind}, {required}", self.name)?;
        if let Some(note) = self.note {
            write!(f, ", {note}")?;
        }
        Ok(())
    }
}

pub(crate) const XOF: &[AlgoParams] = &[
    AlgoParams {
        algorithms: &["CSHAKE128", "CSHAKE256"],
        params: &[
            ParamSpec {
                name: "function-name",
                kind: Kind::Bytes,
                required: false,
                note: Some("N of SP 800-185, empty when left out"),
            },
            ParamSpec {
                name: "customization",
                kind: Kind::Bytes,
                required: false,
                note: Some("S of SP 800-185, empty when left out"),
            },
        ],
        build: |values| {
            let params = CShakeParams::new()
                .with_function_name(values.bytes("function-name").unwrap_or_default())
                .with_customization(values.bytes("customization").unwrap_or_default());
            Ok(Box::new(params))
        },
    },
    AlgoParams {
        algorithms: &["BLAKE3"],
        params: &[
            ParamSpec {
                name: "key",
                kind: Kind::Bytes,
                required: false,
                note: Some("32 bytes, conflicts with context"),
            },
            ParamSpec {
                name: "context",
                kind: Kind::Bytes,
                required: false,
                note: Some("derive-key context, conflicts with key"),
            },
        ],
        build: |values| match (values.bytes("key"), values.bytes("context")) {
            (Some(key), None) => Ok(Box::new(Blake3Params::keyed(key))),
            (None, Some(context)) => Ok(Box::new(Blake3Params::derive_key(context))),
            _ => Err(invalid("BLAKE3 takes either key or context")),
        },
    },
];

pub(crate) fn find<'a>(table: &'a [AlgoParams], algorithm: &str) -> Option<&'a AlgoParams> {
    table
        .iter()
        .find(|entry| entry.algorithms.contains(&algorithm))
}

// -p 的 `名稱=值` 照表檢查後建成參數；`algorithm` 是列的正式名稱
pub(crate) fn build(
    table: &[AlgoParams],
    algorithm: &str,
    args: &[String],
) -> io::Result<Box<dyn Params>> {
    let Some(entry) = find(table, algorithm) else {
        return Err(invalid(&format!("{algorithm} takes no params")));
    };
    let mut values = Values(BTreeMap::new());
    for arg in args {
        let Some((name, value)) = arg.split_once('=') else {
            return Err(invalid(&format!("{arg}: a param is NAME=VALUE")));
        };
        let Some(spec) = entry.params.iter().find(|spec| spec.name == name) else {
            let names: Vec<_> = entry.params.iter().map(|spec| spec.name).collect();
            return Err(invalid(&format!(
                "{algorithm} has no param {name}; it takes {}",
                names.join(", ")
            )));
        };
        let value = match spec.kind {
            Kind::Bytes => Value::Bytes(decode(value)?),
            Kind::Number => Value::Number(
                value
                    .parse()
                    .map_err(|_| invalid(&format!("{name}: {value} is not a number")))?,
            ),
        };
        if values.0.insert(spec.name, value).is_some() {
            return Err(invalid(&format!("{name} is given twice")));
        }
    }
    if let Some(spec) = entry
        .params
        .iter()
        .find(|spec| spec.required && !values.0.contains_key(spec.name))
    {
        return Err(invalid(&format!(
            "{algorithm} needs the param {}",
            spec.name
        )));
    }
    (entry.build)(&mut values)
}

// 無前綴是 UTF-8 文字；text: 讓以前綴開頭的文字照字面
fn decode(value: &str) -> io::Result<Vec<u8>> {
    let to_io = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    if let Some(text) = value.strip_prefix("text:") {
        Ok(text.as_bytes().to_vec())
    } else if let Some(hex) = value.strip_prefix("hex:") {
        Hex::LOWER.decode_to_vec(hex.as_bytes()).map_err(to_io)
    } else if let Some(text) = value.strip_prefix("base64:") {
        base64::DEFAULT
            .decode_to_vec(text.as_bytes())
            .map_err(to_io)
    } else if let Some(path) = value.strip_prefix("file:") {
        data::read_file(Path::new(path))
    } else {
        Ok(value.as_bytes().to_vec())
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_string())
}

enum Value {
    Bytes(Vec<u8>),
    Number(usize),
}

struct Values(BTreeMap<&'static str, Value>);

impl Values {
    fn bytes(&mut self, name: &str) -> Option<Vec<u8>> {
        match self.0.remove(name) {
            Some(Value::Bytes(bytes)) => Some(bytes),
            _ => None,
        }
    }

    #[allow(dead_code, reason = "ParallelHash 的 block-size 會用到")]
    fn number(&mut self, name: &str) -> Option<usize> {
        match self.0.remove(name) {
            Some(Value::Number(number)) => Some(number),
            _ => None,
        }
    }
}
