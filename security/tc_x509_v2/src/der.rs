use std::io::{self, Read};

use tc_asn1_v2::{Asn1Error, Asn1Reader, DecodeInner, DecodingContext, DecodingOptions, Kind};

pub(crate) fn read_optional<T: DecodeInner>(input: impl Read) -> io::Result<Option<T>> {
    let options = DecodingOptions::default();
    let mut context = DecodingContext::new(options.clone());
    let mut reader = Asn1Reader::new(input, options);
    match reader.read()? {
        None => Ok(None),
        Some(Kind::Begin | Kind::Primitive) => {
            T::decode_inner_from_reader(&mut reader, &mut context).map(Some)
        }
        Some(Kind::End) => Err(Asn1Error::UnexpectedTag.into()),
    }
}
