use std::io::{self, Write};

use tc_asn1::DecodingOptions;
use tc_asn1::io::{Asn1OctetReader, Asn1Read};

use crate::CmsError;

// 串流讀取時內容不設上限：它不會留在記憶體裡
pub(crate) fn options() -> DecodingOptions {
    let default = DecodingOptions::default();
    DecodingOptions::new(default.depth(), usize::MAX, default.max_children())
}

pub(crate) fn required<T>(value: io::Result<Option<T>>) -> Result<T, CmsError> {
    value
        .map_err(CmsError::Io)?
        .ok_or(CmsError::UnexpectedContentType)
}

pub(crate) fn enter(reader: &mut impl Asn1Read, expected: u8) -> Result<(), CmsError> {
    if enter_optional(reader, expected)? {
        Ok(())
    } else {
        Err(CmsError::UnexpectedContentType)
    }
}

pub(crate) fn enter_optional(reader: &mut impl Asn1Read, expected: u8) -> Result<bool, CmsError> {
    let Some(tag) = reader.read_header().map_err(CmsError::Io)? else {
        return Ok(false);
    };
    if tag.as_bytes() != [expected] {
        return Err(CmsError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            tc_asn1::Asn1Error::UnexpectedTag,
        )));
    }
    reader.read_len().map_err(CmsError::Io)?;
    Ok(true)
}

pub(crate) fn copy_octets(
    reader: &mut impl Asn1Read,
    tag: &[u8],
    sink: &mut dyn Write,
) -> Result<(), CmsError> {
    let mut octets = Asn1OctetReader::new(reader, tag).map_err(octet_error)?;
    io::copy(&mut octets, sink).map_err(octet_error)?;
    Ok(())
}

fn octet_error(error: io::Error) -> CmsError {
    if matches!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<tc_asn1::Asn1Error>()),
        Some(tc_asn1::Asn1Error::UnexpectedTag)
    ) {
        tc_asn1::Asn1Error::UnexpectedTag.into()
    } else {
        CmsError::Io(error)
    }
}
