use std::io::{self, Read, Write};

use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{
    Asn1Error, Asn1Length, Asn1Oid, Asn1Reader, Asn1Writer, DecodeInner, DecodingContext,
    DecodingOptions, Encode, EncodingOptions, Kind, tag,
};

use crate::CmsError;

// 串流讀取時內容不設上限：它不會留在記憶體裡。
pub(crate) fn options() -> DecodingOptions {
    let default = DecodingOptions::default();
    DecodingOptions::new(default.depth(), usize::MAX, default.max_children())
}

/// 讓 CMS provider 借用任意底層輸出型別的 ASN.1 寫入游標。
pub type CmsStreamOutput<'out> = Asn1Writer<&'out mut dyn Write>;

pub(crate) fn begin_content(
    output: &mut CmsStreamOutput<'_>,
    content_type: &Asn1Oid,
) -> io::Result<()> {
    output.begin(tag::SEQUENCE, Asn1Length::Indefinite)?;
    content_type.encode_to_writer(&EncodingOptions::BER, output)?;
    output.begin(&[0xa0], Asn1Length::Indefinite)
}

pub(crate) fn end_content(output: &mut CmsStreamOutput<'_>) -> io::Result<()> {
    output.end()?;
    output.end()
}

pub(crate) fn read_content<R: Read>(
    reader: &mut Asn1Reader<R>,
    context: &mut DecodingContext,
    expected: &Asn1Oid,
) -> Result<(), CmsError> {
    if !read_begin(reader, tag::SEQUENCE)? {
        return Err(CmsError::Asn1(Asn1Error::UnexpectedTag.into()));
    }
    match reader.read().map_err(stream_error)? {
        Some(Kind::Primitive) => {}
        Some(Kind::Begin | Kind::End) => {
            return Err(CmsError::Asn1(Asn1Error::UnexpectedTag.into()));
        }
        None => return Err(CmsError::Io(io::ErrorKind::UnexpectedEof.into())),
    }
    let oid = Asn1Oid::decode_inner_from_reader(reader, context).map_err(stream_error)?;
    if &oid != expected || !read_begin(reader, &[0xa0])? {
        return Err(CmsError::UnexpectedContentType);
    }
    if !read_begin(reader, tag::SEQUENCE)? {
        return Err(CmsError::Asn1(Asn1Error::UnexpectedTag.into()));
    }
    Ok(())
}

fn read_begin<R: Read>(reader: &mut Asn1Reader<R>, tag: &[u8]) -> Result<bool, CmsError> {
    match reader.read().map_err(stream_error)? {
        Some(Kind::Begin) => Ok(reader.tag() == tag),
        Some(Kind::Primitive | Kind::End) => Ok(false),
        None => Err(CmsError::Io(io::ErrorKind::UnexpectedEof.into())),
    }
}

pub(crate) fn finish_content(reader: &mut Asn1Reader<impl Read>) -> Result<(), CmsError> {
    for _ in 0..2 {
        match reader.read().map_err(stream_error)? {
            Some(Kind::End) => {}
            Some(_) => {
                return Err(CmsError::Asn1(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trailing elements in ContentInfo",
                )));
            }
            None => return Err(CmsError::Io(io::ErrorKind::UnexpectedEof.into())),
        }
    }
    Ok(())
}

pub(crate) fn stream_error(error: io::Error) -> CmsError {
    if error
        .get_ref()
        .is_some_and(|source| source.is::<Asn1Error>())
    {
        CmsError::Asn1(error)
    } else {
        CmsError::Io(error)
    }
}
