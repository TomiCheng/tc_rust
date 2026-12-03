//! RFC 4210 §5.1.1 `PKIFreeText`, human-readable text with language tags.
//!
//! ```text
//! PKIFreeText ::= SEQUENCE SIZE (1..MAX) OF UTF8String
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Error, Asn1SequenceOf, Asn1Utf8String, Decode, DecodeContent, DecodeInner, DecodingContext,
    Encode, EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// One or more strings, each optionally led by an RFC 3066 language tag.
///
/// ```
/// use tc_asn1_v2::{Asn1Utf8String, Decode, DecodingOptions, Encode, EncodingOptions};
/// use tc_asn1_cmp_v2::PkiFreeText;
///
/// let text = PkiFreeText::new(vec![Asn1Utf8String::new("bad request")])?;
/// let der = text.encode_to_vec(&EncodingOptions::DER)?;
/// assert_eq!(PkiFreeText::decode_der(&der, &DecodingOptions::default())?.1, text);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PkiFreeText {
    strings: Asn1SequenceOf<Asn1Utf8String>,
}

impl PkiFreeText {
    /// The strings, in order. None is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    pub fn new(strings: Vec<Asn1Utf8String>) -> Result<Self, Asn1Error> {
        if strings.is_empty() {
            return Err(Asn1Error::MalformedValue);
        }
        Ok(Self {
            strings: Asn1SequenceOf::new(strings),
        })
    }

    /// Returns the strings in order.
    /// Variable time: branches only on the encoding structure.
    pub fn strings(&self) -> &[Asn1Utf8String] {
        self.strings.elements()
    }
}

impl DecodeContent for PkiFreeText {
    const CONSTRUCTED: bool = true;
    /// An empty sequence is `MalformedValue`.
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let strings = Asn1SequenceOf::decode_content_from_reader(reader, context)?;
        if strings.elements().is_empty() {
            return Err(Asn1Error::MalformedValue.into());
        }
        Ok(Self { strings })
    }
}

impl DecodeInner for PkiFreeText {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for PkiFreeText {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.strings.content_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.strings.encode_content_to_writer(rules, out)
    }
}

impl Decode for PkiFreeText {}

impl Tagged for PkiFreeText {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for PkiFreeText {}

impl Encode for PkiFreeText {
    /// Variable time: branches only on the encoding structure.
    fn encoded_len(&self, rules: &EncodingOptions) -> u64 {
        self.encoded_len_tagged(Self::TAG, rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.encode_tagged_to_writer(Self::TAG, rules, out)
    }
}
