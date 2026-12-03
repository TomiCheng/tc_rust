//! RFC 7292 4.2 `SafeBag`, one key, certificate, CRL or secret in a PKCS #12 file,
//! with its attributes.
//!
//! ```text
//! SafeBag ::= SEQUENCE {
//!     bagId         BAG-TYPE.&id ({PKCS12BagSet}),
//!     bagValue      [0] EXPLICIT BAG-TYPE.&Type({PKCS12BagSet}{@bagId}),
//!     bagAttributes SET OF PKCS12Attribute OPTIONAL }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Any, Asn1Oid, Asn1SetOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x500_v2::Attribute;

/// The bag type, the bag kept as the octets it was read with, and attributes
/// such as `friendlyName` and `localKeyId`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SafeBag {
    bag_id: Asn1Oid,
    bag_value: Asn1Any,
    bag_attributes: Option<Asn1SetOf<Attribute>>,
}

impl SafeBag {
    /// The bag type and the bag, without attributes.
    /// Variable time: branches only on the encoding structure.
    pub fn new(bag_id: Asn1Oid, bag_value: Asn1Any) -> Self {
        Self {
            bag_id,
            bag_value,
            bag_attributes: None,
        }
    }

    /// Sets the attributes.
    /// Variable time: branches only on the encoding structure.
    pub fn with_bag_attributes(mut self, bag_attributes: Vec<Attribute>) -> Self {
        self.bag_attributes = Some(Asn1SetOf::new(bag_attributes));
        self
    }

    /// Returns the bag type, such as `pkcs8ShroudedKeyBag`.
    /// Variable time: branches only on the encoding structure.
    pub fn bag_id(&self) -> &Asn1Oid {
        &self.bag_id
    }

    /// Returns the bag.
    /// Variable time: branches only on the encoding structure.
    pub fn bag_value(&self) -> &Asn1Any {
        &self.bag_value
    }

    /// Returns the attributes in construction or wire order, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn bag_attributes(&self) -> Option<&[Attribute]> {
        self.bag_attributes.as_ref().map(Asn1SetOf::members)
    }
}

impl DecodeContent for SafeBag {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let bag_id = fields.field(context)?;
        let bag_value = fields.field_explicit::<Asn1Any>([0xa0], context)?;
        let bag_attributes = fields.field_opt(context)?;
        fields.finish()?;
        let value = Self {
            bag_id,
            bag_value,
            bag_attributes,
        };
        Ok(value)
    }
}

impl DecodeInner for SafeBag {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for SafeBag {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.bag_id.encoded_len(rules)
            + Explicit::new(&[0xa0], &self.bag_value).encoded_len(rules)
            + self
                .bag_attributes
                .as_ref()
                .map_or(0, |v| v.encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.bag_id.encode_to_writer(rules, out)?;
        Explicit::new(&[0xa0], &self.bag_value).encode_to_writer(rules, out)?;
        if let Some(v) = &self.bag_attributes {
            v.encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for SafeBag {}

impl Tagged for SafeBag {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for SafeBag {}

impl Encode for SafeBag {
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
