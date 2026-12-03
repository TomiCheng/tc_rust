//! Common PKI `MonetaryLimitSyntax`, the value of the monetaryLimit attribute.
//!
//! ```text
//! MonetaryLimitSyntax ::= SEQUENCE {
//!     currency PrintableString (SIZE(3)),
//!     amount   INTEGER,
//!     exponent INTEGER }
//! ```

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Integer, Asn1PrintableString, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Tagged, tag,
};

/// A limit of `amount * 10^exponent` in an ISO 4217 currency.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct MonetaryLimit {
    currency: Asn1PrintableString,
    amount: Asn1Integer,
    exponent: Asn1Integer,
}

impl MonetaryLimit {
    /// The currency, amount and exponent.
    /// Variable time: branches only on the encoding structure.
    pub fn new(currency: Asn1PrintableString, amount: Asn1Integer, exponent: Asn1Integer) -> Self {
        Self {
            currency,
            amount,
            exponent,
        }
    }

    /// Returns the ISO 4217 currency code.
    /// Variable time: branches only on the encoding structure.
    pub fn currency(&self) -> &Asn1PrintableString {
        &self.currency
    }

    /// Returns the amount.
    /// Variable time: branches only on the encoding structure.
    pub fn amount(&self) -> &Asn1Integer {
        &self.amount
    }

    /// Returns the power of ten the amount is scaled by.
    /// Variable time: branches only on the encoding structure.
    pub fn exponent(&self) -> &Asn1Integer {
        &self.exponent
    }
}

impl DecodeContent for MonetaryLimit {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let currency = fields.field(context)?;
        let amount = fields.field(context)?;
        let exponent = fields.field(context)?;
        fields.finish()?;
        let value = Self {
            currency,
            amount,
            exponent,
        };
        Ok(value)
    }
}

impl DecodeInner for MonetaryLimit {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for MonetaryLimit {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.currency.encoded_len(rules)
            + self.amount.encoded_len(rules)
            + self.exponent.encoded_len(rules)
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.currency.encode_to_writer(rules, out)?;
        self.amount.encode_to_writer(rules, out)?;
        self.exponent.encode_to_writer(rules, out)?;
        Ok(())
    }
}

impl Decode for MonetaryLimit {}

impl Tagged for MonetaryLimit {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for MonetaryLimit {}

impl Encode for MonetaryLimit {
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
