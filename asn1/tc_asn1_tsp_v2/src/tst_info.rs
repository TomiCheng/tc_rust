//! RFC 3161 §2.4.2 `TSTInfo`, the content a time-stamp token signs.
//!
//! ```text
//! TSTInfo ::= SEQUENCE {
//!     version        INTEGER { v1(1) },
//!     policy         TSAPolicyId,
//!     messageImprint MessageImprint,
//!     serialNumber   INTEGER,
//!     genTime        GeneralizedTime,
//!     accuracy       Accuracy              OPTIONAL,
//!     ordering       BOOLEAN               DEFAULT FALSE,
//!     nonce          INTEGER               OPTIONAL,
//!     tsa            [0] GeneralName       OPTIONAL,
//!     extensions     [1] IMPLICIT Extensions OPTIONAL }
//! ```
//!
//! `tsa` is a CHOICE, so its tag is explicit despite the module's implicit tags.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use tc_asn1_v2::{
    Asn1Boolean, Asn1GeneralizedTime, Asn1Integer, Asn1Oid, Decode, DecodeContent, DecodeInner,
    DecodingContext, Encode, EncodeContent, EncodeTagged, EncodingOptions, Explicit, Implicit,
    Tagged, tag,
};
use tc_asn1_x509_v2::ext::Extensions;
use tc_asn1_x509_v2::name::GeneralName;

use crate::{Accuracy, MessageImprint};

/// What was time-stamped, when, under which policy, and by whom.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TstInfo {
    version: Option<Asn1Integer>,
    policy: Asn1Oid,
    message_imprint: MessageImprint,
    serial_number: Asn1Integer,
    gen_time: Asn1GeneralizedTime,
    accuracy: Option<Accuracy>,
    ordering: bool,
    nonce: Option<Asn1Integer>,
    tsa: Option<GeneralName>,
    extensions: Option<Extensions>,
}

impl TstInfo {
    /// A version 1 token content, with every option absent.
    /// Variable time: branches only on the encoding structure.
    pub fn new(
        policy: Asn1Oid,
        message_imprint: MessageImprint,
        serial_number: Asn1Integer,
        gen_time: Asn1GeneralizedTime,
    ) -> Self {
        Self {
            version: None,
            policy,
            message_imprint,
            serial_number,
            gen_time,
            accuracy: None,
            ordering: false,
            nonce: None,
            tsa: None,
            extensions: None,
        }
    }

    /// Sets the accuracy of the time.
    /// Variable time: branches only on the encoding structure.
    pub fn with_accuracy(mut self, accuracy: Accuracy) -> Self {
        self.accuracy = Some(accuracy);
        self
    }

    /// Declares that tokens from this TSA can be ordered by their time alone.
    /// Variable time: branches only on the encoding structure.
    pub fn with_ordering(mut self, ordering: bool) -> Self {
        self.ordering = ordering;
        self
    }

    /// Sets the nonce from the request.
    /// Variable time: branches only on the encoding structure.
    pub fn with_nonce(mut self, nonce: Asn1Integer) -> Self {
        self.nonce = Some(nonce);
        self
    }

    /// Sets the TSA's name.
    /// Variable time: branches only on the encoding structure.
    pub fn with_tsa(mut self, tsa: GeneralName) -> Self {
        self.tsa = Some(tsa);
        self
    }

    /// Sets the extensions.
    /// Variable time: branches only on the encoding structure.
    pub fn with_extensions(mut self, extensions: Extensions) -> Self {
        self.extensions = Some(extensions);
        self
    }

    /// Returns the decoded version, or the one RFC 3161 calls for.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version
            .clone()
            .unwrap_or_else(|| self.derived_version())
    }

    /// Always 1.
    fn derived_version(&self) -> Asn1Integer {
        1.into()
    }

    /// Returns the policy the token was issued under.
    /// Variable time: branches only on the encoding structure.
    pub fn policy(&self) -> &Asn1Oid {
        &self.policy
    }

    /// Returns the hash time-stamped.
    /// Variable time: branches only on the encoding structure.
    pub fn message_imprint(&self) -> &MessageImprint {
        &self.message_imprint
    }

    /// Returns the serial number, unique per TSA.
    /// Variable time: branches only on the encoding structure.
    pub fn serial_number(&self) -> &Asn1Integer {
        &self.serial_number
    }

    /// Returns when the token was created.
    /// Variable time: branches only on the encoding structure.
    pub fn gen_time(&self) -> &Asn1GeneralizedTime {
        &self.gen_time
    }

    /// Returns the accuracy of the time, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn accuracy(&self) -> Option<&Accuracy> {
        self.accuracy.as_ref()
    }

    /// Returns whether tokens from this TSA can be ordered by their time alone.
    /// Variable time: branches only on the encoding structure.
    pub fn ordering(&self) -> bool {
        self.ordering
    }

    /// Returns the nonce from the request, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn nonce(&self) -> Option<&Asn1Integer> {
        self.nonce.as_ref()
    }

    /// Returns the TSA's name, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn tsa(&self) -> Option<&GeneralName> {
        self.tsa.as_ref()
    }

    /// Returns the extensions, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn extensions(&self) -> Option<&Extensions> {
        self.extensions.as_ref()
    }
}

impl DecodeContent for TstInfo {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version: Asn1Integer = fields.field(context)?;
        let policy = fields.field(context)?;
        let message_imprint = fields.field(context)?;
        let serial_number = fields.field(context)?;
        let gen_time = fields.field(context)?;
        let accuracy = fields.field_opt(context)?;
        let ordering = fields
            .field_default(Asn1Boolean::from(false), context)?
            .is_true();
        let nonce = fields.field_opt(context)?;
        let tsa = fields.field_explicit_opt::<GeneralName>([0xa0], context)?;
        let extensions = fields.field_implicit_opt([0xa1], context)?;
        fields.finish()?;
        let mut value = Self {
            version: None,
            policy,
            message_imprint,
            serial_number,
            gen_time,
            accuracy,
            ordering,
            nonce,
            tsa,
            extensions,
        };
        if version != value.derived_version() {
            value.version = Some(version);
        }
        Ok(value)
    }
}

impl DecodeInner for TstInfo {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for TstInfo {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version().encoded_len(rules)
            + self.policy.encoded_len(rules)
            + self.message_imprint.encoded_len(rules)
            + self.serial_number.encoded_len(rules)
            + self.gen_time.encoded_len(rules)
            + self.accuracy.as_ref().map_or(0, |v| v.encoded_len(rules))
            + (if self.ordering {
                Asn1Boolean::from(true).encoded_len(rules)
            } else {
                0
            })
            + self.nonce.as_ref().map_or(0, |v| v.encoded_len(rules))
            + self
                .tsa
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .extensions
                .as_ref()
                .map_or(0, |v| Implicit::new(&[0xa1], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        self.version().encode_to_writer(rules, out)?;
        self.policy.encode_to_writer(rules, out)?;
        self.message_imprint.encode_to_writer(rules, out)?;
        self.serial_number.encode_to_writer(rules, out)?;
        self.gen_time.encode_to_writer(rules, out)?;
        if let Some(v) = &self.accuracy {
            v.encode_to_writer(rules, out)?;
        }
        if self.ordering {
            Asn1Boolean::from(true).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.nonce {
            v.encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.tsa {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.extensions {
            Implicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for TstInfo {}

impl Tagged for TstInfo {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for TstInfo {}

impl Encode for TstInfo {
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
