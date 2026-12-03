//! RFC 6960 §4.1.1 `TBSRequest`, the signed part of an OCSP request.
//!
//! ```text
//! TBSRequest ::= SEQUENCE {
//!     version           [0] EXPLICIT Version DEFAULT v1,
//!     requestorName     [1] EXPLICIT GeneralName OPTIONAL,
//!     requestList           SEQUENCE OF Request,
//!     requestExtensions [2] EXPLICIT Extensions OPTIONAL }
//! ```
//!
//! A version written as its default v1 is kept and written back, as Bouncy
//! Castle does, so a signature over the encoding still verifies.

use std::io::{self, Read, Write};
use tc_asn1_v2::extensions::Asn1ReaderDecode;
use tc_asn1_v2::io::Asn1SequenceReader;
use tc_asn1_v2::{Asn1Reader, Asn1Writer};

use std::vec::Vec;

use tc_asn1_v2::{
    Asn1Integer, Asn1SequenceOf, Decode, DecodeContent, DecodeInner, DecodingContext, Encode,
    EncodeContent, EncodeTagged, EncodingOptions, Explicit, Tagged, tag,
};
use tc_asn1_x509_v2::ext::Extensions;
use tc_asn1_x509_v2::name::GeneralName;

use crate::Request;

/// The requests, who asks, and extensions such as a nonce.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TbsRequest {
    version: Option<Asn1Integer>,
    requestor_name: Option<GeneralName>,
    request_list: Asn1SequenceOf<Request>,
    request_extensions: Option<Extensions>,
}

impl TbsRequest {
    /// The requests, as version 1 without a requestor name or extensions.
    /// Variable time: branches only on the encoding structure.
    pub fn new(request_list: Vec<Request>) -> Self {
        Self {
            version: None,
            requestor_name: None,
            request_list: Asn1SequenceOf::new(request_list),
            request_extensions: None,
        }
    }

    /// Writes the version, even v1 (0), which is otherwise omitted.
    /// Variable time: branches only on the encoding structure.
    pub fn with_version(mut self, version: Asn1Integer) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the requestor's name, which a signed request must carry.
    /// Variable time: branches only on the encoding structure.
    pub fn with_requestor_name(mut self, requestor_name: GeneralName) -> Self {
        self.requestor_name = Some(requestor_name);
        self
    }

    /// Sets the extensions of the whole request, such as a nonce.
    /// Variable time: branches only on the encoding structure.
    pub fn with_request_extensions(mut self, request_extensions: Extensions) -> Self {
        self.request_extensions = Some(request_extensions);
        self
    }

    /// Returns the version, v1 (0) when absent.
    /// Variable time: branches only on the encoding structure.
    pub fn version(&self) -> Asn1Integer {
        self.version.clone().unwrap_or_else(|| 0.into())
    }

    /// Returns the requestor's name, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn requestor_name(&self) -> Option<&GeneralName> {
        self.requestor_name.as_ref()
    }

    /// Returns the requests in order.
    /// Variable time: branches only on the encoding structure.
    pub fn request_list(&self) -> &[Request] {
        self.request_list.elements()
    }

    /// Returns the extensions of the whole request, if present.
    /// Variable time: branches only on the encoding structure.
    pub fn request_extensions(&self) -> Option<&Extensions> {
        self.request_extensions.as_ref()
    }
}

impl DecodeContent for TbsRequest {
    const CONSTRUCTED: bool = true;
    /// Variable time: branches only on the encoding structure.
    fn decode_content_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        let mut fields = Asn1SequenceReader::from_contents(reader);
        fields.init()?;
        let version = fields.field_explicit_opt::<Asn1Integer>([0xa0], context)?;
        let requestor_name = fields.field_explicit_opt::<GeneralName>([0xa1], context)?;
        let request_list = fields.field(context)?;
        let request_extensions = fields.field_explicit_opt::<Extensions>([0xa2], context)?;
        fields.finish()?;
        let value = Self {
            version,
            requestor_name,
            request_list,
            request_extensions,
        };
        Ok(value)
    }
}

impl DecodeInner for TbsRequest {
    /// Variable time: branches only on the encoding structure.
    fn decode_inner_from_reader<R: Read>(
        reader: &mut Asn1Reader<R>,
        context: &mut DecodingContext,
    ) -> io::Result<Self> {
        reader.decode_tagged(Self::TAG, context)
    }
}

impl EncodeContent for TbsRequest {
    /// Variable time: branches only on the encoding structure.
    fn content_len(&self, rules: &EncodingOptions) -> u64 {
        self.version
            .as_ref()
            .map_or(0, |v| Explicit::new(&[0xa0], v).encoded_len(rules))
            + self
                .requestor_name
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa1], v).encoded_len(rules))
            + self.request_list.encoded_len(rules)
            + self
                .request_extensions
                .as_ref()
                .map_or(0, |v| Explicit::new(&[0xa2], v).encoded_len(rules))
    }

    /// Variable time: branches only on the encoding structure.
    fn encode_content_to_writer<W: Write>(
        &self,
        rules: &EncodingOptions,
        out: &mut Asn1Writer<W>,
    ) -> io::Result<()> {
        if let Some(v) = &self.version {
            Explicit::new(&[0xa0], v).encode_to_writer(rules, out)?;
        }
        if let Some(v) = &self.requestor_name {
            Explicit::new(&[0xa1], v).encode_to_writer(rules, out)?;
        }
        self.request_list.encode_to_writer(rules, out)?;
        if let Some(v) = &self.request_extensions {
            Explicit::new(&[0xa2], v).encode_to_writer(rules, out)?;
        }
        Ok(())
    }
}

impl Decode for TbsRequest {}

impl Tagged for TbsRequest {
    const TAG: &'static [u8] = tag::SEQUENCE;
}

impl EncodeTagged for TbsRequest {}

impl Encode for TbsRequest {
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
