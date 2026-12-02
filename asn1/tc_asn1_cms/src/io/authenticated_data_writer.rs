//! 串流寫出 RFC 5652 §9.1 `AuthenticatedData`，方法依下列欄位順序呼叫。
//!
//! ```text
//! AuthenticatedData ::= SEQUENCE {                  -- begin
//!     version CMSVersion,                           -- write_version
//!     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
//!                                                   -- write_originator_info，或不寫
//!     recipientInfos RecipientInfos,                -- write_recipient_info，至少一次
//!     macAlgorithm MessageAuthenticationCodeAlgorithm,
//!                                                   -- write_mac_algorithm
//!     digestAlgorithm [1] DigestAlgorithmIdentifier OPTIONAL,
//!                                                   -- write_digest_algorithm，或不寫
//!     encapContentInfo EncapsulatedContentInfo,     -- encap_content_info
//!     authAttrs [2] IMPLICIT AuthAttributes OPTIONAL,
//!                                                   -- write_auth_attrs，或不寫
//!     mac MessageAuthenticationCode,                -- write_mac
//!     unauthAttrs [3] IMPLICIT UnauthAttributes OPTIONAL }
//!                                                   -- write_unauth_attrs，或不寫
//!                                                   -- end
//! RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
//! MessageAuthenticationCode ::= OCTET STRING
//! ```

use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Integer, Asn1OctetString, Asn1SetOf, Implicit};
use tc_asn1_x500::Attribute;
use tc_asn1_x509::alg::AlgorithmIdentifier;

use super::EncapsulatedContentInfoWriter;
use super::field::{failed, misuse};
use crate::content::OriginatorInfo;
use crate::recipient::RecipientInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Start,
    Begun,
    Version,
    OriginatorInfo,
    RecipientInfos,
    MacAlgorithm,
    DigestAlgorithm,
    EncapContentInfo,
    AuthAttrs,
    Mac,
    UnauthAttrs,
    Ended,
    Failed,
}

pub struct AuthenticatedDataWriter<'a, T: Asn1Write> {
    writer: &'a mut T,
    step: Step,
}

impl<'a, T: Asn1Write> AuthenticatedDataWriter<'a, T> {
    pub fn new(writer: &'a mut T) -> Self {
        Self {
            writer,
            step: Step::Start,
        }
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.step == Step::Ended
    }

    pub(crate) fn into_writer(self) -> &'a mut T {
        self.writer
    }

    pub fn begin(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Start, Step::Start, "begin once, first")?;
            this.writer.write_header(&[0x30])?;
            this.writer.write_len(Asn1Length::Indefinite)?;
            this.step = Step::Begun;
            Ok(())
        })
    }

    pub fn write_version(&mut self, version: &Asn1Integer) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Begun, Step::Begun, "write_version right after begin")?;
            this.writer.write_value(version)?;
            this.step = Step::Version;
            Ok(())
        })
    }

    pub fn write_originator_info(&mut self, originator_info: &OriginatorInfo) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::Version,
                "write_originator_info right after write_version",
            )?;
            this.writer
                .write_value(&Implicit::new(&[0xA0], originator_info))?;
            this.step = Step::OriginatorInfo;
            Ok(())
        })
    }

    pub fn write_recipient_info(&mut self, recipient_info: &RecipientInfo) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Version,
                Step::RecipientInfos,
                "write_recipient_info after write_version, before write_mac_algorithm",
            )?;
            if this.step != Step::RecipientInfos {
                this.writer.write_header(&[0x31])?;
                this.writer.write_len(Asn1Length::Indefinite)?;
                this.step = Step::RecipientInfos;
            }
            this.writer.write_value(recipient_info)
        })
    }

    pub fn write_mac_algorithm(&mut self, algorithm: &AlgorithmIdentifier) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::RecipientInfos,
                Step::RecipientInfos,
                "write_mac_algorithm after write_recipient_info, once",
            )?;
            this.writer.write_foot()?;
            this.writer.write_value(algorithm)?;
            this.step = Step::MacAlgorithm;
            Ok(())
        })
    }

    pub fn write_digest_algorithm(&mut self, algorithm: &AlgorithmIdentifier) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::MacAlgorithm,
                Step::MacAlgorithm,
                "write_digest_algorithm right after write_mac_algorithm",
            )?;
            this.writer
                .write_value(&Implicit::new(&[0xA1], algorithm))?;
            this.step = Step::DigestAlgorithm;
            Ok(())
        })
    }

    pub fn encap_content_info(&mut self) -> io::Result<EncapsulatedContentInfoWriter<'_, T>> {
        self.guard(|this| {
            this.expect(
                Step::MacAlgorithm,
                Step::DigestAlgorithm,
                "encap_content_info after write_mac_algorithm, once",
            )?;
            this.step = Step::EncapContentInfo;
            Ok(())
        })?;
        Ok(EncapsulatedContentInfoWriter::new(&mut *self.writer))
    }

    pub fn write_auth_attrs(&mut self, attrs: &[Attribute]) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncapContentInfo,
                Step::EncapContentInfo,
                "write_auth_attrs right after encap_content_info",
            )?;
            let attrs = Asn1SetOf::new(attrs.to_vec());
            this.writer.write_value(&Implicit::new(&[0xA2], &attrs))?;
            this.step = Step::AuthAttrs;
            Ok(())
        })
    }

    pub fn write_mac(&mut self, mac: &Asn1OctetString) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::EncapContentInfo,
                Step::AuthAttrs,
                "write_mac after encap_content_info, once",
            )?;
            this.writer.write_value(mac)?;
            this.step = Step::Mac;
            Ok(())
        })
    }

    pub fn write_unauth_attrs(&mut self, attrs: &[Attribute]) -> io::Result<()> {
        self.guard(|this| {
            this.expect(
                Step::Mac,
                Step::Mac,
                "write_unauth_attrs right after write_mac",
            )?;
            let attrs = Asn1SetOf::new(attrs.to_vec());
            this.writer.write_value(&Implicit::new(&[0xA3], &attrs))?;
            this.step = Step::UnauthAttrs;
            Ok(())
        })
    }

    pub fn end(&mut self) -> io::Result<()> {
        self.guard(|this| {
            this.expect(Step::Mac, Step::UnauthAttrs, "end after write_mac, once")?;
            this.writer.write_foot()?;
            this.step = Step::Ended;
            Ok(())
        })
    }

    // 讀寫出錯後停在 Failed，之後都拒絕；呼叫順序錯誤（InvalidInput）什麼都沒動，不算
    fn guard<V>(&mut self, f: impl FnOnce(&mut Self) -> io::Result<V>) -> io::Result<V> {
        if self.step == Step::Failed {
            return Err(failed());
        }
        let result = f(self);
        if matches!(&result, Err(error) if error.kind() != io::ErrorKind::InvalidInput) {
            self.step = Step::Failed;
        }
        result
    }

    fn expect(&self, from: Step, to: Step, message: &'static str) -> io::Result<()> {
        if self.step < from || self.step > to {
            return Err(misuse(message));
        }
        Ok(())
    }
}
