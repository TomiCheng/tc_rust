//! 串流讀取 RFC 5652 §6.1 `EncryptedContentInfo`。
//!
//! ```text
//! EncryptedContentInfo ::= SEQUENCE {               -- （未實作）
//!     contentType ContentType,
//!     contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
//!     encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
//! EncryptedContent ::= OCTET STRING
//! ```

use super::Asn1PeekRead;

pub struct EncryptedContentInfoReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
}

impl<'a, T: Asn1PeekRead> EncryptedContentInfoReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self { reader }
    }
}
