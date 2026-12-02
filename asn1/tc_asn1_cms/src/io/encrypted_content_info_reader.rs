use super::Asn1PeekRead;

pub struct EncryptedContentInfoReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
}

impl<'a, T: Asn1PeekRead> EncryptedContentInfoReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self { reader }
    }
}
