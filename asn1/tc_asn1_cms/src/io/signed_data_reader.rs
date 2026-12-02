use super::Asn1PeekRead;

pub struct SignedDataReader<'a, T: Asn1PeekRead> {
    reader: &'a mut T,
}

impl<'a, T: Asn1PeekRead> SignedDataReader<'a, T> {
    pub fn new(reader: &'a mut T) -> Self {
        Self { reader }
    }
}
