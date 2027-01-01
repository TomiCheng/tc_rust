use std::collections::HashSet;
use std::hash::Hash;

use crate::TlsError;

// 清單的長度由對方決定，可以有上萬項，所以不兩兩相比
pub(crate) fn has_duplicates<T: Eq + Hash>(items: impl IntoIterator<Item = T>) -> bool {
    let mut seen = HashSet::new();
    !items.into_iter().all(|item| seen.insert(item))
}

// 從切片讀 TLS 的定長整數與帶長度前綴的向量；不足或多餘都是 decode_error
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    // 還沒有讀的部分
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.0
    }

    pub(crate) fn finish(self) -> Result<(), TlsError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(TlsError::decode("trailing bytes in a TLS message"))
        }
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], TlsError> {
        let (head, tail) = self
            .0
            .split_at_checked(len)
            .ok_or(TlsError::decode("truncated TLS message"))?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], TlsError> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, TlsError> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, TlsError> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, TlsError> {
        self.array().map(u32::from_be_bytes)
    }

    fn u24(&mut self) -> Result<usize, TlsError> {
        let [a, b, c] = self.array()?;
        Ok(u32::from_be_bytes([0, a, b, c]) as usize)
    }

    pub(crate) fn vec8(&mut self) -> Result<&'a [u8], TlsError> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    pub(crate) fn vec16(&mut self) -> Result<&'a [u8], TlsError> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    pub(crate) fn vec24(&mut self) -> Result<&'a [u8], TlsError> {
        let len = self.u24()?;
        self.take(len)
    }
}

const TOO_LONG: TlsError = TlsError::internal("a TLS vector exceeds its length prefix");

pub(crate) fn put_vec8(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TlsError> {
    out.push(u8::try_from(bytes.len()).map_err(|_| TOO_LONG)?);
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn put_vec16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TlsError> {
    out.extend(
        u16::try_from(bytes.len())
            .map_err(|_| TOO_LONG)?
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn put_vec24(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TlsError> {
    if bytes.len() >= 1 << 24 {
        return Err(TOO_LONG);
    }
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(bytes);
    Ok(())
}
