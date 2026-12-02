use std::io;

use tc_asn1::io::{Asn1Length, Asn1Write};
use tc_asn1::{Asn1Error, DecodingOptions, Encode, EncodeContent, EncodeTagged, EncodingOptions};

// 串流讀取時內容不設上限：它不會留在記憶體裡。
pub(crate) fn options() -> DecodingOptions {
    let default = DecodingOptions::default();
    DecodingOptions::new(default.depth(), usize::MAX, default.max_children())
}

/// 讓 CMS provider 借用任意底層輸出型別的 ASN.1 寫入游標。
///
/// 此介面由所有 `Asn1Write` 實作者自動提供。
pub trait CmsStreamOutput {
    #[doc(hidden)]
    fn cms_options(&self) -> &EncodingOptions;
    #[doc(hidden)]
    fn cms_write_header(&mut self, tag: &[u8]) -> io::Result<()>;
    #[doc(hidden)]
    fn cms_write_len(&mut self, length: Asn1Length) -> io::Result<()>;
    #[doc(hidden)]
    fn cms_write_body(&mut self, bytes: &[u8]) -> io::Result<()>;
    #[doc(hidden)]
    fn cms_write_foot(&mut self) -> io::Result<()>;
    #[doc(hidden)]
    fn cms_write_value(&mut self, value: &dyn Encode) -> io::Result<()>;
    #[doc(hidden)]
    fn cms_flush(&mut self) -> io::Result<()>;
}

impl<T: Asn1Write> CmsStreamOutput for T {
    fn cms_options(&self) -> &EncodingOptions {
        self.options()
    }
    fn cms_write_header(&mut self, tag: &[u8]) -> io::Result<()> {
        self.write_header(tag)
    }
    fn cms_write_len(&mut self, length: Asn1Length) -> io::Result<()> {
        self.write_len(length)
    }
    fn cms_write_body(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write_body(bytes)
    }
    fn cms_write_foot(&mut self) -> io::Result<()> {
        self.write_foot()
    }
    fn cms_write_value(&mut self, value: &dyn Encode) -> io::Result<()> {
        self.write_value(value)
    }
    fn cms_flush(&mut self) -> io::Result<()> {
        self.flush()
    }
}

impl Asn1Write for dyn CmsStreamOutput + '_ {
    fn options(&self) -> &EncodingOptions {
        self.cms_options()
    }
    fn write_header(&mut self, tag: &[u8]) -> io::Result<()> {
        self.cms_write_header(tag)
    }
    fn write_len(&mut self, length: Asn1Length) -> io::Result<()> {
        self.cms_write_len(length)
    }
    fn write_body(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.cms_write_body(bytes)
    }
    fn write_foot(&mut self) -> io::Result<()> {
        self.cms_write_foot()
    }
    fn write_value<T: Encode + ?Sized>(&mut self, value: &T) -> io::Result<()> {
        self.cms_write_value(&ValueRef(value))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.cms_flush()
    }
}

struct ValueRef<'a, T: Encode + ?Sized>(&'a T);

impl<T: Encode + ?Sized> EncodeContent for ValueRef<'_, T> {
    fn content_len(&self, rules: &EncodingOptions) -> usize {
        self.0.content_len(rules)
    }
    fn encode_content(&self, rules: &EncodingOptions, out: &mut [u8]) -> Result<usize, Asn1Error> {
        self.0.encode_content(rules, out)
    }
}

impl<T: Encode + ?Sized> EncodeTagged for ValueRef<'_, T> {}

impl<T: Encode + ?Sized> Encode for ValueRef<'_, T> {
    fn encoded_len(&self, rules: &EncodingOptions) -> usize {
        self.0.encoded_len(rules)
    }
    fn encode(&self, rules: &EncodingOptions, out: &mut [u8]) -> Result<usize, Asn1Error> {
        self.0.encode(rules, out)
    }
}
