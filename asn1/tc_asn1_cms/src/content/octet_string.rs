use std::io::{self, Read, Write};
use tc_asn1::io::Asn1Body;

/// 讀下一個 OCTET STRING，把內容分次寫進 `output`，回傳寫出的位元組數；這一層讀完時回傳
/// `None`。單段的 `04` 與分段的 `24`（段裡可以再分段）都接受，`buffer` 是每次搬運的大小。
///
/// ```
/// use tc_asn1::io::Asn1Reader;
/// use tc_asn1::DecodingOptions;
/// use tc_asn1_cms::content::{ContentInfoParser, copy_octet_string};
///
/// // 一個 BER 的 data 訊息，內容分成兩段："hello, " 與 "world"。
/// let message = [
///     0x30, 0x80, // ContentInfo
///     0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, // id-data
///     0xa0, 0x80, // [0]
///     0x24, 0x80, // OCTET STRING，分段
///     0x04, 0x07, b'h', b'e', b'l', b'l', b'o', b',', b' ',
///     0x04, 0x05, b'w', b'o', b'r', b'l', b'd',
///     0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
/// ];
/// let mut reader = Asn1Reader::new(&message[..], DecodingOptions::default());
/// let mut parser = ContentInfoParser::new(reader.read_sequence()?.unwrap())?;
/// let mut content = parser.content()?.unwrap();
///
/// // 不管是單段還是分段，內容都以 32 KB 為單位寫進 output。
/// let mut buffer = [0u8; 32 * 1024];
/// let mut output = Vec::new();
/// copy_octet_string(&mut content, &mut output, &mut buffer)?;
/// assert_eq!(output, b"hello, world");
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn copy_octet_string<R: Read, W: Write + ?Sized>(
    body: &mut Asn1Body<'_, R>,
    output: &mut W,
    buffer: &mut [u8],
) -> io::Result<Option<u64>> {
    if buffer.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an empty buffer",
        ));
    }
    let Some(tag) = body.read_header()? else {
        return Ok(None);
    };
    body.read_len()?;
    let mut contents = body.read_body()?;
    let copied = match tag.as_bytes() {
        [0x04] => {
            let mut copied = 0;
            loop {
                let n = Read::read(&mut contents, buffer)?;
                if n == 0 {
                    break copied;
                }
                output.write_all(&buffer[..n])?;
                copied += n as u64;
            }
        }
        [0x24] => {
            let mut copied = 0;
            while let Some(n) = copy_octet_string(&mut contents, output, buffer)? {
                copied += n;
            }
            copied
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not an OCTET STRING",
            ));
        }
    };
    Ok(Some(copied))
}
