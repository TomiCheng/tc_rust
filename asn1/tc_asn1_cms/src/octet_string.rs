use alloc::vec::Vec;

use tc_asn1::{Asn1Error, Asn1OctetString, Asn1Ref, DecodingContext};

/// 讀取 OCTET STRING 的 primitive 內容或合併 BER 分段。
pub(crate) fn decode_octets(
    element: &Asn1Ref<'_>,
    context: &mut DecodingContext,
) -> Result<Asn1OctetString, Asn1Error> {
    let mut bytes = Vec::new();
    append_octets(element, context, &mut bytes)?;
    Ok(Asn1OctetString::new(&bytes))
}

fn append_octets(
    element: &Asn1Ref<'_>,
    context: &mut DecodingContext,
    bytes: &mut Vec<u8>,
) -> Result<(), Asn1Error> {
    if !element.is_constructed() {
        bytes.extend_from_slice(element.value());
        return Ok(());
    }
    if context.is_der() {
        return Err(Asn1Error::NotDer);
    }
    let mut segments = element.children(context)?;
    while let Some(segment) = segments.next() {
        let segment = segment?;
        match segment.tag() {
            [0x04] => bytes.extend_from_slice(segment.value()),
            [0x24] => append_octets(&segment, segments.context(), bytes)?,
            _ => return Err(Asn1Error::UnexpectedTag),
        }
    }
    Ok(())
}
