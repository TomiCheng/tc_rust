use crate::TlsError;
use crate::codec::{Reader, has_duplicates, put_vec16};
use crate::protocol::{AlertDescription, ExtensionType};

// ClientHello 以外的訊息裡的擴充，內容留待各訊息自行解讀
#[derive(Default)]
pub(super) struct Extensions(Vec<(ExtensionType, Vec<u8>)>);

impl Extensions {
    // 一塊帶 16 位元長度的擴充；同一種出現兩次是 illegal_parameter
    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, TlsError> {
        let mut block = Reader::new(reader.vec16()?);
        let mut extensions = Self::default();
        while !block.is_empty() {
            let extension_type = ExtensionType::from_be_bytes(block.array()?);
            let data = block.vec16()?.to_vec();
            extensions.0.push((extension_type, data));
        }
        if has_duplicates(extensions.0.iter().map(|entry| entry.0)) {
            return Err(TlsError::illegal("duplicate extension"));
        }
        Ok(extensions)
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), TlsError> {
        let mut block = Vec::new();
        for (extension_type, data) in &self.0 {
            block.extend(extension_type.to_be_bytes());
            put_vec16(&mut block, data)?;
        }
        put_vec16(out, &block)
    }

    pub(super) fn push(&mut self, extension_type: ExtensionType, data: Vec<u8>) {
        self.0.push((extension_type, data));
    }

    pub(super) fn get(&self, extension_type: ExtensionType) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|entry| entry.0 == extension_type)
            .map(|entry| entry.1.as_slice())
    }

    pub(super) fn contains_only(&self, allowed: Option<ExtensionType>) -> bool {
        self.0.iter().all(|entry| Some(entry.0) == allowed)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    // 回應裡只能有請求過的擴充，並且要出現在對的訊息裡（RFC 8446 第 4.2 節）
    pub(super) fn check(
        &self,
        offered: &[ExtensionType],
        allowed: &[ExtensionType],
    ) -> Result<(), TlsError> {
        for (extension_type, _) in &self.0 {
            if !offered.contains(extension_type) {
                return Err(TlsError::fatal(
                    AlertDescription::UNSUPPORTED_EXTENSION,
                    "the server answered an extension that was not offered",
                ));
            }
            if !allowed.contains(extension_type) {
                return Err(TlsError::illegal("extension in the wrong message"));
            }
        }
        Ok(())
    }
}
