use std::vec;
use std::vec::Vec;

use tc_asn1::{Asn1OctetString, Asn1Oid, Encode, EncodingOptions};
use tc_asn1_x9::kdf::{KeySpecificInfo, OtherInfo};
use tc_digest::Digest;
use tc_kdf::{Kdf, KdfInit};
use tc_zeroize::{Zeroize, Zeroizing};

use crate::{DhKekError, DhKekParams};

/// The RFC 2631 Diffie-Hellman KEK derivation, BC's `DHKekGenerator`: block `i` is
/// `Hash(ZZ || DER(OtherInfo))`, with `i` as the `KeySpecificInfo` counter, starting at 1.
///
/// Every call to `generate_bytes` starts over from the first block, as in BC. ZZ and the
/// extra info copied at `init` are wiped when replaced and on drop.
pub struct DhKek<D> {
    digest: D,
    parameters: Option<Parameters>,
}

/// 從 init 的參數複製下來的值；ZZ 與 extraInfo 在 drop 時清除。
struct Parameters {
    algorithm: Asn1Oid,
    key_size: u32,
    z: Vec<u8>,
    extra_info: Vec<u8>,
}

impl Drop for Parameters {
    /// Wipes ZZ and partyAInfo. Constant time with respect to them.
    fn drop(&mut self) {
        self.z.zeroize();
        self.extra_info.zeroize();
    }
}

impl<D> DhKek<D> {
    /// A function over `digest`, not yet initialized. Constant time.
    pub const fn new(digest: D) -> Self {
        Self {
            digest,
            parameters: None,
        }
    }
}

impl<D, P> KdfInit<P> for DhKek<D>
where
    P: DhKekParams + ?Sized,
{
    type Error = DhKekError;

    /// Copies a nonempty ZZ and optional 64-byte partyAInfo. A failed initialization preserves
    /// the previous parameters. Constant time with respect to the bytes of ZZ.
    fn init(&mut self, params: &P) -> Result<(), DhKekError> {
        let z = params.z();
        if z.is_empty() {
            return Err(DhKekError::EmptySharedSecret);
        }
        let extra_info = params.extra_info();
        if !extra_info.is_empty() && extra_info.len() != 64 {
            return Err(DhKekError::InvalidPartyAInfoLength);
        }
        self.parameters = Some(Parameters {
            algorithm: params.algorithm().clone(),
            key_size: params.key_size(),
            z: z.to_vec(),
            extra_info: extra_info.to_vec(),
        });
        Ok(())
    }
}

impl<D: Digest> Kdf for DhKek<D> {
    type Error = DhKekError;

    /// Fills `output` from the first block on. Fails before `init`, when a nonempty output is
    /// requested with a digest that does not have a fixed, nonzero size, or when more than
    /// `(2^32 - 1) * digest size` bytes are requested. Constant time with respect to ZZ when the digest is.
    fn generate_bytes(&mut self, output: &mut [u8]) -> Result<usize, DhKekError> {
        let parameters = self.parameters.as_ref().ok_or(DhKekError::NotInitialised)?;
        if output.is_empty() {
            return Ok(0);
        }
        self.digest.reset();
        let digest_size = self.digest.digest_size();
        if digest_size == 0 {
            return Err(DhKekError::InvalidDigestSize);
        }
        if output.len().div_ceil(digest_size) > u32::MAX as usize {
            return Err(DhKekError::OutputTooLong);
        }

        let supp_pub_info = Asn1OctetString::new(&parameters.key_size.to_be_bytes());
        let mut digest_output = Zeroizing::new(vec![0; digest_size]);
        for (index, block) in output.chunks_mut(digest_size).enumerate() {
            // 上面的長度上限保證 index + 1 放得進 u32。
            let counter = index as u32 + 1;
            let key_info = KeySpecificInfo::new(parameters.algorithm.clone(), counter);
            let mut other_info = OtherInfo::new(key_info, supp_pub_info.clone());
            if !parameters.extra_info.is_empty() {
                other_info =
                    other_info.with_party_a_info(Asn1OctetString::new(&parameters.extra_info));
            }
            let other_info = other_info
                .encode_to_vec(&EncodingOptions::DER)
                .expect("OtherInfo encodes into a buffer of its own length");

            self.digest.update(&parameters.z);
            self.digest.update(&other_info);
            if self.digest.digest_size() != digest_size {
                self.digest.reset();
                return Err(DhKekError::InvalidDigestSize);
            }
            if self.digest.do_final(&mut digest_output) != digest_size {
                return Err(DhKekError::InvalidDigestSize);
            }
            block.copy_from_slice(&digest_output[..block.len()]);
        }
        Ok(output.len())
    }
}
