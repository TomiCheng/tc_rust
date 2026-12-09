use std::vec::Vec;

use tc_asn1::Asn1Oid;
use tc_zeroize::Zeroize;

use crate::DhKekParams;

/// Owned [`DhKekParams`], ZZ and partyAInfo wiped on drop.
/// [`DhKek`](crate::DhKek) validates ZZ and partyAInfo during `init`.
pub struct DhKekParamsOwned {
    algorithm: Asn1Oid,
    key_size: u32,
    z: Vec<u8>,
    extra_info: Vec<u8>,
}

impl DhKekParamsOwned {
    /// A KEK of `key_size` bits for `algorithm` from ZZ, without `partyAInfo`. Takes the
    /// vector without copying it. Constant time.
    pub const fn new(algorithm: Asn1Oid, key_size: u32, z: Vec<u8>) -> Self {
        Self {
            algorithm,
            key_size,
            z,
            extra_info: Vec::new(),
        }
    }

    /// As [`new`](Self::new), with party A's user keying material in `partyAInfo`. Takes the
    /// vectors without copying them. Constant time.
    pub const fn with_extra_info(
        algorithm: Asn1Oid,
        key_size: u32,
        z: Vec<u8>,
        extra_info: Vec<u8>,
    ) -> Self {
        Self {
            algorithm,
            key_size,
            z,
            extra_info,
        }
    }
}

impl DhKekParams for DhKekParamsOwned {
    /// Constant time: returns the reference without reading it.
    fn algorithm(&self) -> &Asn1Oid {
        &self.algorithm
    }

    /// Constant time.
    fn key_size(&self) -> u32 {
        self.key_size
    }

    /// Constant time: returns the slice without reading it.
    fn z(&self) -> &[u8] {
        &self.z
    }

    /// Constant time: returns the slice without reading it.
    fn extra_info(&self) -> &[u8] {
        &self.extra_info
    }
}

impl Drop for DhKekParamsOwned {
    /// Wipes ZZ and partyAInfo. Constant time with respect to them.
    fn drop(&mut self) {
        self.z.zeroize();
        self.extra_info.zeroize();
    }
}
