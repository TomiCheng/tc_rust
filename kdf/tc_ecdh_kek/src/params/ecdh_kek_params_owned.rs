use std::vec::Vec;

use tc_asn1_x509::alg::AlgorithmIdentifier;
use tc_zeroize::Zeroize;

use crate::EcdhKekParams;

/// Owned [`EcdhKekParams`], the secret and the user keying material wiped on
/// drop. Nothing is checked here, and the functions accept any parameters in
/// `init`, as BC does.
pub struct EcdhKekParamsOwned {
    key_info: AlgorithmIdentifier,
    key_size: u32,
    secret: Vec<u8>,
    extra_info: Vec<u8>,
}

impl EcdhKekParamsOwned {
    /// A KEK of `key_size` bits for `key_info` from `secret`, without user
    /// keying material. Takes the vector without copying it. Constant time.
    pub const fn new(key_info: AlgorithmIdentifier, key_size: u32, secret: Vec<u8>) -> Self {
        Self {
            key_info,
            key_size,
            secret,
            extra_info: Vec::new(),
        }
    }

    /// As [`new`](Self::new), with the sender's user keying material. Takes the
    /// vectors without copying them. Constant time.
    pub const fn with_extra_info(
        key_info: AlgorithmIdentifier,
        key_size: u32,
        secret: Vec<u8>,
        extra_info: Vec<u8>,
    ) -> Self {
        Self {
            key_info,
            key_size,
            secret,
            extra_info,
        }
    }
}

impl EcdhKekParams for EcdhKekParamsOwned {
    /// Constant time: returns the reference without reading it.
    fn key_info(&self) -> &AlgorithmIdentifier {
        &self.key_info
    }

    /// Constant time.
    fn key_size(&self) -> u32 {
        self.key_size
    }

    /// Constant time: returns the slice without reading it.
    fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// Constant time: returns the slice without reading it.
    fn extra_info(&self) -> &[u8] {
        &self.extra_info
    }
}

impl Drop for EcdhKekParamsOwned {
    /// Wipes the secret and the user keying material. Constant time with
    /// respect to them.
    fn drop(&mut self) {
        self.secret.zeroize();
        self.extra_info.zeroize();
    }
}
