#![cfg_attr(feature = "aes", doc = include_str!("../docs/AeadCipher.md"))]
#![cfg_attr(feature = "chacha", doc = include_str!("../docs/StreamCipher.md"))]
#![cfg_attr(feature = "ies", doc = include_str!("../docs/IES.md"))]
#![cfg_attr(all(feature = "ies", feature = "ec-agreement", feature = "fp-custom"), doc = include_str!("../docs/Ecies.md"))]
#![cfg_attr(all(feature = "aes", feature = "rc-cipher"), doc = include_str!("../docs/BlockCipher.md"))]
#![cfg_attr(feature = "rsa", doc = include_str!("../docs/AsymCipher.md"))]
#![cfg_attr(feature = "aes", doc = include_str!("../docs/BlockCipher/AES.md"))]
#![cfg_attr(feature = "aria", doc = include_str!("../docs/BlockCipher/ARIA.md"))]
#![cfg_attr(feature = "blowfish", doc = include_str!("../docs/BlockCipher/Blowfish.md"))]
#![cfg_attr(feature = "cast", doc = include_str!("../docs/BlockCipher/CAST5.md"))]
#![cfg_attr(feature = "cast", doc = include_str!("../docs/BlockCipher/CAST6.md"))]
#![cfg_attr(feature = "camellia", doc = include_str!("../docs/BlockCipher/Camellia.md"))]
#![cfg_attr(feature = "des", doc = include_str!("../docs/BlockCipher/DES.md"))]
#![cfg_attr(feature = "des", doc = include_str!("../docs/BlockCipher/DESede.md"))]
#![cfg_attr(feature = "dstu7624", doc = include_str!("../docs/BlockCipher/DSTU7624-128.md"))]
#![cfg_attr(feature = "dstu7624", doc = include_str!("../docs/BlockCipher/DSTU7624-256.md"))]
#![cfg_attr(feature = "dstu7624", doc = include_str!("../docs/BlockCipher/DSTU7624-512.md"))]
#![cfg_attr(feature = "gost28147", doc = include_str!("../docs/BlockCipher/GOST28147.md"))]
#![cfg_attr(feature = "misc-block-cipher", doc = include_str!("../docs/BlockCipher/IDEA.md"))]
#![cfg_attr(feature = "misc-block-cipher", doc = include_str!("../docs/BlockCipher/Noekeon.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../docs/BlockCipher/RC2.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../docs/BlockCipher/RC5.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../docs/BlockCipher/RC5-64.md"))]
#![cfg_attr(feature = "rc-cipher", doc = include_str!("../docs/BlockCipher/RC6.md"))]
#![cfg_attr(feature = "misc-block-cipher", doc = include_str!("../docs/BlockCipher/Rijndael.md"))]
#![cfg_attr(feature = "seed", doc = include_str!("../docs/BlockCipher/SEED.md"))]
#![cfg_attr(feature = "sm4", doc = include_str!("../docs/BlockCipher/SM4.md"))]
#![cfg_attr(feature = "serpent", doc = include_str!("../docs/BlockCipher/Serpent.md"))]
#![cfg_attr(feature = "misc-block-cipher", doc = include_str!("../docs/BlockCipher/Skipjack.md"))]
#![cfg_attr(feature = "misc-block-cipher", doc = include_str!("../docs/BlockCipher/TEA.md"))]
#![cfg_attr(feature = "threefish", doc = include_str!("../docs/BlockCipher/Threefish-256.md"))]
#![cfg_attr(feature = "threefish", doc = include_str!("../docs/BlockCipher/Threefish-512.md"))]
#![cfg_attr(feature = "threefish", doc = include_str!("../docs/BlockCipher/Threefish-1024.md"))]
#![cfg_attr(feature = "serpent", doc = include_str!("../docs/BlockCipher/Tnepres.md"))]
#![cfg_attr(feature = "twofish", doc = include_str!("../docs/BlockCipher/Twofish.md"))]
#![cfg_attr(feature = "misc-block-cipher", doc = include_str!("../docs/BlockCipher/XTEA.md"))]

mod algo;
mod cipher_entry;
mod cipher_provider;
mod cipher_trait;
mod default_cipher_provider;
mod empty_cipher_provider;

pub(crate) use algo::{BUILT_IN, CreateRows};
pub use cipher_entry::CipherEntry;
pub use cipher_provider::CipherProvider;
pub use cipher_trait::{Cipher, CipherDirection};
pub(crate) use empty_cipher_provider::EmptyCipherProvider;
pub use tc_buffered_cipher::BufferedCipher;
