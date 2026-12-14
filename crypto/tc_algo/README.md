# tc_algo

One way to call every algorithm: digests, ciphers, MACs, signers, key generators and the rest, each
chosen at run time by a name or an OID, after Bouncy Castle C#'s `Org.BouncyCastle.Security`. A
name such as `"AES/GCM/NOPADDING"` from configuration, or an OID read from a certificate, gives the
algorithm behind a trait object, so a program need not know at compile time which one it runs.

```rust
use tc_algo::{AlgoBuilder, AlgoError, DefaultAlgoBuilder};

fn main() -> Result<(), AlgoError> {
    // One entry point for every factory
    let algo = DefaultAlgoBuilder::default().build();
    let hash = algo.digest().calculate_by_name("SHA-256", b"abc")?;
    assert_eq!(hash.len(), 32);
    Ok(())
}
```

Every algorithm is behind a feature, and no feature is on by default: a program builds only the
algorithms it turns on, and a name it did not turn on is an error, not a fallback. The exceptions
are `KEY`, a secret key of any length, and the `NONE` digest, which are always on.

A feature is a crate the algorithms come from, named as the crate without `tc_`: `sha` turns on
SHA-1 and SHA-2, `aes` AES in every mode, `keccak` SHA-3 and SHAKE. A row built of more than one,
as HMAC over SHA-256 or ECDSA on P-256, is there when each feature is on: `macs` and `sha`, or
`ec-signer`, `fp-custom` and `sha`.

## Algorithms

- **[Digest](docs/Digest.md)**: a short fingerprint of any data, the same for the same data and
  different for anything changed, from which the data cannot be found again. Mainstream: SHA-256,
  SHA-384 and SHA-512, SHA-3 and BLAKE3.
- **[XOF](docs/Xof.md)**: a digest of any length that is asked for. Mainstream: SHAKE128 and
  SHAKE256.
- **[Key generation](docs/KeyGeneration.md)**: a new secret key for a cipher or a MAC, drawn from a
  random source. Mainstream: AES-128 and AES-256.
- **[Key pair generation](docs/KeyPairGeneration.md)**: a new public key and private key, the public
  one to share and the private one to keep. Mainstream: RSA of 2048 bits or more, EC on P-256 and
  P-384, Ed25519, X25519, ML-KEM and ML-DSA.
- **[Params generation](docs/ParamsGeneration.md)**: new params for another factory, such as the
  group of a Diffie-Hellman or ElGamal key pair. A standard group is better where one will do.
- **Cipher**: keeps data secret, so that only the holder of the key reads it.
  - **[Block cipher](docs/BlockCipher.md)**: encrypts in blocks, in a mode such as CBC or CTR.
    Mainstream: AES; the others are for formats that name them.
  - **[Stream cipher](docs/StreamCipher.md)**: encrypts byte by byte with a keystream. Mainstream:
    ChaCha20.
  - **[AEAD cipher](docs/AeadCipher.md)**: encrypts and also shows that nothing was changed; the one
    to use for new data. Mainstream: AES-GCM and ChaCha20-Poly1305, and Ascon for small devices.
  - **[Asymmetric cipher](docs/AsymCipher.md)**: encrypts with a public key what only the private
    key decrypts, for short data such as a key. Mainstream: RSA with OAEP. More: [RSA](docs/Rsa.md),
    [ElGamal](docs/ElGamal.md), [Naccache-Stern](docs/NaccacheStern.md), [SM2](docs/Sm2.md)
  - **[IES](docs/IES.md)**: an agreement, a KDF, a MAC and a cipher in one, to encrypt a message of
    any length to a public key. Mainstream: ECIES. More: [ECIES](docs/Ecies.md)
- **[MAC](docs/Mac.md)**: a tag that shows data was not changed and came from someone with the key.
  Mainstream: HMAC-SHA256, AES-CMAC, KMAC and Poly1305.
- **[Signer](docs/Signer.md)**: a signature made with a private key, which anyone with the public
  key can check. Mainstream: ECDSA, Ed25519 and RSA-PSS with SHA-256, and ML-DSA.
- **[DRBG](docs/Drbg.md)**: stretches a little entropy into as many random bytes as wanted.
  Mainstream: HMAC_DRBG over SHA-256 and CTR_DRBG over AES-256.
- **[Key wrap](docs/KeyWrap.md)**: encrypts one key under another, to store or send it. Mainstream:
  AES Key Wrap and AES Key Wrap with Padding.
- **[KDF](docs/Kdf.md)**: derives keys from a shared secret or another key. Mainstream: HKDF over
  SHA-256. More: [HKDF](docs/HKDF-SHA256.md)
- **[KEM](docs/KEM.md)**: gives two sides one secret, using only the public key of one of them.
  Mainstream: ML-KEM-768.
- **[Agreement](docs/Agreement.md)**: two sides, each with a key pair, reach one shared secret.
  Mainstream: X25519 and ECDH on P-256. More: [Diffie-Hellman](docs/Dh.md)
- **[PBE](docs/Pbe.md)**: a key from a password, for encrypting with it. Mainstream: PKCS#12 with
  SHA-256 and AES-CBC.

## The builder

`DefaultAlgoBuilder::default()` starts with every row whose features are on, and three kinds of
call change what `build()` gives:

- `reg_digest`, `reg_cipher`, `reg_signer` and the other `reg_*`, one per factory, add rows: an
  algorithm of your own, or one that replaces a built-in row of the same name.
- `set_policy` and `clear_policy` decide which rows `algorithms()` lists; lookups by name and OID
  still find every row.
- `set_rand` sets the random source that keys, IVs, padding and signatures draw from; it is the
  operating system's by default.

More: [DefaultAlgoBuilder](docs/DefaultAlgoBuilder.md)

## Factories of your own

The factories are traits, so a program can bring its own, for example one backed by a hardware
module, or one that offers a narrower set:

- `Algo`, the root, has one method per factory. Each has a default that finds nothing, so an
  implementation overrides only the factories it serves.
- `AlgoBuilder` has `build()`, which makes an `Algo`; `DefaultAlgoBuilder` is one.
- Each factory is a provider trait, such as `digest::DigestProvider` or `cipher::CipherProvider`,
  with `algorithms()` and lookups by name and OID, `get_by_name` and `get_by_oid` for most and an
  encapsulator and a decapsulator for KEM, and conveniences such as `calculate_by_name` built on
  them.
- Each row is an entry trait, such as `digest::DigestEntry`, over `EntryBase` for its name, aliases
  and OIDs.
- `Policy` decides which rows `algorithms()` lists.

Code written against `&dyn Algo` takes the default factory or one of these alike.
