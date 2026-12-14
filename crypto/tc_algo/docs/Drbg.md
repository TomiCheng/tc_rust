# DRBG

A deterministic random bit generator stretches a little entropy into as many random bytes as
wanted. It is seeded from a true random source, and from then on its output follows from its state,
so a whole program can draw from one generator without asking the operating system each time. NIST
SP 800-90A defines three kinds, over HMAC, over a hash, and over a block cipher in CTR mode.

A DRBG here is a random source in its own right: it implements `rand_core`'s `TryCryptoRng`, with
`AlgoError` for its errors, and `UnwrapErr` makes it a `CryptoRng` wherever one is wanted. The `drbg` and `sha` features of `tc_algo` have the row of
the example.

```rust
use rand_core::{Rng, TryRng, UnwrapErr};
use tc_algo::params::drbg::DrbgParams;
use tc_algo::{AlgoBuilder, AlgoError, DefaultAlgoBuilder};

fn main() -> Result<(), AlgoError> {
    let algo = DefaultAlgoBuilder::default().build();

    // Seeded when it is created, so it works at once
    let mut drbg = algo.drbg().get_by_name("HMAC/SHA-256")?;
    let number = drbg.try_next_u64()?;
    let mut key = [0; 32];
    drbg.try_fill_bytes(&mut key)?;

    // Seeded again, with a personalization string of its own
    drbg.init(&DrbgParams::new().with_personalization(b"my app v1".to_vec()))?;

    // New entropy, mixed with some input of the caller's
    drbg.reseed(b"additional input")?;

    // Where a CryptoRng is wanted: an error panics instead
    let mut rng = UnwrapErr(drbg);
    let other = rng.next_u64();

    let _ = (number, key, other);
    Ok(())
}
```

## Algorithms

| Name | Features | Security strength | Entropy bytes | Nonce bytes |
|---|---|---|---|---|
| `HMAC/SHA-1` | `drbg` and `sha` | 128 bits | 16 | 8 |
| `HMAC/SHA-224` | `drbg` and `sha` | 192 bits | 24 | 12 |
| `HMAC/SHA-256` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `HMAC/SHA-384` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `HMAC/SHA-512` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `HMAC/SHA-512/224` | `drbg` and `sha` | 192 bits | 24 | 12 |
| `HMAC/SHA-512/256` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `HASH/SHA-1` | `drbg` and `sha` | 128 bits | 16 | 8 |
| `HASH/SHA-224` | `drbg` and `sha` | 192 bits | 24 | 12 |
| `HASH/SHA-256` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `HASH/SHA-384` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `HASH/SHA-512` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `HASH/SHA-512/224` | `drbg` and `sha` | 192 bits | 24 | 12 |
| `HASH/SHA-512/256` | `drbg` and `sha` | 256 bits | 32 | 16 |
| `CTR/AES-128` | `drbg` and `aes` | 128 bits | 16 | 8 |
| `CTR/AES-192` | `drbg` and `aes` | 192 bits | 24 | 12 |
| `CTR/AES-256` | `drbg` and `aes` | 256 bits | 32 | 16 |

- **HMAC_DRBG** and **Hash_DRBG** are over the digests SP 800-90A takes, each at the most security
  strength the digest gives. `HMAC/` or `HASH/` before any other name of the digest finds the row
  too, as `HMAC/SHA256`.
- **CTR_DRBG** is over AES with the derivation function, as Bouncy Castle builds it, at the strength
  of the key. `CTR/AES256` finds the row too.

The case of a name does not matter, and a DRBG has no OID. Bouncy Castle has no names for its DRBGs,
so these are the `Mechanism/Base` of SP 800-90A.

## Params

The rows need no params to work. `init` takes a `DrbgParams`, in `tc_algo::params`, and any other
type is `InvalidParams`:

| Set by | Default |
|---|---|
| `with_nonce` | empty: the nonce bytes of the table are drawn from the random source |
| `with_personalization` | empty |

`init` starts the generator over from new entropy with these, so what it gave before tells nothing
about what it gives after.

## Using it

- **The entropy comes from `DefaultAlgoBuilder::set_rand`**, the operating system's by default. A
  source that gives the same bytes each time makes every generator give the same output, which only
  a test should want.
- **Each `get_by_name` gives a new generator** with new entropy. Keep one and draw from it, rather
  than asking for one for each number.
- **It reseeds by itself.** The row asks SP 800-90A for a long output in pieces of at most 32 KB,
  and reseeds when the generator has given as much as it may between seeds, as Bouncy Castle's
  `SP800SecureRandom` does. Should the generator fail, `try_next_u64` and `try_fill_bytes` give the
  `AlgoError`; under `UnwrapErr` it panics.
- **The random source cannot report an error.** `set_rand` takes a `CryptoRng`, and the default,
  the operating system's, panics if the system cannot give random bytes.
- **For prediction resistance, reseed before you draw.** `reseed` mixes new entropy into the state,
  so an attacker who once learned the state cannot follow it afterwards. `init` does more: it starts
  over.
- **A personalization string tells instances apart**, such as one per application, and need not be
  secret. It is not a seed: the entropy still comes from the random source.
- The state is secret, as it decides every byte to come; the generator under it, `tc_drbg`, wipes
  it on drop.
