# Params generation

`algo.params_generator()` makes new params that other factories take, such as the group of a
Diffie-Hellman or ElGamal key pair. A row gives its params inside `Box<dyn Params>`, and `&*params`
lends them to what takes them as they are.

From a new group to a key pair of that group. The `dh` feature of `tc_algo` has the row of the
example:

```rust,no_run
use tc_algo::params::generate::{DhGroupGenerationParams, DhParameters};
use tc_algo::{AlgoBuilder, AlgoError, DefaultAlgoBuilder};

fn main() -> Result<(), AlgoError> {
    let algo = DefaultAlgoBuilder::default().build();

    // A new 3072-bit group, which is slow: it can take minutes
    let params = DhGroupGenerationParams::new().with_size(3072);
    let group = algo.params_generator().generate_by_name_with("DH_GROUP", &params)?;

    // The group is the input of the key pair generator
    let pair = algo.key_pair_generator().generate_by_name_with("DH", &*group)?;

    let group = group.as_any().downcast_ref::<DhParameters>().expect("a DhParameters");
    let _ = (group.p(), pair);
    Ok(())
}
```

## Algorithms

| Name | Gives | Feature | Params |
|---|---|---|---|
| `DH_GROUP` | [`DhParameters`](KeyPairGeneration/DhParameters.md), for `DH` | `dh` | `DhGroupGenerationParams` |
| `ELGAMAL_GROUP` | [`ElGamalParameters`](KeyPairGeneration/ElGamalParameters.md), for `ELGAMAL` | `elgamal` | `DhGroupGenerationParams` |

Both generate a safe prime `p` = 2`q` + 1 with `g` = 2, after Bouncy Castle's
`DHParametersGenerator` and `ElGamalParametersGenerator`. `DH_GROUP` also sets `q` and the cofactor
`j` = 2; neither sets `l`. They have no OID, and the case of a name does not matter.

**A standard group is better.** Generating one is slow, and RFC 7919 recommends a named group such
as `rfc7919_ffdhe2048` instead, of `dh_groups` or `elgamal_groups` in
`tc_algo::params::generate`. A new group is for a protocol that wants one of its own.

## Params

`init` is optional. Without it a row gives 2048 bits, tested to the certainty 100.
`DhGroupGenerationParams`, from `tc_algo::params::generate`, sets both:

| Method | Setting | Default |
|---|---|---|
| `with_size(size)` | Bits of `p` | 2048 |
| `with_certainty(certainty)` | A composite passes with a probability of at most 2^-certainty | 100 |

Any other type is `InvalidParams`, and so is a size or certainty the generator refuses: `init`
checks them, so bad ones show there and not in `generate`.

## Using it

- `get_by_name` and `get_by_oid` give a `ParamsGenerator`; `generate_by_name` and
  `generate_by_name_with` are the same in one call.
- `generate` can be called again, for another group with the same settings.
- The primes are drawn from the source of `DefaultAlgoBuilder::set_rand`.
- `algorithms()` lists every row that is on.

[Key pair generation](KeyPairGeneration.md)
