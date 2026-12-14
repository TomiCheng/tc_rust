#![allow(
    dead_code,
    unused_imports,
    reason = "a wrap feature on without its cipher has no rows"
)]

use super::row::row;
use crate::DefaultAlgoContext;
use crate::wrap::WrapperEntry;

// The CMS key wraps of RFC 3217, by the names, aliases and OIDs of Bouncy Castle's WrapperUtilities:
// DESEDEWRAP over Triple DES and RC2WRAP over RC2, each with a SHA-1 check and a random IV unless the
// params have one. A row needs the feature of its wrap and of its cipher
pub(super) fn rfc3217(context: &DefaultAlgoContext) -> Vec<Box<dyn WrapperEntry>> {
    #[allow(unused_mut, reason = "empty when no cipher is on")]
    let mut rows: Vec<Box<dyn WrapperEntry>> = Vec::new();
    #[allow(unused_variables, reason = "unused when no cipher is on")]
    let rand = context.rand();

    #[cfg(all(feature = "des-wrap", feature = "des"))]
    rows.push(row(
        "DESEDEWRAP",
        &["TDEAWRAP", "DESEDERFC3217WRAP"],
        &["1.2.840.113549.1.9.16.3.6"],
        Box::new(move || -> Box<dyn crate::wrap::Wrapper> {
            Box::new(super::row::RowWrap::<_, super::row::WrapKey>::new(
                tc_des_wrap::DesEdeWrapEngine::new(rand()),
            ))
        }),
    ));
    #[cfg(all(feature = "rc2-wrap", feature = "rc-cipher"))]
    rows.push(row(
        "RC2WRAP",
        &[],
        &["1.2.840.113549.1.9.16.3.7"],
        Box::new(move || -> Box<dyn crate::wrap::Wrapper> {
            Box::new(
                super::row::RowWrap::<_, tc_rc2_wrap::Rc2WrapParamsOwned>::new(
                    tc_rc2_wrap::Rc2WrapEngine::new(rand()),
                ),
            )
        }),
    ));

    rows
}

#[cfg(all(
    test,
    feature = "des-wrap",
    feature = "des",
    feature = "rc2-wrap",
    feature = "rc-cipher"
))]
mod tests {
    use tc_block_modes::ParamsWithIvOwned;

    use crate::params::key::{KeyOwned, Rc2ParamsOwned};
    use crate::{AlgoBuilder, DefaultAlgoBuilder, ErrorKind};

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    // The vectors of tc_des_wrap and tc_rc2_wrap: Bouncy Castle's for Triple DES, RFC 3217's for RC2
    const DES_KEK: &str = "255e0d1c07b646dfb3134cc843ba8aa71f025b7c0838251f";
    const DES_KEY: &str = "2923bf85e06dd6ae529149f1f1bae9eab3a7da3d860d3e98";
    const DES_WRAPPED: &str =
        "690107618ef092b3b48ca1796b234ae9fa33ebb4159604037db5d6a84eb3aac2768c632775a467d4";
    const RC2_KEK: &str = "fd04fd08060707fb0003fefffd02fe05";
    const RC2_KEY: &str = "b70a25fbc9d86a86050ce0d711ead4d9";
    const RC2_WRAPPED: &str =
        "70e699fb5701f7833330fb71e87c85a420bdc99af05d22af5a0e48d35f3138986cbaafb4b28d4f35";

    #[test]
    fn desede_wrap_unwraps_the_known_vector_by_name_alias_and_oid() {
        let algo = DefaultAlgoBuilder::default().build();
        let wrappers = algo.wrap();
        let kek = KeyOwned::new(hex(DES_KEK));

        for name in ["DESEDEWRAP", "tdeawrap", "DESEDERFC3217WRAP"] {
            let key = wrappers.unwrap_by_name(name, &kek, &hex(DES_WRAPPED));
            assert_eq!(key.unwrap(), hex(DES_KEY), "{name}");
        }
        let oid = "1.2.840.113549.1.9.16.3.6".parse().unwrap();
        let key = wrappers.unwrap_by_oid(&oid, &kek, &hex(DES_WRAPPED));
        assert_eq!(key.unwrap(), hex(DES_KEY));
    }

    #[test]
    fn rc2_wrap_unwraps_the_rfc_vector_with_the_effective_key_size_of_its_params() {
        let algo = DefaultAlgoBuilder::default().build();
        let wrappers = algo.wrap();
        let kek = Rc2ParamsOwned::with_effective_key_bits(hex(RC2_KEK), 40);

        let key = wrappers.unwrap_by_name("RC2WRAP", &kek, &hex(RC2_WRAPPED));
        assert_eq!(key.unwrap(), hex(RC2_KEY));
        let oid = "1.2.840.113549.1.9.16.3.7".parse().unwrap();
        let key = wrappers.unwrap_by_oid(&oid, &kek, &hex(RC2_WRAPPED));
        assert_eq!(key.unwrap(), hex(RC2_KEY));

        // A KeyOwned takes the full length as the effective size, 128 bits here, so the check fails
        let full = KeyOwned::new(hex(RC2_KEK));
        let error = wrappers
            .unwrap_by_name("RC2WRAP", &full, &hex(RC2_WRAPPED))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidCiphertext);
    }

    #[test]
    fn both_wraps_round_trip_with_a_drawn_or_a_given_iv() {
        let algo = DefaultAlgoBuilder::default().build();
        let wrappers = algo.wrap();
        let des = KeyOwned::new(hex(DES_KEK));
        let rc2 = Rc2ParamsOwned::with_effective_key_bits(hex(RC2_KEK), 40);
        let rc2_iv = ParamsWithIvOwned::new(
            Rc2ParamsOwned::with_effective_key_bits(hex(RC2_KEK), 40),
            vec![7; 8],
        );

        let wrapped = wrappers
            .wrap_by_name("DESEDEWRAP", &des, &hex(DES_KEY))
            .unwrap();
        let key = wrappers.unwrap_by_name("DESEDEWRAP", &des, &wrapped);
        assert_eq!(key.unwrap(), hex(DES_KEY));

        for (kek, unwrap_kek) in [(&rc2 as &dyn crate::Params, &rc2), (&rc2_iv, &rc2)] {
            let wrapped = wrappers
                .wrap_by_name("RC2WRAP", kek, &hex(RC2_KEY))
                .unwrap();
            let key = wrappers.unwrap_by_name("RC2WRAP", unwrap_kek, &wrapped);
            assert_eq!(key.unwrap(), hex(RC2_KEY));
        }
    }

    #[test]
    fn desede_wrap_turns_down_a_key_not_a_multiple_of_eight_bytes() {
        let algo = DefaultAlgoBuilder::default().build();
        let kek = KeyOwned::new(hex(DES_KEK));
        let error = algo
            .wrap()
            .wrap_by_name("DESEDEWRAP", &kek, &[0; 20])
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::DataLength);
    }
}
