use rand_core::CryptoRng;
use tc_asn1::Asn1Oid;
use tc_asym_cipher::KeyPairGeneratorInit;
use tc_dstu4145::Dstu4145KeyPairGenerator;
use tc_ec_key::EcKeyGenerationParams;
use tc_f2m_curve::{F2mCtCurve, F2mCtPoint};

use crate::generate::{KeyPairGenerator, KeyPairGeneratorEntry};
use crate::params::ec_curves::DSTU4145_CURVES;
use crate::params::generate::EcKeyGenParams;
use crate::{AlgoError, DefaultAlgoContext, EntryBase, ErrorKind, Params};

// The row of DSTU 4145, with the name and aliases of Bouncy Castle's KeyPairGenerator.DSTU4145 in
// Java, as Bouncy Castle C# has none, and the OIDs of its keys, little- then big-endian. Its public
// key is −d·G, where that of EC is d·G, so it is a row of its own, over the curves of DSTU 4145
pub(super) fn dstu4145(context: &DefaultAlgoContext) -> Vec<Box<dyn KeyPairGeneratorEntry>> {
    vec![Box::new(Row {
        aliases: ["DSTU-4145", "DSTU-4145-2002"].map(String::from).to_vec(),
        oids: ["1.2.804.2.1.1.1.1.3.1.1", "1.2.804.2.1.1.1.1.3.1.1.1.1"]
            .iter()
            .map(|dotted| dotted.parse().expect("a valid OID"))
            .collect(),
        rand: context.rand(),
    })]
}

struct Row {
    aliases: Vec<String>,
    oids: Vec<Asn1Oid>,
    rand: fn() -> Box<dyn CryptoRng>,
}

impl EntryBase for Row {
    fn name(&self) -> &str {
        "DSTU4145"
    }

    fn aliases(&self) -> &[String] {
        &self.aliases
    }

    fn oids(&self) -> &[Asn1Oid] {
        &self.oids
    }
}

impl KeyPairGeneratorEntry for Row {
    fn create(&self) -> Box<dyn KeyPairGenerator> {
        Box::new(Dstu4145 {
            rand: (self.rand)(),
            g: None,
        })
    }
}

// Its params are an EcKeyGenParams of a curve of DSTU 4145, by OID; generate needs init
struct Dstu4145 {
    rand: Box<dyn CryptoRng>,
    g: Option<F2mCtPoint<'static>>,
}

impl tc_asym_cipher::KeyPairGenerator for Dstu4145 {
    type PublicKey = Box<dyn Params>;
    type PrivateKey = Box<dyn Params>;
    type Error = AlgoError;

    fn generate_key_pair(&mut self) -> Result<(Box<dyn Params>, Box<dyn Params>), AlgoError> {
        let g = self
            .g
            .clone()
            .ok_or(AlgoError::new(ErrorKind::NotInitialized))?;
        let mut generator =
            Dstu4145KeyPairGenerator::<&'static F2mCtCurve, _>::new(self.rand.as_mut());
        generator
            .init(&EcKeyGenerationParams::new(g))
            .map_err(|error| AlgoError::with_source(ErrorKind::InvalidParams, error))?;
        let (public, private) = tc_asym_cipher::KeyPairGenerator::generate_key_pair(&mut generator)
            .map_err(|error| AlgoError::with_source(ErrorKind::InvalidParams, error))?;
        Ok((Box::new(public), Box::new(private)))
    }
}

impl KeyPairGeneratorInit<dyn Params> for Dstu4145 {
    type Error = AlgoError;

    fn init(&mut self, params: &dyn Params) -> Result<(), AlgoError> {
        self.g = None;
        let curve = params
            .as_any()
            .downcast_ref::<EcKeyGenParams>()
            .and_then(EcKeyGenParams::named_curve)
            .ok_or(AlgoError::new(ErrorKind::InvalidParams))?;
        let (_, g) = DSTU4145_CURVES
            .iter()
            .find(|(oid, _)| *oid == curve.oid)
            .ok_or(AlgoError::new(ErrorKind::InvalidParams))?;
        self.g = Some(g());
        Ok(())
    }
}

impl KeyPairGenerator for Dstu4145 {}
