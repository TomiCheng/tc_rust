use tc_asn1_v2::Asn1Oid;

use crate::xof::{Xof, XofEntry};
use crate::{AlgoError, Params};

pub trait XofProvider: Send + Sync {
    fn algorithms(&self) -> Box<dyn Iterator<Item = &dyn XofEntry> + '_>;

    fn get_by_name(&self, name: &str) -> Result<Box<dyn Xof>, AlgoError>;

    fn get_by_oid(&self, oid: &Asn1Oid) -> Result<Box<dyn Xof>, AlgoError>;

    fn calculate_by_name(
        &self,
        name: &str,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_name(name)?, None, input, len)
    }

    fn calculate_by_oid(
        &self,
        oid: &Asn1Oid,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_oid(oid)?, None, input, len)
    }

    fn calculate_by_name_with(
        &self,
        name: &str,
        params: &dyn Params,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_name(name)?, Some(params), input, len)
    }

    fn calculate_by_oid_with(
        &self,
        oid: &Asn1Oid,
        params: &dyn Params,
        input: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, AlgoError> {
        calculate(self.get_by_oid(oid)?, Some(params), input, len)
    }
}

fn calculate(
    mut xof: Box<dyn Xof>,
    params: Option<&dyn Params>,
    input: &[u8],
    len: usize,
) -> Result<Vec<u8>, AlgoError> {
    if let Some(params) = params {
        xof.init(params)?;
    }
    xof.try_update(input)?;
    xof.finalize_len(len)
}
