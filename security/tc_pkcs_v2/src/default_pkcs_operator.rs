use std::sync::Arc;

use tc_algo_v2::Algo;
use tc_x509_v2::X509Operator;

use crate::PkcsOperator;
use crate::operator::encrypted_private_key_info::{
    DefaultEncryptedPrivateKeyInfoProvider, EncryptedPrivateKeyInfoProvider,
};
use crate::operator::private_key_info::{DefaultPrivateKeyInfoProvider, PrivateKeyInfoProvider};
use crate::pkcs12::Pkcs12Provider;

pub(crate) struct DefaultPkcsOperator {
    pub(crate) algo: Arc<dyn Algo>,
    pub(crate) x509: Arc<dyn X509Operator>,
    pub(crate) private_key_info: DefaultPrivateKeyInfoProvider,
    pub(crate) encrypted_private_key_info: DefaultEncryptedPrivateKeyInfoProvider,
}

impl DefaultPkcsOperator {
    pub(crate) fn new(
        algo: Arc<dyn Algo>,
        x509: Arc<dyn X509Operator>,
        private_key_info: DefaultPrivateKeyInfoProvider,
        encrypted_private_key_info: DefaultEncryptedPrivateKeyInfoProvider,
    ) -> Self {
        Self {
            algo,
            x509,
            private_key_info,
            encrypted_private_key_info,
        }
    }
}

impl PkcsOperator for DefaultPkcsOperator {
    fn private_key_info(&self) -> &dyn PrivateKeyInfoProvider {
        &self.private_key_info
    }

    fn encrypted_private_key_info(&self) -> &dyn EncryptedPrivateKeyInfoProvider {
        &self.encrypted_private_key_info
    }

    fn pkcs12(&self) -> &dyn Pkcs12Provider {
        self
    }
}
