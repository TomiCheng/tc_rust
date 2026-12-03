use std::sync::Arc;

use tc_algo_v2::Algo;
use tc_x509_v2::X509Operator;

use crate::CmsOperator;
use crate::auth_enveloped::AuthEnvelopedDataProvider;
use crate::authenticated::AuthenticatedDataProvider;
use crate::digested::DigestedDataProvider;
use crate::encrypted::EncryptedDataProvider;
use crate::enveloped::EnvelopedDataProvider;
use crate::signed::SignedDataProvider;

pub(crate) struct DefaultCmsOperator {
    pub(crate) algo: Arc<dyn Algo>,
    pub(crate) x509: Arc<dyn X509Operator>,
}

impl DefaultCmsOperator {
    pub(crate) fn new(algo: Arc<dyn Algo>, x509: Arc<dyn X509Operator>) -> Self {
        Self { algo, x509 }
    }
}

impl CmsOperator for DefaultCmsOperator {
    fn signed_data(&self) -> &dyn SignedDataProvider {
        self
    }

    fn enveloped_data(&self) -> &dyn EnvelopedDataProvider {
        self
    }

    fn auth_enveloped_data(&self) -> &dyn AuthEnvelopedDataProvider {
        self
    }

    fn authenticated_data(&self) -> &dyn AuthenticatedDataProvider {
        self
    }

    fn digested_data(&self) -> &dyn DigestedDataProvider {
        self
    }

    fn encrypted_data(&self) -> &dyn EncryptedDataProvider {
        self
    }
}
