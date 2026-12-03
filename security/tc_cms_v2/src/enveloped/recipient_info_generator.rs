use tc_algo_v2::Algo;
use tc_asn1_cms_v2::recipient::RecipientInfo;
use tc_x509_v2::X509Operator;

use crate::CmsError;

// BC 的 RecipientInfoGenerator：把內容加密金鑰交給一個收件人
pub trait RecipientInfoGenerator: Send + Sync {
    fn generate(
        &self,
        algo: &dyn Algo,
        x509: &dyn X509Operator,
        content_key: &[u8],
    ) -> Result<RecipientInfo, CmsError>;
}
