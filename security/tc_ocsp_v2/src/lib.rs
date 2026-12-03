//! OCSP request and response operations for RFC 6960.
//!
//! Callers supply DER messages and cryptographic factories. Certificate path
//! validation and network transport are handled by the application.

mod error;
mod operations;
mod request;
mod response;

pub use error::OcspError;
pub use request::{
    certificate_id, decode_request, nonce_extension, request_for, sign_request,
    verify_request_signature,
};
pub use response::{
    ResponseValidation, basic_response, decode_response, sign_response, verify_response_signature,
};
