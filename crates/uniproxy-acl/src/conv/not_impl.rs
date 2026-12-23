//! Section 7.3.1 converters that are not implemented, listed by name for the parity check.

/// Section 7.3.1 converters that are not implemented, as `name:reason` (one word each).
/// Generated from the keyword table of configuration.txt (lines 22312-22498), minus the names
/// in `TABLE` and `MAP_TABLE`. The parity script reads this list.
pub static NOT_IMPLEMENTED: &[&str] = &[
    "51d.single:vendor-db",
    "aes_cbc_dec:ring-cbc",
    "aes_cbc_enc:ring-cbc",
    "aes_gcm_enc:var-write",
    "da-csv-conv:vendor-db",
    "jwt_decrypt_cert:jwe",
    "jwt_decrypt_jwk:jwe",
    "jwt_decrypt_secret:jwe",
    "map_match:no-c-source",
    "map_match_output:no-c-source",
    "ocsp_check_err_str:openssl",
];
