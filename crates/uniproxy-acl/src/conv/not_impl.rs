//! Section 7.3.1 converters that are not implemented, listed by name for the parity check.

/// Section 7.3.1 converters that are not implemented, as `name:reason` (one word each).
/// Generated from the keyword table of configuration.txt (lines 22312-22498), minus the names
/// in `TABLE` and `MAP_TABLE`. The parity script reads this list.
pub static NOT_IMPLEMENTED: &[&str] = &[
    "51d.single:vendor-db",
    "aes_cbc_dec:ring-cbc",
    "aes_cbc_enc:ring-cbc",
    "aes_gcm_enc:var-write",
    "capture-req:capture",
    "capture-res:capture",
    "curve2name:openssl",
    "da-csv-conv:vendor-db",
    "debug:debug-sink",
    "fe_exists:runtime-state",
    "jwt_decrypt_cert:jwe",
    "jwt_decrypt_jwk:jwe",
    "jwt_decrypt_secret:jwe",
    "jwt_verify:crt-store",
    "jwt_verify_cert:crt-store",
    "map_match:acl-match",
    "map_match_output:acl-match",
    "mqtt_field_value:mqtt-parser",
    "mqtt_is_valid:mqtt-parser",
    "ocsp_check_err_str:openssl",
    "rfc7239_field:rfc7239-parser",
    "rfc7239_is_valid:rfc7239-parser",
    "rfc7239_n2nn:rfc7239-parser",
    "rfc7239_n2np:rfc7239-parser",
    "rfc7239_nn:rfc7239-parser",
    "rfc7239_np:rfc7239-parser",
    "set-var:var-write",
    "srv_is_up:runtime-state",
    "srv_queue:runtime-state",
    "unset-var:var-write",
    "when:acl-condition",
    "x509_v_err_str:openssl",
];
