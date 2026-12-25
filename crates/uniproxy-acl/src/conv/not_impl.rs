//! Section 7.3.1 converters that are not implemented, listed by name for the parity check.

/// Section 7.3.1 converters that are not implemented, as `name:reason` (one word each).
/// Generated from the keyword table of configuration.txt (lines 22312-22498), minus the names
/// in `TABLE` and `MAP_TABLE`. The parity script reads this list.
pub static NOT_IMPLEMENTED: &[&str] = &[
    "51d.single:vendor-db",
    "da-csv-conv:vendor-db",
    "jwt_decrypt_cert:rsa-or-ecdh-key",
    "map_match:no-c-source",
    "map_match_output:no-c-source",
];
