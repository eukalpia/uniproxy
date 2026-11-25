//! Data type ids, names and encoding classes.
//!
//! The id table is copied from `reference/haproxy/include/haproxy/stick_table-t.h`, the
//! `STKTABLE_DT_*` enum (lines 37 to 63), in enum order. The names are the enum names in
//! lowercase, as used by `show table` and the configuration.

use uniproxy_stick::{DATA_TYPE_COUNT, DataType, StdType};

/// `(id, name)` for every `STKTABLE_DT_*` in `stick_table-t.h`, in enum order.
const HAPROXY_DT: [(u8, &str); 27] = [
    (0, "server_id"),
    (1, "gpt0"),
    (2, "gpc0"),
    (3, "gpc0_rate"),
    (4, "conn_cnt"),
    (5, "conn_rate"),
    (6, "conn_cur"),
    (7, "sess_cnt"),
    (8, "sess_rate"),
    (9, "http_req_cnt"),
    (10, "http_req_rate"),
    (11, "http_err_cnt"),
    (12, "http_err_rate"),
    (13, "bytes_in_cnt"),
    (14, "bytes_in_rate"),
    (15, "bytes_out_cnt"),
    (16, "bytes_out_rate"),
    (17, "gpc1"),
    (18, "gpc1_rate"),
    (19, "server_key"),
    (20, "http_fail_cnt"),
    (21, "http_fail_rate"),
    (22, "gpt"),
    (23, "gpc"),
    (24, "gpc_rate"),
    (25, "glitch_cnt"),
    (26, "glitch_rate"),
];

#[test]
fn ids_match_haproxy_enum_order() {
    assert_eq!(usize::from(DATA_TYPE_COUNT), HAPROXY_DT.len());
    for (id, name) in HAPROXY_DT {
        let ty = DataType::from_id(id).unwrap_or_else(|| panic!("id {id} unknown"));
        assert_eq!(ty.id(), id, "id of {name}");
        assert_eq!(ty.name(), name, "name of id {id}");
    }
}

#[test]
fn names_round_trip_and_unknown_ids_are_rejected() {
    for (id, name) in HAPROXY_DT {
        let ty = DataType::from_name(name).unwrap_or_else(|| panic!("name {name} unknown"));
        assert_eq!(ty.id(), id);
    }
    assert_eq!(DataType::from_id(27), None);
    assert_eq!(DataType::from_id(255), None);
    assert_eq!(DataType::from_name("conn_rates"), None);
}

#[test]
fn all_lists_every_type_once_in_id_order() {
    assert_eq!(DataType::ALL.len(), HAPROXY_DT.len());
    for (i, ty) in DataType::ALL.iter().enumerate() {
        assert_eq!(usize::from(ty.id()), i);
    }
}

#[test]
fn encoding_classes_follow_haproxy() {
    assert_eq!(DataType::ServerId.std_type(), StdType::Sint);
    assert_eq!(DataType::Gpt0.std_type(), StdType::Uint);
    assert_eq!(DataType::ConnCnt.std_type(), StdType::Uint);
    assert_eq!(DataType::ConnCur.std_type(), StdType::Uint);
    assert_eq!(DataType::BytesInCnt.std_type(), StdType::Ull);
    assert_eq!(DataType::BytesOutCnt.std_type(), StdType::Ull);
    assert_eq!(DataType::ConnRate.std_type(), StdType::Frqp);
    assert_eq!(DataType::GpcRate.std_type(), StdType::Frqp);
    assert_eq!(DataType::ServerKey.std_type(), StdType::Dict);
}

#[test]
fn rates_arrays_and_local_types_are_flagged() {
    for ty in DataType::ALL {
        assert_eq!(
            ty.is_rate(),
            ty.std_type() == StdType::Frqp,
            "{}",
            ty.name()
        );
    }
    assert!(DataType::Gpt.is_array() && DataType::Gpc.is_array() && DataType::GpcRate.is_array());
    assert!(!DataType::Gpc0.is_array());
    assert!(DataType::ConnCur.is_local());
    assert!(!DataType::ConnCnt.is_local());
}
