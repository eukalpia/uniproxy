//! Table definitions (validation) and the in-memory `TableStore` (update log, expiry, bounds).

use uniproxy_peers::store::{StoreError, TableStore};
use uniproxy_peers::table::{DataSpec, DataType, Freq, KeyType, Scalar, TableDef};

fn def_gpc0(key: KeyType, key_len: usize) -> TableDef {
    TableDef::new(
        "t",
        key,
        key_len,
        10_000,
        vec![DataSpec::new(DataType::Gpc0)],
    )
    .unwrap()
}

#[test]
fn definition_rejects_bad_names_and_keys() {
    assert!(TableDef::new("", KeyType::Str, 4, 1, vec![]).is_err());
    assert!(TableDef::new(&"n".repeat(257), KeyType::Str, 4, 1, vec![]).is_err());
    assert!(TableDef::new("a b", KeyType::Str, 4, 1, vec![]).is_err());
    assert!(TableDef::new("ok", KeyType::Ipv4, 16, 1, vec![]).is_err());
    assert!(TableDef::new("ok", KeyType::Ipv6, 4, 1, vec![]).is_err());
    assert!(TableDef::new("ok", KeyType::Sint, 8, 1, vec![]).is_err());
    assert!(TableDef::new("ok", KeyType::Str, 0, 1, vec![]).is_err());
    assert!(TableDef::new("ok", KeyType::Str, 2048, 1, vec![]).is_err());
    assert!(TableDef::new("ok", KeyType::Str, 4, 0, vec![]).is_err());
    assert!(TableDef::new("ok", KeyType::Ipv4, 4, 1, vec![]).is_ok());
}

#[test]
fn definition_rejects_bad_data_specs() {
    // Dict (server_key) is not supported.
    assert!(
        TableDef::new(
            "t",
            KeyType::Str,
            4,
            1,
            vec![DataSpec::new(DataType::ServerKey)]
        )
        .is_err()
    );
    // Duplicate type.
    assert!(
        TableDef::new(
            "t",
            KeyType::Str,
            4,
            1,
            vec![DataSpec::new(DataType::Gpc0), DataSpec::new(DataType::Gpc0)]
        )
        .is_err()
    );
    // Frequency counter needs a period of at least 1 ms.
    assert!(
        TableDef::new(
            "t",
            KeyType::Str,
            4,
            1,
            vec![DataSpec::new(DataType::Gpc0Rate)]
        )
        .is_err()
    );
    // Arrays: 1..=64 elements. Scalars: exactly 1.
    assert!(
        TableDef::new(
            "t",
            KeyType::Str,
            4,
            1,
            vec![DataSpec::new(DataType::Gpt).with_nbelem(0)]
        )
        .is_err()
    );
    assert!(
        TableDef::new(
            "t",
            KeyType::Str,
            4,
            1,
            vec![DataSpec::new(DataType::Gpt).with_nbelem(65)]
        )
        .is_err()
    );
    assert!(
        TableDef::new(
            "t",
            KeyType::Str,
            4,
            1,
            vec![DataSpec::new(DataType::Gpc0).with_nbelem(2)]
        )
        .is_err()
    );
}

#[test]
fn definition_sorts_data_by_wire_id() {
    let def = TableDef::new(
        "t",
        KeyType::Str,
        4,
        1,
        vec![
            DataSpec::new(DataType::ConnCnt),
            DataSpec::new(DataType::Gpc0),
            DataSpec::new(DataType::ServerId),
        ],
    )
    .unwrap();
    let ids: Vec<u8> = def.data.iter().map(|d| d.ty.id()).collect();
    assert_eq!(ids, [0, 2, 4]);
}

#[test]
fn data_type_ids_match_haproxy_stick_table_enum() {
    // include/haproxy/stick_table-t.h: STKTABLE_DT_* in declaration order.
    assert_eq!(DataType::ServerId.id(), 0);
    assert_eq!(DataType::Gpc0Rate.id(), 3);
    assert_eq!(DataType::ConnCur.id(), 6);
    assert_eq!(DataType::BytesOutCnt.id(), 15);
    assert_eq!(DataType::ServerKey.id(), 19);
    assert_eq!(DataType::Gpt.id(), 22);
    assert_eq!(DataType::GlitchRate.id(), 26);
    assert_eq!(DataType::from_id(27), None);
    assert!(DataType::ConnCur.is_local());
    assert!(!DataType::ConnCnt.is_local());
    assert!(DataType::GpcRate.is_array());
}

#[test]
fn key_types_map_to_wire_numbers() {
    assert_eq!(KeyType::Sint.wire(), 2);
    assert_eq!(KeyType::Ipv4.wire(), 4);
    assert_eq!(KeyType::Ipv6.wire(), 5);
    assert_eq!(KeyType::Str.wire(), 6);
    assert_eq!(KeyType::Bin.wire(), 7);
    assert_eq!(KeyType::from_wire(3), None);
}

#[test]
fn upsert_assigns_increasing_update_ids_and_keeps_one_log_entry_per_key() {
    let mut s = TableStore::new(def_gpc0(KeyType::Str, 8));
    assert_eq!(s.localupdate(), 0);
    let a = s.upsert(0, b"a", vec![vec![Scalar::Uint(1)]]).unwrap();
    let b = s.upsert(0, b"b", vec![vec![Scalar::Uint(2)]]).unwrap();
    assert_eq!((a, b), (1, 2));
    // Updating "a" moves it to the end of the log, as HAProxy re-keys the eb32 node.
    let a2 = s.upsert(0, b"a", vec![vec![Scalar::Uint(3)]]).unwrap();
    assert_eq!(a2, 3);
    assert_eq!(s.next_change_after(0), Some((2, &b"b"[..])));
    assert_eq!(s.next_change_after(2), Some((3, &b"a"[..])));
    assert_eq!(s.next_change_after(3), None);
    assert_eq!(s.len(), 2);
}

#[test]
fn upsert_validates_key_and_value_shapes() {
    let def = TableDef::new(
        "t",
        KeyType::Ipv4,
        4,
        10_000,
        vec![
            DataSpec::new(DataType::Gpc0),
            DataSpec::new(DataType::Gpt).with_nbelem(2),
        ],
    )
    .unwrap();
    let mut s = TableStore::new(def);
    let ok = vec![
        vec![Scalar::Uint(1)],
        vec![Scalar::Uint(2), Scalar::Uint(3)],
    ];
    assert!(matches!(
        s.upsert(0, &[1, 2, 3], ok.clone()),
        Err(StoreError::Shape(_))
    ));
    assert!(matches!(
        s.upsert(0, &[1, 2, 3, 4], vec![ok[0].clone()]),
        Err(StoreError::Shape(_))
    ));
    assert!(matches!(
        s.upsert(0, &[1, 2, 3, 4], vec![vec![Scalar::Sint(1)], ok[1].clone()]),
        Err(StoreError::Shape(_))
    ));
    assert!(matches!(
        s.upsert(0, &[1, 2, 3, 4], vec![ok[0].clone(), vec![Scalar::Uint(1)]]),
        Err(StoreError::Shape(_))
    ));
    assert!(s.upsert(0, &[1, 2, 3, 4], ok).is_ok());
}

#[test]
fn expiry_removes_entries_and_their_log_records() {
    let mut s = TableStore::new(def_gpc0(KeyType::Str, 8));
    s.upsert(0, b"old", vec![vec![Scalar::Uint(1)]]).unwrap();
    s.upsert(5_000, b"new", vec![vec![Scalar::Uint(1)]])
        .unwrap();
    // expire = 10_000 ms: "old" expires at 10_000, "new" at 15_000.
    assert_eq!(s.expire(10_000), 1);
    assert!(s.get(b"old").is_none());
    assert_eq!(s.next_change_after(0), Some((2, &b"new"[..])));
    assert_eq!(s.len(), 1);
}

#[test]
fn capacity_bounds_new_keys_but_not_updates() {
    let mut s = TableStore::with_capacity(def_gpc0(KeyType::Str, 8), 2);
    s.upsert(0, b"a", vec![vec![Scalar::Uint(1)]]).unwrap();
    s.upsert(0, b"b", vec![vec![Scalar::Uint(1)]]).unwrap();
    assert_eq!(
        s.upsert(0, b"c", vec![vec![Scalar::Uint(1)]]),
        Err(StoreError::Full)
    );
    assert!(s.upsert(0, b"a", vec![vec![Scalar::Uint(9)]]).is_ok());
    assert_eq!(s.len(), 2);
}

#[test]
fn snapshot_compares_values_including_frequency_counters() {
    let def = TableDef::new(
        "t",
        KeyType::Str,
        8,
        10_000,
        vec![DataSpec::new(DataType::Gpc0Rate).with_period(1000)],
    )
    .unwrap();
    let mut a = TableStore::new(def.clone());
    let mut b = TableStore::new(def);
    let v = vec![vec![Scalar::Freq(Freq {
        tick_ms: 4,
        curr: 3,
        prev: 1,
    })]];
    a.upsert(0, b"k", v.clone()).unwrap();
    assert_ne!(a.snapshot(), b.snapshot());
    b.upsert(0, b"k", v).unwrap();
    assert_eq!(a.snapshot(), b.snapshot());
}
