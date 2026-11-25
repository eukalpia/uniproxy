//! Schema validation: every rule has a test that names the error it must produce.

use std::time::Duration;

use uniproxy_stick::{DataType, KeyType, SchemaError, StickTable, TableSchema};

fn base(key_type: KeyType, key_len: usize) -> TableSchema {
    TableSchema {
        name: "t".into(),
        key_type,
        key_len,
        size: 16,
        expire: Duration::from_secs(10),
        nopurge: false,
        peers: false,
        data: vec![],
        gpc_rate_len: 4,
    }
}

#[test]
fn valid_schema_builds() {
    let mut s = base(KeyType::Ip, 0);
    s.data = vec![
        (DataType::ConnRate, Some(10_000)),
        (DataType::HttpReqCnt, None),
        (DataType::Gpc, Some(4)),
        (DataType::GpcRate, Some(1000)),
    ];
    // gpc and gpc_rate together are fine; only gpc0/gpc1 with gpc is a conflict.
    assert_eq!(s.validate(), Ok(()));
    assert!(StickTable::new(s, 2).is_ok());
}

#[test]
fn empty_and_long_names_are_rejected() {
    let mut s = base(KeyType::Ip, 0);
    s.name = String::new();
    assert_eq!(s.validate(), Err(SchemaError::EmptyName));
    s.name = "x".repeat(257);
    assert_eq!(s.validate(), Err(SchemaError::NameTooLong));
}

#[test]
fn zero_size_and_sub_millisecond_expire_are_rejected() {
    let mut s = base(KeyType::Ip, 0);
    s.size = 0;
    assert_eq!(s.validate(), Err(SchemaError::ZeroSize));
    let mut s = base(KeyType::Ip, 0);
    s.expire = Duration::ZERO;
    assert_eq!(s.validate(), Err(SchemaError::ZeroExpire));
}

#[test]
fn fixed_key_types_reject_wrong_explicit_length() {
    assert_eq!(
        base(KeyType::Ip, 3).validate(),
        Err(SchemaError::BadKeyLen(KeyType::Ip))
    );
    assert_eq!(
        base(KeyType::Ipv6, 4).validate(),
        Err(SchemaError::BadKeyLen(KeyType::Ipv6))
    );
    assert_eq!(
        base(KeyType::Integer, 8).validate(),
        Err(SchemaError::BadKeyLen(KeyType::Integer))
    );
    // Zero means "use the type's length" for the fixed types.
    assert_eq!(base(KeyType::Ipv6, 0).validate(), Ok(()));
    assert_eq!(base(KeyType::Ipv6, 16).validate(), Ok(()));
}

#[test]
fn string_and_binary_lengths_are_bounded() {
    assert_eq!(
        base(KeyType::String, 0).validate(),
        Err(SchemaError::BadKeyLen(KeyType::String))
    );
    assert_eq!(
        base(KeyType::String, 1).validate(),
        Err(SchemaError::BadKeyLen(KeyType::String))
    );
    assert_eq!(base(KeyType::String, 2).validate(), Ok(()));
    assert_eq!(
        base(KeyType::Binary, 0).validate(),
        Err(SchemaError::BadKeyLen(KeyType::Binary))
    );
    assert_eq!(base(KeyType::Binary, 1024).validate(), Ok(()));
    assert_eq!(
        base(KeyType::Binary, 1025).validate(),
        Err(SchemaError::BadKeyLen(KeyType::Binary))
    );
}

#[test]
fn rate_types_need_a_period_and_scalars_take_none() {
    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::ConnRate, None)];
    assert_eq!(
        s.validate(),
        Err(SchemaError::MissingArg(DataType::ConnRate))
    );

    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::ConnRate, Some(0))];
    assert_eq!(
        s.validate(),
        Err(SchemaError::PeriodOutOfRange(DataType::ConnRate))
    );

    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::ConnCnt, Some(5))];
    assert_eq!(
        s.validate(),
        Err(SchemaError::UnexpectedArg(DataType::ConnCnt))
    );
}

#[test]
fn arrays_need_a_length_between_one_and_one_hundred() {
    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::Gpc, None)];
    assert_eq!(s.validate(), Err(SchemaError::MissingArg(DataType::Gpc)));
    s.data = vec![(DataType::Gpc, Some(0))];
    assert_eq!(
        s.validate(),
        Err(SchemaError::ArrayLenOutOfRange(DataType::Gpc))
    );
    s.data = vec![(DataType::Gpc, Some(101))];
    assert_eq!(
        s.validate(),
        Err(SchemaError::ArrayLenOutOfRange(DataType::Gpc))
    );
    s.data = vec![(DataType::Gpc, Some(100))];
    assert_eq!(s.validate(), Ok(()));
}

#[test]
fn duplicate_and_unsupported_types_are_rejected() {
    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::ConnCnt, None), (DataType::ConnCnt, None)];
    assert_eq!(
        s.validate(),
        Err(SchemaError::DuplicateData(DataType::ConnCnt))
    );

    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::ServerKey, None)];
    assert_eq!(s.validate(), Err(SchemaError::ServerKeyUnsupported));
}

#[test]
fn haproxy_conflicts_are_rejected() {
    type Case<'a> = (&'a [(DataType, Option<u32>)], &'static str);
    let conflicts: [Case; 3] = [
        (&[(DataType::Gpt, Some(2)), (DataType::Gpt0, None)], "gpt"),
        (&[(DataType::Gpc, Some(2)), (DataType::Gpc0, None)], "gpc"),
        (
            &[
                (DataType::GpcRate, Some(100)),
                (DataType::Gpc0Rate, Some(100)),
            ],
            "gpc_rate",
        ),
    ];
    for (data, what) in conflicts {
        let mut s = base(KeyType::Ip, 0);
        s.data = data.to_vec();
        assert!(
            matches!(s.validate(), Err(SchemaError::Conflict(_))),
            "{what} with its scalar form must conflict"
        );
    }
    // gpc0 and gpc1 together are fine.
    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::Gpc0, None), (DataType::Gpc1, None)];
    assert_eq!(s.validate(), Ok(()));
}

#[test]
fn stick_table_refuses_invalid_schema() {
    let mut s = base(KeyType::Ip, 0);
    s.size = 0;
    assert!(StickTable::new(s, 1).is_err());
}

#[test]
fn gpc_rate_length_is_its_own_argument() {
    let mut s = base(KeyType::Ip, 0);
    s.data = vec![(DataType::GpcRate, Some(1000))];
    s.gpc_rate_len = 0;
    assert_eq!(
        s.validate(),
        Err(SchemaError::ArrayLenOutOfRange(DataType::GpcRate))
    );
    s.gpc_rate_len = 101;
    assert_eq!(
        s.validate(),
        Err(SchemaError::ArrayLenOutOfRange(DataType::GpcRate))
    );
    s.gpc_rate_len = 3;
    s.data = vec![(DataType::GpcRate, None)];
    assert_eq!(
        s.validate(),
        Err(SchemaError::MissingArg(DataType::GpcRate))
    );
}
