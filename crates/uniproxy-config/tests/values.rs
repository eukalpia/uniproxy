//! Таблицы для типизированных значений: длительности, размеры, скорости, адреса,
//! порты, веса, балансировка. Проверяются точные сообщения и подсказки.

use std::net::SocketAddr;
use std::time::Duration;
use uniproxy_addr::UnixAddr;
use uniproxy_config::model::*;
use uniproxy_config::value::{self, ValueError};

fn e(message: &str, hint: Option<&str>) -> ValueError {
    ValueError {
        message: message.to_string(),
        hint: hint.map(str::to_string),
    }
}

#[test]
fn duration_table() {
    let cases: Vec<(&str, Result<Duration, ValueError>)> = vec![
        ("100ms", Ok(Duration::from_millis(100))),
        ("5s", Ok(Duration::from_secs(5))),
        ("1m", Ok(Duration::from_secs(60))),
        ("1h", Ok(Duration::from_secs(3600))),
        (
            "5",
            Err(e(
                "неверная длительность \"5\"",
                Some("укажите единицу: ms, s, m или h, например 5s"),
            )),
        ),
        ("0s", Err(e("длительность должна быть больше 0", None))),
        (
            "05s",
            Err(e("ведущие нули недопустимы: \"05s\"", Some("напишите 5s"))),
        ),
        (
            "5S",
            Err(e(
                "неверная длительность \"5S\"",
                Some("допустимо: 100ms, 5s, 1m, 1h"),
            )),
        ),
        (
            "1.5s",
            Err(e(
                "неверная длительность \"1.5s\"",
                Some("допустимо: 100ms, 5s, 1m, 1h"),
            )),
        ),
        (
            "",
            Err(e(
                "неверная длительность \"\"",
                Some("допустимо: 100ms, 5s, 1m, 1h"),
            )),
        ),
        (
            " 5s",
            Err(e(
                "неверная длительность \" 5s\"",
                Some("допустимо: 100ms, 5s, 1m, 1h"),
            )),
        ),
        (
            "99999999999999999999h",
            Err(e(
                "длительность слишком большая: \"99999999999999999999h\"",
                None,
            )),
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(value::parse_duration(input), expected, "input {input:?}");
    }
}

#[test]
fn size_table() {
    let cases: Vec<(&str, Result<ByteSize, ValueError>)> = vec![
        ("512b", Ok(ByteSize(512))),
        ("16k", Ok(ByteSize(16 * 1024))),
        ("1m", Ok(ByteSize(1024 * 1024))),
        ("2g", Ok(ByteSize(2 * 1024 * 1024 * 1024))),
        ("0k", Err(e("размер должен быть больше 0", None))),
        (
            "16",
            Err(e(
                "неверный размер \"16\"",
                Some("укажите единицу: b, k, m или g, например 16k"),
            )),
        ),
        (
            "16K",
            Err(e(
                "неверный размер \"16K\"",
                Some("допустимо: 512b, 16k, 1m, 2g"),
            )),
        ),
        (
            "1t",
            Err(e(
                "неверный размер \"1t\"",
                Some("допустимо: 512b, 16k, 1m, 2g"),
            )),
        ),
        (
            "016k",
            Err(e(
                "ведущие нули недопустимы: \"016k\"",
                Some("напишите 16k"),
            )),
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(value::parse_size(input), expected, "input {input:?}");
    }
}

#[test]
fn rate_table() {
    let cases: Vec<(&str, Result<RateLimit, ValueError>)> = vec![
        (
            "100/s per ip",
            Ok(RateLimit {
                count: 100,
                period: Period::Second,
                key: RateKey::Ip,
            }),
        ),
        (
            "1000/m per header:x-api-key",
            Ok(RateLimit {
                count: 1000,
                period: Period::Minute,
                key: RateKey::Header("x-api-key".into()),
            }),
        ),
        (
            "10/h per ip",
            Ok(RateLimit {
                count: 10,
                period: Period::Hour,
                key: RateKey::Ip,
            }),
        ),
        (
            "5/s per header:X-Api",
            Ok(RateLimit {
                count: 5,
                period: Period::Second,
                key: RateKey::Header("x-api".into()),
            }),
        ),
        (
            "0/s per ip",
            Err(e("количество запросов должно быть больше 0", None)),
        ),
        (
            "100/s",
            Err(e(
                "неверная скорость \"100/s\"",
                Some("формат: 100/s per ip или 1000/m per header:x-api-key"),
            )),
        ),
        (
            "100/d per ip",
            Err(e(
                "неверная скорость \"100/d per ip\"",
                Some("формат: 100/s per ip или 1000/m per header:x-api-key"),
            )),
        ),
        (
            "100/s per IP",
            Err(e(
                "неверная скорость \"100/s per IP\"",
                Some("формат: 100/s per ip или 1000/m per header:x-api-key"),
            )),
        ),
        (
            "100/s per header:",
            Err(e("неверное имя заголовка \"\"", None)),
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(value::parse_rate(input), expected, "input {input:?}");
    }
}

#[test]
fn address_table() {
    let v6: SocketAddr = "[::1]:5432".parse().unwrap();
    let v4: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let cases: Vec<(&str, Result<Address, ValueError>)> = vec![
        (":80", Ok(Address::Any { port: 80 })),
        ("10.0.0.1:8080", Ok(Address::Ip(v4))),
        ("[::1]:5432", Ok(Address::Ip(v6))),
        (
            "api1:8080",
            Ok(Address::Name {
                host: "api1".into(),
                port: 8080,
            }),
        ),
        (
            "unix:/run/app.sock",
            Ok(Address::Unix(UnixAddr::parse("unix:/run/app.sock").unwrap().unwrap())),
        ),
        (
            "unix:run.sock",
            Err(e(
                "unix-сокет должен задавать абсолютный путь: \"unix:run.sock\"",
                None,
            )),
        ),
        (
            "8080",
            Err(e(
                "неверный адрес \"8080\"",
                Some("формат: host:port, [v6]:port, :port или unix:/путь"),
            )),
        ),
        (
            "::1:80",
            Err(e(
                "неверный адрес \"::1:80\"",
                Some("IPv6 пишется в квадратных скобках: [::1]:80"),
            )),
        ),
        (
            "[::1]",
            Err(e(
                "неверный адрес \"[::1]\"",
                Some("формат: host:port, [v6]:port, :port или unix:/путь"),
            )),
        ),
        (":0", Err(e("порт вне диапазона 1–65535: \"0\"", None))),
        (
            ":65536",
            Err(e("порт вне диапазона 1–65535: \"65536\"", None)),
        ),
        (
            ":08",
            Err(e("ведущие нули недопустимы: \"08\"", Some("напишите 8"))),
        ),
        (
            ":http",
            Err(e(
                "порт должен быть целым числом от 1 до 65535: \"http\"",
                None,
            )),
        ),
        (
            "-bad:80",
            Err(e(
                "неверный адрес \"-bad:80\"",
                Some("формат: host:port, [v6]:port, :port или unix:/путь"),
            )),
        ),
        (
            "",
            Err(e(
                "неверный адрес \"\"",
                Some("формат: host:port, [v6]:port, :port или unix:/путь"),
            )),
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(value::parse_address(input), expected, "input {input:?}");
    }
}

#[test]
fn port_and_weight_table() {
    assert_eq!(value::parse_port("1"), Ok(1));
    assert_eq!(value::parse_port("65535"), Ok(65535));
    assert_eq!(
        value::parse_port("08"),
        Err(e("ведущие нули недопустимы: \"08\"", Some("напишите 8")))
    );
    assert_eq!(
        value::parse_port("65536"),
        Err(e("порт вне диапазона 1–65535: \"65536\"", None))
    );

    assert_eq!(value::parse_weight("1"), Ok(1));
    assert_eq!(value::parse_weight("256"), Ok(256));
    assert_eq!(value::parse_weight("0"), Ok(0));
    assert_eq!(
        value::parse_weight("257"),
        Err(e("вес должен быть от 0 до 256: \"257\"", None))
    );
    assert_eq!(
        value::parse_weight("x"),
        Err(e("вес должен быть целым числом от 0 до 256: \"x\"", None))
    );
    assert_eq!(
        value::parse_weight("01"),
        Err(e("ведущие нули недопустимы: \"01\"", Some("напишите 1")))
    );
}

#[test]
fn balance_table() {
    let cases: Vec<(&str, Result<Balance, ValueError>)> = vec![
        ("round-robin", Ok(Balance::RoundRobin)),
        ("least-conn", Ok(Balance::LeastConn)),
        ("random", Ok(Balance::Random)),
        ("source", Ok(Balance::Source)),
        ("uri", Ok(Balance::Uri(UriOpts::default()))),
        ("first", Ok(Balance::First)),
        ("header:X-Id", Ok(Balance::Header("x-id".into()))),
        ("header:", Err(e("неверное имя заголовка \"\"", None))),
        (
            "hash",
            Err(e(
                "hash: нужно выражение, например \"hash src\"",
                Some(
                    "допустимо: round-robin, static-rr, least-conn, random [draws N], source, uri [len N] [depth N] [whole] [path-only], url_param:<имя>, header:<имя> или hdr(<имя>) [use_domain_only], first, hash <выражение>, rdp-cookie[(<имя>)] (последние два только в tcp)",
                ),
            )),
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(value::parse_balance(input), expected, "input {input:?}");
    }
}
