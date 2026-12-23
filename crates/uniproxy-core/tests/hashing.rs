//! Тесты `uniproxy_core::hashing`: хеш-функции HAProxy, выбор ключа из запроса,
//! map-based и consistent (chash) выбор сервера.
//!
//! Эталоны выведены из C-кода `reference/haproxy/src`: `hash.c`, `intops.c`, `lb_map.c`,
//! `lb_chash.c`, `backend.c`. Комментарий у каждого вектора показывает вывод.

use std::cell::RefCell;

use proptest::prelude::*;
use uniproxy_core::hashing::{
    BE_WEIGHT_SCALE, ChashRing, HashFunc, MapTable, RDP_COOKIE_NAME, crc32, djb2, full_hash,
    gen_hash, hdr_key, none_hash, rdp_cookie_key, sdbm, uri_key, url_param_key, wt6,
};

/// Детерминированный генератор (splitmix64): тесты воспроизводимы.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
}

fn no_load(_: usize) -> u32 {
    0
}

/// `n` серверов с ключами из генератора и весом 1.
fn servers(n: usize, seed: u64) -> Vec<(u64, u16)> {
    let mut rng = Rng(seed);
    (0..n).map(|_| (rng.next_u64(), 1)).collect()
}

/// Владелец хеша в кольце без нагрузки и без `avoid`.
fn owner(ring: &ChashRing, hash: u32) -> Option<usize> {
    ring.pick(hash, &[], &no_load, None)
}

// ---------------------------------------------------------------------------
// Хеш-функции
// ---------------------------------------------------------------------------

#[test]
fn sdbm_matches_c() {
    // hash.c: hash = c + (hash << 6) + (hash << 16) - hash, начальное значение 0.
    // "": 0.
    // "a": 97.
    // "ab": 98 + (97 << 6) + (97 << 16) - 97 = 98 + 6208 + 6356992 - 97 = 6363201.
    assert_eq!(sdbm(b""), 0);
    assert_eq!(sdbm(b"a"), 97);
    assert_eq!(sdbm(b"ab"), 6_363_201);
}

#[test]
fn djb2_matches_c() {
    // hash.c: начальное 5381, hash = ((hash << 5) + hash) + c, то есть hash * 33 + c.
    // "": 5381.
    // "a": 5381 * 33 + 97 = 177670.
    // "ab": 177670 * 33 + 98 = 5863208.
    assert_eq!(djb2(b""), 5381);
    assert_eq!(djb2(b"a"), 177_670);
    assert_eq!(djb2(b"ab"), 5_863_208);
}

#[test]
fn wt6_matches_c() {
    // hash.c, начальные h0 = 0xa53c965a, h1 = 0x5ca6953a, шаги 6 и 18. Вывод h0 ^ h1.
    // "": 0xa53c965a ^ 0x5ca6953a = 0xf99a0360.
    // "a" (t = 0x61), один проход:
    //   h0 = ~(0xa53c965a ^ 0x61)      = 0x5ac369c4
    //   h1 = ~(0x5ca6953a + 0x61)      = 0xa3596a64
    //   t  = rotl(h1, 6)               = 0xd65a9928   (это новый h0)
    //   h1 = rotl(h0, 18)              = 0xa7116b0d
    //   t  = ((0xd65a ^ 0x6b0d) & 0xffff) = 0xbd57, шаги: step0 = 0x57 & 0x1f = 23, step1 = 0xbd57 >> 11 = 23
    //   выход: 0xd65a9928 ^ 0xa7116b0d = 0x714bf225
    assert_eq!(wt6(b""), 0xf99a_0360);
    assert_eq!(wt6(b"a"), 0x714b_f225);
    // "ab", "abc": значения из того же C-кода (см. отчёт).
    assert_eq!(wt6(b"ab"), 0x12b8_a5f9);
    assert_eq!(wt6(b"abc"), 0x9400_28e8);
    assert_eq!(crc32(b"ab"), 0x9e83_486d);
}

#[test]
fn crc32_matches_standard_check_values() {
    // hash.c: reflected CRC-32 (poly 0xedb88320), начальное ~0, итог ~hash.
    // Это стандартный CRC-32 (zlib/Ethernet), его контрольные значения известны:
    // "" -> 0, "a" -> 0xe8b7be43, "123456789" -> 0xcbf43926.
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"a"), 0xe8b7_be43);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
}

#[test]
fn full_hash_matches_c() {
    // intops.c: Bob Jenkins mixer и умножение на 3221225473 (0xc0000001).
    // Значения сверены компиляцией этого же C-кода (см. отчёт).
    assert_eq!(full_hash(0), FULL_HASH_0);
    assert_eq!(full_hash(1), FULL_HASH_1);
    assert_eq!(full_hash(97), FULL_HASH_97);
    assert_eq!(full_hash(0xffff_ffff), FULL_HASH_MAX);
}

const FULL_HASH_0: u32 = 0xab4e_d927;
const FULL_HASH_1: u32 = 0x3486_81b6;
const FULL_HASH_97: u32 = 0x6d1e_ff97;
const FULL_HASH_MAX: u32 = 0x7e64_c182;

#[test]
fn none_hash_reads_integer_like_read_int64() {
    // backend.c, gen_hash для `none`: read_int64 (знак, десятичные цифры), затем усечение
    // до unsigned int. Нечисловой ключ даёт 0.
    assert_eq!(none_hash(b""), 0);
    assert_eq!(none_hash(b"abc"), 0);
    assert_eq!(none_hash(b"42"), 42);
    assert_eq!(none_hash(b"42x"), 42);
    assert_eq!(none_hash(b"+7"), 7);
    // -1 как long long, затем усечение до 32 бит: 0xffffffff.
    assert_eq!(none_hash(b"-1"), 0xffff_ffff);
    // 2^32 + 42 усекается до 42.
    assert_eq!(none_hash(b"4294967338"), 42);
    // Переполнение u64 насыщается до 2^64-1, усечение даёт 0xffffffff.
    assert_eq!(none_hash(b"99999999999999999999999"), 0xffff_ffff);
}

#[test]
fn gen_hash_applies_function_then_optional_avalanche() {
    // gen_hash: сначала функция, затем full_hash, если включён модификатор avalanche.
    assert_eq!(gen_hash(HashFunc::Sdbm, false, b"ab"), 6_363_201);
    assert_eq!(gen_hash(HashFunc::Sdbm, true, b"a"), full_hash(97));
    assert_eq!(gen_hash(HashFunc::Djb2, false, b"a"), 177_670);
    assert_eq!(gen_hash(HashFunc::Wt6, false, b"a"), 0x714b_f225);
    assert_eq!(gen_hash(HashFunc::Crc32, false, b"a"), 0xe8b7_be43);
    assert_eq!(gen_hash(HashFunc::None, false, b"7"), 7);
    assert_eq!(gen_hash(HashFunc::None, true, b"7"), full_hash(7));
}

// ---------------------------------------------------------------------------
// Выбор ключа из запроса
// ---------------------------------------------------------------------------

#[test]
fn uri_key_table() {
    // backend.c, get_server_uh: режется по '?' (кроме whole), по (depth+1)-му '/' и по len.
    // Путь без `path-only` берётся как есть (caller в backend.c передаёт URI целиком).
    type Case<'a> = (&'a str, bool, Option<usize>, Option<usize>, bool, &'a str);
    let cases: &[Case] = &[
        ("/a/b/c?x=1", false, None, None, false, "/a/b/c"),
        ("/a/b/c?x=1", true, None, None, false, "/a/b/c?x=1"),
        // depth 1: limit = 2, останов на втором '/' (он не входит в ключ).
        ("/a/b/c", false, None, Some(1), false, "/a"),
        ("/a/b/c", false, None, Some(2), false, "/a/b"),
        ("/a/b/c", false, None, Some(3), false, "/a/b/c"),
        ("/a/b/c", false, Some(3), None, false, "/a/"),
        // len и depth: что наступит раньше.
        ("/a/b/c", false, Some(3), Some(2), false, "/a/"),
        ("/a/b/c", false, Some(100), None, false, "/a/b/c"),
        ("", false, None, None, false, ""),
        ("?x=1", false, None, None, false, ""),
        ("/", false, None, None, false, "/"),
        // path-only: ключ начинается с первого '/' пути, authority отбрасывается.
        ("http://h.example/x/y?q=1", false, None, None, true, "/x/y"),
        ("http://h.example", false, None, None, true, ""),
        ("/p/q?z", false, None, None, true, "/p/q"),
        ("https://h/p?q", true, None, None, true, "/p?q"),
        ("http://h/a/b/c", false, None, Some(1), true, "/a"),
    ];
    for &(target, whole, len, depth, path_only, want) in cases {
        assert_eq!(
            uri_key(target.as_bytes(), whole, len, depth, path_only),
            want.as_bytes(),
            "target={target:?} whole={whole} len={len:?} depth={depth:?} path_only={path_only}"
        );
    }
}

#[test]
fn url_param_key_first_occurrence() {
    // backend.c, get_server_ph: первое вхождение `name=` с точным совпадением имени.
    assert_eq!(
        url_param_key(b"a=1&id=42&id=7", b"id"),
        Some("42".as_bytes())
    );
    assert_eq!(url_param_key(b"xid=5&id=9", b"id"), Some("9".as_bytes()));
    assert_eq!(url_param_key(b"flag&id=3", b"id"), Some("3".as_bytes()));
    // Значение содержит '=': берётся всё после первого '=' до '&'.
    assert_eq!(url_param_key(b"id=a=b", b"id"), Some("a=b".as_bytes()));
    // Имя чувствительно к регистру.
    assert_eq!(url_param_key(b"ID=1", b"id"), None);
    assert_eq!(url_param_key(b"idx=1", b"id"), None);
}

#[test]
fn url_param_key_none_cases() {
    // Пустое значение и параметр без '=' дают None: caller откатывается на round-robin.
    assert_eq!(url_param_key(b"id=", b"id"), None);
    assert_eq!(url_param_key(b"id", b"id"), None);
    assert_eq!(url_param_key(b"", b"id"), None);
    assert_eq!(url_param_key(b"id=5", b""), None);
}

#[test]
fn hdr_key_use_domain_only_table() {
    // backend.c, get_server_hh: при use_domain_only берётся часть между последней и
    // предпоследней точкой. Пример из документации: "haproxy.1wt.eu" -> "1wt".
    let cases: &[(&str, bool, &str)] = &[
        ("haproxy.org", true, "haproxy"),
        ("www.haproxy.org", true, "haproxy"),
        ("haproxy.1wt.eu", true, "1wt"),
        ("a.b.c.d", true, "c"),
        ("localhost", true, "localhost"),
        ("a.", true, "a"),
        ("haproxy.org", false, "haproxy.org"),
        ("www.haproxy.org", false, "www.haproxy.org"),
    ];
    for &(value, domain_only, want) in cases {
        assert_eq!(
            hdr_key(value.as_bytes(), domain_only),
            Some(want.as_bytes()),
            "value={value:?} use_domain_only={domain_only}"
        );
    }
}

#[test]
fn hdr_key_empty_value_is_none() {
    // Заголовок отсутствует или пуст: HAProxy откатывается на round-robin.
    assert_eq!(hdr_key(b"", true), None);
    assert_eq!(hdr_key(b"", false), None);
}

/// Payload RDP: 11 байт заголовка TPKT (4) и X.224 (7), затем строка с cookie.
fn rdp_payload(line: &[u8]) -> Vec<u8> {
    let mut v = vec![
        0x03, 0x00, 0x00, 0x2c, 0x27, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    v.extend_from_slice(line);
    v
}

#[test]
fn rdp_cookie_key_finds_mstshash() {
    // payload.c, fetch_rdp_cookie_name: смещение 11, "Cookie:" без учёта регистра,
    // пробелы, имя с '=', значение до "\r\n".
    let p = rdp_payload(b"Cookie: mstshash=alice\r\n");
    assert_eq!(
        rdp_cookie_key(&p, RDP_COOKIE_NAME),
        Some("alice".as_bytes())
    );
    assert_eq!(RDP_COOKIE_NAME, b"mstshash");

    let p = rdp_payload(b"COOKIE:   MSTSHASH=bob\r\n");
    assert_eq!(rdp_cookie_key(&p, RDP_COOKIE_NAME), Some("bob".as_bytes()));
}

#[test]
fn rdp_cookie_key_none_cases() {
    // Нет cookie, чужое имя, пустое значение, нет CRLF, короткий payload: всё None.
    let other = rdp_payload(b"Cookie: foo=bar\r\n");
    assert_eq!(rdp_cookie_key(&other, RDP_COOKIE_NAME), None);

    let empty = rdp_payload(b"Cookie: mstshash=\r\n");
    assert_eq!(rdp_cookie_key(&empty, RDP_COOKIE_NAME), None);

    let unterminated = rdp_payload(b"Cookie: mstshash=carol");
    assert_eq!(rdp_cookie_key(&unterminated, RDP_COOKIE_NAME), None);

    let short = b"\x03\x00\x00\x0b\x06\xe0\x00\x00\x00\x00\x00".to_vec();
    assert_eq!(rdp_cookie_key(&short, RDP_COOKIE_NAME), None);
    assert_eq!(rdp_cookie_key(b"", RDP_COOKIE_NAME), None);

    assert_eq!(
        rdp_cookie_key(&rdp_payload(b"Cookie: mstshash=x\r\n"), b""),
        None
    );
}

// ---------------------------------------------------------------------------
// Map-based выбор
// ---------------------------------------------------------------------------

#[test]
fn map_table_matches_lb_map_c_sequence() {
    // lb_map.c, recalc_server_map для весов 1,2,3 (tot = 6). Для каждого слота:
    // wscore[i] += w[i]; v = (wscore[i] + tot) / tot; берётся максимум v (ничья -> меньший
    // индекс), у выбранного wscore -= tot.
    // Проход: [0,0,0]->[1,2,3] выбран 0 -> [-5,2,3]; [-4,4,6] выбран 2 -> [-4,4,0];
    // [-3,6,3] выбран 1 -> [-3,0,3]; [-2,2,6] выбран 2 -> [-2,2,0];
    // [-1,4,3] выбран 1 -> [-1,-2,3]; [0,0,6] выбран 2.
    let m = MapTable::build(&[1, 2, 3], &[true, true, true]);
    assert_eq!(m.slots(), &[0, 2, 1, 2, 1, 2]);
}

#[test]
fn map_table_reduces_weights_by_gcd() {
    // lb_map.c, init_server_map: pgcd(2,4) = 2, eweight = w / pgcd -> (1,2), как у весов 1,2.
    let reduced = MapTable::build(&[2, 4], &[true, true]);
    let plain = MapTable::build(&[1, 2], &[true, true]);
    assert_eq!(reduced.slots(), plain.slots());
}

#[test]
fn map_distribution_is_proportional_to_weights() {
    let weights = [1u16, 2, 3, 4];
    let m = MapTable::build(&weights, &[true; 4]);
    let tot = 10;

    // Хеши 0..tot*k проходят таблицу k раз: доли точные.
    let k = 10_000;
    let mut count = [0usize; 4];
    for h in 0..(tot * k) as u32 {
        count[m.pick(h).unwrap()] += 1;
    }
    for (i, &w) in weights.iter().enumerate() {
        assert_eq!(count[i], k * usize::from(w), "server {i}");
    }

    // Случайные хеши: хи-квадрат с 3 степенями свободы. Порог 25 (p < 0.0001).
    let mut rng = Rng(7);
    let n = 100_000usize;
    let mut obs = [0f64; 4];
    for _ in 0..n {
        obs[m.pick(rng.next_u32()).unwrap()] += 1.0;
    }
    let chi2: f64 = weights
        .iter()
        .enumerate()
        .map(|(i, &w)| {
            let exp = n as f64 * f64::from(w) / tot as f64;
            (obs[i] - exp).powi(2) / exp
        })
        .sum();
    assert!(chi2 < 25.0, "chi2 = {chi2}");
}

#[test]
fn map_table_skips_down_servers() {
    let m = MapTable::build(&[1, 1, 1], &[true, false, true]);
    assert!(m.slots().iter().all(|&s| s != 1));
    assert_eq!(m.slots().len(), 2);
}

#[test]
fn map_table_none_when_no_server_is_up() {
    assert_eq!(MapTable::build(&[1, 2], &[false, false]).pick(5), None);
    assert_eq!(MapTable::build(&[], &[]).pick(5), None);
    assert_eq!(MapTable::build(&[0, 0], &[true, true]).pick(5), None);
}

// ---------------------------------------------------------------------------
// Consistent hashing (кольцо)
// ---------------------------------------------------------------------------

#[test]
fn ring_has_weight_times_16_points() {
    // lb_chash.c, chash_init_server_tree: lb_nodes_tot = uweight * BE_WEIGHT_SCALE, wmult = 1.
    assert_eq!(BE_WEIGHT_SCALE, 16);
    assert_eq!(ChashRing::build(&[(1, 1)], &[true]).points(), 16);
    assert_eq!(
        ChashRing::build(&[(1, 3), (2, 2)], &[true, true]).points(),
        80
    );
    // Сервер вне набора (down) точек не получает.
    assert_eq!(
        ChashRing::build(&[(1, 3), (2, 2)], &[false, true]).points(),
        32
    );
}

#[test]
fn ring_removal_moves_only_removed_servers_keys() {
    let n = 10;
    let keys = servers(n, 11);
    let all_up = vec![true; n];
    let mut one_down = all_up.clone();
    one_down[4] = false;

    let before = ChashRing::build(&keys, &all_up);
    let after = ChashRing::build(&keys, &one_down);

    let mut rng = Rng(99);
    let total = 100_000usize;
    let mut moved = 0usize;
    for _ in 0..total {
        let h = rng.next_u32();
        let a = owner(&before, h).unwrap();
        let b = owner(&after, h).unwrap();
        if a == 4 {
            moved += 1;
            assert_ne!(b, 4);
        } else {
            // Ключи чужих серверов не двигаются.
            assert_eq!(a, b, "hash {h:#x} moved from {a} to {b}");
        }
    }
    let frac = moved as f64 / total as f64;
    assert!((0.07..=0.13).contains(&frac), "moved fraction {frac}");
}

#[test]
fn ring_addition_moves_keys_only_to_new_server() {
    let keys = servers(10, 23);
    let before = ChashRing::build(&keys, &[true; 10]);

    let mut more = keys.clone();
    more.push((servers(1, 4242)[0].0, 1));
    let after = ChashRing::build(&more, &[true; 11]);

    let mut rng = Rng(5);
    let total = 100_000usize;
    let mut moved = 0usize;
    for _ in 0..total {
        let h = rng.next_u32();
        let a = owner(&before, h).unwrap();
        let b = owner(&after, h).unwrap();
        if a != b {
            moved += 1;
            assert_eq!(b, 10, "key moved to an old server");
        }
    }
    let frac = moved as f64 / total as f64;
    let expected = 1.0 / 11.0;
    assert!(
        (expected - 0.03..=expected + 0.03).contains(&frac),
        "moved fraction {frac}"
    );
}

#[test]
fn ring_owner_does_not_depend_on_position_in_config() {
    // Ключ сервера задаёт позиции точек. Переставив серверы, владельцы по ключу не меняются.
    let keys = servers(8, 77);
    let mut reversed = keys.clone();
    reversed.reverse();
    let a = ChashRing::build(&keys, &[true; 8]);
    let b = ChashRing::build(&reversed, &[true; 8]);

    let mut rng = Rng(3);
    for _ in 0..10_000 {
        let h = rng.next_u32();
        let key_a = keys[owner(&a, h).unwrap()].0;
        let key_b = reversed[owner(&b, h).unwrap()].0;
        assert_eq!(key_a, key_b);
    }
}

#[test]
fn ring_avoid_skips_the_avoided_server() {
    let keys = servers(5, 1);
    let ring = ChashRing::build(&keys, &[true; 5]);
    let mut rng = Rng(8);
    for _ in 0..1000 {
        let h = rng.next_u32();
        let first = owner(&ring, h).unwrap();
        let second = ring.pick(h, &[first], &no_load, None).unwrap();
        assert_ne!(second, first);
    }
}

#[test]
fn ring_none_when_no_server_is_up() {
    assert_eq!(
        ChashRing::build(&[], &[]).pick(1, &[], &no_load, None),
        None
    );
    assert_eq!(
        ChashRing::build(&[(5, 2)], &[false]).pick(1, &[], &no_load, None),
        None
    );
    // Все up серверы в avoid: тоже None.
    assert_eq!(
        ChashRing::build(&[(5, 2)], &[true]).pick(1, &[0], &no_load, None),
        None
    );
}

#[test]
fn bounded_load_spreads_a_hot_key() {
    // Все запросы с одним хешем. Без ограничения все уходят на владельца.
    let keys = servers(10, 31);
    let ring = ChashRing::build(&keys, &[true; 10]);
    let hot = (0u32..)
        .find(|&h| owner(&ring, h) == Some(0))
        .expect("some hash maps to server 0");

    let plain = RefCell::new(vec![0u32; 10]);
    for _ in 0..1000 {
        let s = ring
            .pick(hot, &[], &|i: usize| plain.borrow()[i], None)
            .unwrap();
        plain.borrow_mut()[s] += 1;
    }
    assert_eq!(plain.borrow()[0], 1000);

    // С hash-balance-factor 125: средняя нагрузка 100, предел ceil(100 * 1.25) = 125.
    // Сервер с нагрузкой <= предела может получить ещё один запрос: максимум 126.
    let bounded = RefCell::new(vec![0u32; 10]);
    for _ in 0..1000 {
        let s = ring
            .pick(hot, &[], &|i: usize| bounded.borrow()[i], Some(125))
            .unwrap();
        bounded.borrow_mut()[s] += 1;
    }
    let loads = bounded.borrow();
    assert!(loads.iter().all(|&l| l <= 126), "loads {loads:?}");
    assert!(
        loads.iter().filter(|&&l| l > 0).count() >= 2,
        "loads {loads:?}"
    );
    assert_eq!(loads.iter().sum::<u32>(), 1000);
}

#[test]
fn bounded_load_factor_zero_is_disabled() {
    let keys = servers(4, 9);
    let ring = ChashRing::build(&keys, &[true; 4]);
    let loads = |_: usize| 1_000_000u32;
    let mut rng = Rng(2);
    for _ in 0..100 {
        let h = rng.next_u32();
        assert_eq!(ring.pick(h, &[], &loads, Some(0)), owner(&ring, h));
    }
}

// ---------------------------------------------------------------------------
// Свойства
// ---------------------------------------------------------------------------

proptest! {
    /// Выбор никогда не паникует, возвращает только up серверы с весом > 0, не из avoid.
    #[test]
    fn ring_pick_returns_only_eligible_servers(
        servers in prop::collection::vec((any::<u64>(), 0u16..=8, any::<bool>(), 0u32..50), 0..20),
        avoid in prop::collection::vec(0usize..25, 0..5),
        hash in any::<u32>(),
        factor in prop::option::of(0u32..300),
    ) {
        let keys: Vec<(u64, u16)> = servers.iter().map(|s| (s.0, s.1)).collect();
        let up: Vec<bool> = servers.iter().map(|s| s.2).collect();
        let ring = ChashRing::build(&keys, &up);
        let loads = |i: usize| servers.get(i).map_or(0, |s| s.3);
        if let Some(i) = ring.pick(hash, &avoid, &loads, factor) {
            prop_assert!(i < servers.len());
            prop_assert!(up[i]);
            prop_assert!(keys[i].1 > 0);
            prop_assert!(!avoid.contains(&i));
        }
    }

    /// Map-выбор никогда не возвращает down сервер или сервер с весом 0.
    #[test]
    fn map_pick_returns_only_up_servers(
        servers in prop::collection::vec((0u16..=8, any::<bool>()), 0..20),
        hash in any::<u32>(),
    ) {
        let weights: Vec<u16> = servers.iter().map(|s| s.0).collect();
        let up: Vec<bool> = servers.iter().map(|s| s.1).collect();
        let table = MapTable::build(&weights, &up);
        if let Some(i) = table.pick(hash) {
            prop_assert!(i < servers.len());
            prop_assert!(up[i]);
            prop_assert!(weights[i] > 0);
        }
    }
}

// ---------------------------------------------------------------------------
// Бенчмарк (запускается вручную)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "benchmark: cargo test -p uniproxy-core --test all -- hashing:: --ignored --nocapture"]
fn bench_chash_pick_100_servers() {
    use std::time::Instant;

    let keys = servers(100, 1234);
    let ring = ChashRing::build(&keys, &[true; 100]);
    let mut rng = Rng(42);
    let hashes: Vec<u32> = (0..1 << 16).map(|_| rng.next_u32()).collect();

    let iters = 5_000_000usize;
    let start = Instant::now();
    let mut acc = 0usize;
    for i in 0..iters {
        let h = hashes[i & 0xffff];
        acc ^= std::hint::black_box(ring.pick(h, &[], &no_load, None)).unwrap_or(0);
    }
    let ns = start.elapsed().as_nanos() as f64 / iters as f64;
    println!(
        "chash pick, 100 servers, {} points: {ns:.1} ns/pick (acc {acc})",
        ring.points()
    );

    let table = MapTable::build(&[1u16; 100], &[true; 100]);
    let start = Instant::now();
    let mut acc = 0usize;
    for i in 0..iters {
        let h = hashes[i & 0xffff];
        acc ^= std::hint::black_box(table.pick(h)).unwrap_or(0);
    }
    let ns = start.elapsed().as_nanos() as f64 / iters as f64;
    println!("map pick, 100 servers: {ns:.1} ns/pick (acc {acc})");
}
