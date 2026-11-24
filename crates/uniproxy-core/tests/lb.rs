//! Тесты пула серверов и балансировки (этап 1, задача 4). Без сети.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use uniproxy_core::lb::{Algo, Lease, Picker, Pool};

fn sa(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn client(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32.wrapping_add(i)))
}

fn pool(servers: &[(u16, u16, bool)], algo: Algo) -> Arc<Pool> {
    let list = servers
        .iter()
        .map(|&(port, weight, backup)| (sa(port), weight, backup))
        .collect();
    Pool::new(list, algo)
}

/// Выбор без учёта клиента и без `avoid`; лизу сразу отпускаем.
fn index_of(picker: &Picker) -> usize {
    let lease = picker.pick(client(0), &[]).expect("expected a server");
    lease.index()
}

#[test]
fn round_robin_respects_weights() {
    let p = pool(
        &[(1001, 5, false), (1002, 1, false), (1003, 1, false)],
        Algo::RoundRobin,
    );
    let picker = p.picker(0);

    let mut counts = [0usize; 3];
    let mut seq = Vec::new();
    for _ in 0..7000 {
        let i = index_of(&picker);
        counts[i] += 1;
        seq.push(i);
    }
    assert_eq!(counts, [5000, 1000, 1000]);

    // Smooth: вес 5 не даёт 5 одинаковых подряд.
    let mut run = 1;
    let mut max_run = 1;
    for w in seq.windows(2) {
        if w[0] == w[1] {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 1;
        }
    }
    assert!(max_run < 5, "max run of identical picks: {max_run}");
}

#[test]
fn round_robin_threads_start_at_different_servers() {
    let p = pool(
        &[(1001, 1, false), (1002, 1, false), (1003, 1, false)],
        Algo::RoundRobin,
    );
    let first0 = index_of(&p.picker(0));
    let first1 = index_of(&p.picker(1));
    assert_ne!(first0, first1);
}

#[test]
fn least_conn_prefers_fewest_active_by_weight() {
    let p = pool(&[(1001, 1, false), (1002, 2, false)], Algo::LeastConn);
    let picker = p.picker(0);

    // 3 соединения на A (вес 1) и 2 на B (вес 2): active/weight = 3 против 1.
    let mut held: Vec<Lease> = Vec::new();
    for _ in 0..3 {
        held.push(picker.pick(client(0), &[1]).expect("A"));
    }
    for _ in 0..2 {
        held.push(picker.pick(client(0), &[0]).expect("B"));
    }
    assert_eq!(p.servers()[0].active(), 3);
    assert_eq!(p.servers()[1].active(), 2);

    let next = picker.pick(client(0), &[]).expect("some server");
    assert_eq!(next.index(), 1);
}

#[test]
fn lease_drop_decrements_active() {
    let p = pool(&[(1001, 1, false)], Algo::RoundRobin);
    let picker = p.picker(0);

    let lease = picker.pick(client(0), &[]).expect("lease");
    assert_eq!(p.servers()[0].active(), 1);
    assert_eq!(lease.server().addr, sa(1001));
    drop(lease);
    assert_eq!(p.servers()[0].active(), 0);
}

#[test]
fn down_servers_are_skipped_and_backup_used_only_when_all_primary_down() {
    // Два основных и один backup.
    let p = pool(
        &[(1001, 1, false), (1002, 1, false), (1003, 1, true)],
        Algo::RoundRobin,
    );
    let picker = p.picker(0);
    let s = p.servers();

    // Оба основных живы: backup не выбирается.
    for _ in 0..20 {
        assert_ne!(index_of(&picker), 2);
    }

    // Один основной лёг: только второй.
    s[0].set_up(false);
    for _ in 0..20 {
        assert_eq!(index_of(&picker), 1);
    }

    // Оба основных легли: только backup.
    s[1].set_up(false);
    for _ in 0..20 {
        assert_eq!(index_of(&picker), 2);
    }

    // Основной вернулся: backup снова не нужен.
    s[0].set_up(true);
    for _ in 0..20 {
        assert_ne!(index_of(&picker), 2);
    }
}

#[test]
fn all_down_returns_none() {
    let p = pool(&[(1001, 1, false), (1002, 1, true)], Algo::RoundRobin);
    for s in p.servers() {
        s.set_up(false);
    }
    assert!(p.picker(0).pick(client(0), &[]).is_none());
}

#[test]
fn avoid_list_is_respected() {
    let p = pool(
        &[(1001, 1, false), (1002, 1, false), (1003, 1, false)],
        Algo::RoundRobin,
    );
    let picker = p.picker(0);
    for _ in 0..50 {
        let lease = picker.pick(client(0), &[0]).expect("lease");
        assert_ne!(lease.index(), 0);
    }
}

#[test]
fn avoid_all_returns_none() {
    let p = pool(&[(1001, 1, false), (1002, 1, false)], Algo::RoundRobin);
    assert!(p.picker(0).pick(client(0), &[0, 1]).is_none());
}

#[test]
fn source_is_stable_and_moves_only_affected_clients() {
    // Веса 1/2/3/4: доли должны быть около 10/20/30/40 %.
    let p = pool(
        &[
            (1001, 1, false),
            (1002, 2, false),
            (1003, 3, false),
            (1004, 4, false),
        ],
        Algo::Source,
    );
    let n = 10_000u32;
    let picker0 = p.picker(0);
    let picker1 = p.picker(1);

    let before: Vec<usize> = (0..n)
        .map(|i| {
            let a = picker0.pick(client(i), &[]).expect("a").index();
            let b = picker1.pick(client(i), &[]).expect("b").index();
            assert_eq!(
                a, b,
                "the same client must map to the same server on every thread"
            );
            a
        })
        .collect();

    let mut counts = [0usize; 4];
    for &i in &before {
        counts[i] += 1;
    }
    let expected = [0.10, 0.20, 0.30, 0.40];
    for (k, &c) in counts.iter().enumerate() {
        let share = c as f64 / n as f64;
        assert!(
            (share - expected[k]).abs() <= 0.05,
            "server {k}: share {share:.4}, expected {:.2}",
            expected[k]
        );
    }

    // Сервер 0 уходит: его клиенты переезжают, остальные не двигаются.
    p.servers()[0].set_up(false);
    for i in 0..n {
        let after = picker0.pick(client(i), &[]).expect("a").index();
        assert_ne!(after, 0);
        if before[i as usize] != 0 {
            assert_eq!(
                after, before[i as usize],
                "client {i} moved although its server is up"
            );
        }
    }
}

#[test]
fn random_respects_weights_roughly() {
    let p = pool(&[(1001, 3, false), (1002, 1, false)], Algo::Random);
    let picker = p.picker(0);
    let total = 40_000usize;
    let mut first = 0usize;
    for _ in 0..total {
        if index_of(&picker) == 0 {
            first += 1;
        }
    }
    let share = first as f64 / total as f64;
    assert!(
        (share - 0.75).abs() <= 0.02,
        "share of weight-3 server: {share:.4}"
    );
}

#[test]
fn first_picks_first_up_in_order() {
    let p = pool(
        &[(1001, 1, false), (1002, 1, false), (1003, 1, false)],
        Algo::First,
    );
    let picker = p.picker(0);
    let s = p.servers();
    assert_eq!(index_of(&picker), 0);
    s[0].set_up(false);
    assert_eq!(index_of(&picker), 1);
    s[1].set_up(false);
    assert_eq!(index_of(&picker), 2);
    s[0].set_up(true);
    assert_eq!(index_of(&picker), 0);
}

#[test]
fn pool_is_send_sync_and_picker_is_not() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Pool>();
    assert_send_sync::<Arc<Pool>>();

    // Picker не Send: проверяем ambiguity-трюком, который не компилируется, если тип Send.
    trait AmbiguousIfSend<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSend<()> for T {}
    impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}
    let _ = <Picker as AmbiguousIfSend<_>>::some_item;
}

// ---- added in review ----

#[test]
fn retry_avoid_does_not_reset_round_robin() {
    let pool = Pool::new(
        (1..=3).map(|i| (format!("10.0.0.{i}:80").parse().unwrap(), 1, false)).collect(),
        Algo::RoundRobin,
    );
    let p = pool.picker(0);
    let ip: IpAddr = "1.2.3.4".parse().unwrap();
    let mut first = [0usize; 3];
    for _ in 0..300 {
        // Every connection retries once: the first pick failed.
        let a = p.pick(ip, &[]).unwrap();
        first[a.index()] += 1;
        let b = p.pick(ip, &[a.index()]).unwrap();
        assert_ne!(a.index(), b.index());
    }
    for c in first {
        assert!((80..=120).contains(&c), "first picks not spread: {first:?}");
    }
}

#[test]
fn all_primaries_avoided_falls_back_to_backup() {
    let pool = Pool::new(
        vec![
            ("10.0.0.1:80".parse().unwrap(), 1, false),
            ("10.0.0.2:80".parse().unwrap(), 1, false),
            ("10.0.0.9:80".parse().unwrap(), 1, true),
        ],
        Algo::RoundRobin,
    );
    let p = pool.picker(0);
    let l = p.pick("1.2.3.4".parse().unwrap(), &[0, 1]).expect("backup must be tried");
    assert_eq!(l.index(), 2);
    assert!(p.pick("1.2.3.4".parse().unwrap(), &[0, 1, 2]).is_none());
}

#[test]
fn source_mapping_survives_reordering_servers() {
    let addrs: Vec<SocketAddr> = (1..=4).map(|i| format!("10.0.0.{i}:80").parse().unwrap()).collect();
    let a = Pool::new(addrs.iter().map(|&a| (a, 1, false)).collect(), Algo::Source);
    let b = Pool::new(addrs.iter().rev().map(|&a| (a, 1, false)).collect(), Algo::Source);
    let (pa, pb) = (a.picker(0), b.picker(0));
    for i in 0..2000u32 {
        let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i * 7919));
        let sa = pa.pick(ip, &[]).unwrap().server().addr;
        let sb = pb.pick(ip, &[]).unwrap().server().addr;
        assert_eq!(sa, sb, "client {ip} moved after reordering");
    }
}
