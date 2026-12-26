//! Тесты пула серверов и балансировки (этап 1, задача 4). Без сети.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use uniproxy_core::lb::{Algo, Lease, Picker, Pool};

use crate::support::numbers;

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

/// The credits of the time before a change of the weights must not hide a server that is there.
#[test]
fn a_server_is_found_right_after_the_weights_have_fallen() {
    let p = pool(&[(1001, 256, false), (1002, 256, false), (1003, 1, false)], Algo::RoundRobin);
    let picker = p.picker(0);
    for _ in 0..3 {
        index_of(&picker);
    }
    p.servers().iter().for_each(|s| s.set_weight(1));
    for _ in 0..10 {
        for left in 0..3 {
            let others = numbers(&p, [(left + 1) % 3, (left + 2) % 3]);
            assert_eq!(picker.pick(client(0), &others).map(|l| l.index()), Some(left));
        }
    }
}

/// After a server's weight drops sharply, smooth WRR must immediately resume balanced rotation
/// instead of starving the reduced server for hundreds of requests.
#[test]
fn round_robin_stays_smooth_after_a_weight_drop() {
    let p = pool(&[(1001, 256, false), (1002, 1, false)], Algo::RoundRobin);
    let picker = p.picker(0);
    // Run halfway through the 257-step cycle so server 0 accumulates deep negative credit (-128).
    for _ in 0..128 {
        index_of(&picker);
    }
    p.servers()[0].set_weight(1);
    let next: Vec<usize> = (0..10).map(|_| index_of(&picker)).collect();
    let s0 = next.iter().filter(|&&i| i == 0).count();
    let s1 = next.iter().filter(|&&i| i == 1).count();
    assert_eq!((s0, s1), (5, 5), "weight drop starved server 0: {next:?}");
}

/// Ramping a server's weight upward (as during slowstart) must not reset rotation onto server 0.
#[test]
fn round_robin_does_not_bias_server_zero_when_weights_rise() {
    let p = pool(&[(1001, 10, false), (1002, 10, false), (1003, 1, false)], Algo::RoundRobin);
    let picker = p.picker(0);
    let mut counts = [0usize; 3];
    for step in 1..=20u16 {
        p.servers()[2].set_weight(step);
        counts[index_of(&picker)] += 1;
    }
    // Without resetting to server 0 on each step, server 1 gets roughly as much traffic as server 0.
    assert!(counts[1] >= 5, "server 1 was starved during weight ramp: {counts:?}");
}

/// `set server health stopping`: no new clients, but those that are meant for the server still
/// come to it (persistence and `use_server`), and the state can be lifted again.
#[test]
fn a_stopping_server_takes_no_new_clients_but_keeps_its_own() {
    let p = pool(&[(1001, 1, false), (1002, 1, false)], Algo::RoundRobin);
    let stopping = p.servers()[0].clone();
    stopping.set_stopping(true);
    let picker = p.picker(0);
    for _ in 0..10 {
        assert_eq!(index_of(&picker), 1, "the balancer does not choose it");
    }
    assert!(stopping.is_up() && !stopping.usable() && stopping.takes_its_own());
    let meant = uniproxy_core::lb::Meant::Number(stopping.number());
    assert!(picker.find(meant, &[], false).is_some(), "what is meant for it comes");
    stopping.set_stopping(false);
    assert!((0..4).any(|_| index_of(&picker) == 0), "lifted: the balancer takes it again");
}

/// A server that tracks another one takes its maintenance, and says from whom it has it.
#[test]
fn a_tracking_server_inherits_maintenance_and_names_the_server_it_follows() {
    let p = pool(&[(1001, 1, false), (1002, 1, false)], Algo::RoundRobin);
    let (followed, follower) = (p.servers()[1].clone(), p.servers()[0].clone());
    follower.track(&followed);
    assert!(!follower.inherits_maint());
    followed.set_admin_state(uniproxy_core::lb::AdminState::Maint);
    assert!(follower.inherits_maint() && follower.admin_state() == uniproxy_core::lb::AdminState::Maint);
    assert!(followed.tracked_server().is_none());
    assert_eq!(follower.tracked_server().map(|s| s.number()), Some(followed.number()));
    followed.set_admin_state(uniproxy_core::lb::AdminState::Ready);
    assert!(!follower.inherits_maint());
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
        held.push(picker.pick(client(0), &numbers(&p, [1])).expect("A"));
    }
    for _ in 0..2 {
        held.push(picker.pick(client(0), &numbers(&p, [0])).expect("B"));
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
    assert_eq!(lease.server().addr(), sa(1001).into());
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
    for s in p.servers().iter() {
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
        let lease = picker.pick(client(0), &numbers(&p, [0])).expect("lease");
        assert_ne!(lease.index(), 0);
    }
}

#[test]
fn avoid_all_returns_none() {
    let p = pool(&[(1001, 1, false), (1002, 1, false)], Algo::RoundRobin);
    assert!(p.picker(0).pick(client(0), &numbers(&p, [0, 1])).is_none());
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

    // However its address is written, it is the same client.
    for i in 0..200 {
        let std::net::IpAddr::V4(ip) = client(i) else { panic!("an address of IPv4") };
        let mapped = std::net::IpAddr::V6(ip.to_ipv6_mapped());
        assert_eq!(picker0.pick(mapped, &[]).unwrap().index(), picker0.pick(client(i), &[]).unwrap().index());
    }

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
        let b = p.pick(ip, &[a.server().number()]).unwrap();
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
    let client: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    let l = p.pick(client, &numbers(&pool, [0, 1])).expect("backup must be tried");
    assert_eq!(l.index(), 2);
    assert!(p.pick(client, &numbers(&pool, [0, 1, 2])).is_none());
}

#[test]
fn source_mapping_survives_reordering_servers() {
    let addrs: Vec<SocketAddr> = (1..=4).map(|i| format!("10.0.0.{i}:80").parse().unwrap()).collect();
    let a = Pool::new(addrs.iter().map(|&a| (a, 1, false)).collect(), Algo::Source);
    let b = Pool::new(addrs.iter().rev().map(|&a| (a, 1, false)).collect(), Algo::Source);
    let (pa, pb) = (a.picker(0), b.picker(0));
    for i in 0..2000u32 {
        let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i * 7919));
        let sa = pa.pick(ip, &[]).unwrap().server().addr();
        let sb = pb.pick(ip, &[]).unwrap().server().addr();
        assert_eq!(sa, sb, "client {ip} moved after reordering");
    }
}

/// `random draws N`: among the drawn servers the least loaded wins, so a server that holds
/// connections is chosen less often than the idle one.
#[test]
fn random_draws_prefers_the_less_loaded_server() {
    let p = pool(&[(1001, 1, false), (1002, 1, false), (1003, 1, false)], Algo::RandomDraws(3));
    let busy = p.picker(0);
    // Load servers 1 and 2 (only they are eligible while 0 is avoided).
    let held: Vec<_> = (0..6).filter_map(|_| busy.pick(client(1), &numbers(&p, [0]))).collect();
    assert!(held.iter().all(|l| l.index() != 0));
    let picker = p.picker(1);
    let mut counts = [0usize; 3];
    for _ in 0..3000 {
        if let Some(l) = picker.pick(client(2), &[]) {
            counts[l.index()] += 1;
        }
    }
    assert!(counts[0] > counts[1] && counts[0] > counts[2], "idle server wins most draws: {counts:?}");
    assert!(counts[1] > 0 && counts[2] > 0, "every server is still drawn: {counts:?}");
}

/// Without `allbackups` only the first usable backup server takes traffic; with it, all do.
#[test]
fn allbackups_uses_every_backup_and_default_uses_the_first() {
    use uniproxy_core::lb::PoolOptions;
    let specs = |_| {
        vec![
            uniproxy_core::lb::ServerSpec { backup: true, ..uniproxy_core::lb::ServerSpec::new(sa(2001)) },
            uniproxy_core::lb::ServerSpec { backup: true, ..uniproxy_core::lb::ServerSpec::new(sa(2002)) },
        ]
    };
    let only_first = Pool::with_options(specs(0), Algo::RoundRobin, PoolOptions { allbackups: false, fullconn: None, ..Default::default() });
    let picker = only_first.picker(0);
    let picks: std::collections::HashSet<usize> = (0..20).filter_map(|_| picker.pick(client(3), &[]).map(|l| l.index())).collect();
    assert_eq!(picks, std::collections::HashSet::from([0]), "only the first backup");
    only_first.servers()[0].set_up(false);
    let picks: std::collections::HashSet<usize> = (0..20).filter_map(|_| picker.pick(client(3), &[]).map(|l| l.index())).collect();
    assert_eq!(picks, std::collections::HashSet::from([1]), "the next usable backup when the first is down");

    let all = Pool::with_options(specs(0), Algo::RoundRobin, PoolOptions { allbackups: true, fullconn: None, ..Default::default() });
    let picker = all.picker(0);
    let picks: std::collections::HashSet<usize> = (0..20).filter_map(|_| picker.pick(client(3), &[]).map(|l| l.index())).collect();
    assert_eq!(picks, std::collections::HashSet::from([0, 1]), "allbackups spreads over both");
}

/// `minconn` with `fullconn`: the limit ramps from `minconn` to `max_connections` as the pool's
/// load grows towards `fullconn`.
#[test]
fn minconn_ramps_the_limit_with_the_pool_load() {
    use uniproxy_core::lb::PoolOptions;
    let spec = uniproxy_core::lb::ServerSpec { max_connections: Some(4), minconn: Some(1), ..uniproxy_core::lb::ServerSpec::new(sa(3001)) };
    // fullconn 8: a pool with two requests has a quarter of its load, and the limit is a quarter of 4.
    let p = Pool::with_options(vec![spec.clone()], Algo::RoundRobin, PoolOptions { allbackups: true, fullconn: Some(8), ..Default::default() });
    let picker = p.picker(0);
    let first = picker.pick(client(4), &[]).expect("first");
    assert!(picker.pick(client(4), &[]).is_none(), "limit is minconn while the pool is nearly idle");
    drop(first);
    // fullconn 2: the limit grows sooner, so the second and third are accepted.
    let q = Pool::with_options(vec![spec], Algo::RoundRobin, PoolOptions { allbackups: true, fullconn: Some(2), ..Default::default() });
    let picker = q.picker(0);
    let held: Vec<_> = (0..3).filter_map(|_| picker.pick(client(4), &[])).collect();
    assert_eq!(held.len(), 3, "the ramp reaches max_connections at fullconn");
}

#[test]
fn tracking_cycles_and_self_tracking_are_refused() {
    let p = Pool::new(vec![(sa(3101), 1, false), (sa(3102), 1, false), (sa(3103), 1, false)], Algo::RoundRobin);
    let [a, b, c] = [&p.servers()[0], &p.servers()[1], &p.servers()[2]];
    // Self-tracking is refused.
    a.track(a);
    assert!(!a.is_tracking());

    // Valid chain a -> b -> c works, while closing the loop c -> a is refused.
    a.track(b);
    b.track(c);
    c.track(a);
    assert!(a.is_tracking());
    assert!(b.is_tracking());
    assert!(!c.is_tracking(), "a cycle-forming track edge must be refused");

    // Propagating a state change through the acyclic chain completes without deadlock.
    c.set_up(false);
    assert!(!a.is_up() && !b.is_up() && !c.is_up());
}

/// While nothing is held all are equally loaded, and the weights still say who gets how much.
#[test]
fn random_draws_go_by_the_weights_when_nobody_is_busy() {
    let p = pool(&[(1001, 1, false), (1002, 99, false)], Algo::RandomDraws(2));
    let picker = p.picker(0);
    let canary = (0..10_000).filter(|_| picker.pick(client(1), &[]).unwrap().index() == 0).count();
    assert!((20..300).contains(&canary), "one of a hundred: {canary}");
    // And under load it gets no more than its share either.
    let held: Vec<_> = (0..1000).map(|_| picker.pick(client(1), &[]).unwrap()).collect();
    let canary = held.iter().filter(|l| l.index() == 0).count();
    assert!((1..40).contains(&canary), "about ten of a thousand: {canary}");
}
