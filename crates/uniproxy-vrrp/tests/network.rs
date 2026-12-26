//! Several machines together: who has the address when one of them dies, hangs, is stopped, is cut off or
//! comes back, and what packets of strangers do to them.

use std::net::IpAddr;
use std::time::Duration;

use uniproxy_vrrp::limit::{Few, Seldom};
use uniproxy_vrrp::packet::{Every, Sum, TTL, build};
use uniproxy_vrrp::{Envelope, Phase, Section, Shared};

use crate::lan::{Lan, ip, section};

const BACKUP: Phase = Phase::Backup;
const MASTER: Phase = Phase::Master;
const OUT: Phase = Phase::Initialize;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Two machines, of which the first is the master already.
fn pair() -> Lan {
    let mut lan = Lan::new(vec![vec![section(150)], vec![section(100)]]);
    lan.pass(secs(6));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    assert!(lan.machines[0].has("10.0.0.100") && !lan.machines[1].has("10.0.0.100"));
    lan
}

fn message(id: u8, priority: u8, every: Duration, from: &str) -> Vec<u8> {
    build(id, priority, Every::new(every).unwrap(), [ip("10.0.0.100")].into_iter(), ip(from), ip("224.0.0.18"), Sum::WithHeader)
}

#[test]
fn in_a_quiet_network_the_address_is_at_one_place_all_the_time() {
    let mut lan = pair();
    lan.pass(secs(3600));
    assert_eq!((lan.nowhere, lan.twice), (Duration::ZERO, Duration::ZERO));
    let reports = lan.machines[1].node.reports();
    assert_eq!((reports[0].taken, reports[0].refused), (0, 0));
    assert!((3590..=3610).contains(&reports[0].received), "{reports:?}");
}

#[test]
fn a_machine_that_is_gone_is_replaced_within_four_seconds() {
    let mut lan = pair();
    lan.machines[0].alive = false;
    lan.machines[0].system.addresses.clear();
    lan.pass(secs(10));
    assert_eq!(lan.machines[1].phase(), MASTER);
    assert!(lan.nowhere <= ms(3700), "{:?}", lan.nowhere);
    let told = &lan.machines[1].system;
    assert_eq!(told.announced.len(), 5, "several times");
    assert!(told.said.last().unwrap().contains("is the master now: nothing was heard of another one"), "{:?}", told.said);
}

/// Only the process is dead, or hangs: the system has the address, and answers for it.
#[test]
fn a_dead_process_does_not_keep_the_address() {
    let mut lan = pair();
    lan.machines[0].alive = false;
    lan.pass(secs(10));
    assert_eq!(lan.nowhere, Duration::ZERO, "it is here until the other one has it");
    assert!(lan.twice <= secs(2), "{:?}", lan.twice);
    assert!(!lan.machines[0].has("10.0.0.100"));
}

#[test]
fn a_machine_that_is_stopped_serves_until_the_other_one_has_the_address() {
    let mut lan = pair();
    let now = lan.now;
    let m = &mut lan.machines[0];
    m.node.leave(now, &mut m.system, secs(5));
    assert!(!m.node.has_left());
    let mut waited = Duration::ZERO;
    let mut nowhere = Duration::ZERO;
    while !lan.machines[0].node.has_left() {
        lan.pass(ms(10));
        waited += ms(10);
        nowhere += lan.nowhere;
    }
    assert!(waited < secs(1), "{waited:?}");
    assert_eq!(nowhere, Duration::ZERO);
    assert!(lan.machines[0].system.said.last().unwrap().contains("10.0.0.2 has taken over"));
    lan.pass(secs(60));
    assert_eq!(lan.phases(), [OUT, MASTER], "it does not come back");
    assert_eq!((lan.nowhere, lan.twice), (Duration::ZERO, Duration::ZERO));
}

/// The addresses are its own, but not when it leaves.
#[test]
fn an_owner_hears_nobody_until_it_leaves() {
    let mut lan = Lan::new(vec![vec![section(255)], vec![section(254)]]);
    lan.pass(ms(100));
    assert_eq!(lan.machines[0].phase(), MASTER, "at once");
    lan.pass(secs(60));
    assert_eq!((lan.phases(), lan.twice), (vec![MASTER, BACKUP], Duration::ZERO));
    let now = lan.now;
    let m = &mut lan.machines[0];
    m.node.leave(now, &mut m.system, secs(5));
    lan.pass(ms(300));
    assert_eq!(lan.phases(), [OUT, MASTER], "{:?}", lan.machines[0].system.said);
    assert_eq!(lan.nowhere, Duration::ZERO);
}

#[test]
fn whoever_is_stopped_alone_does_not_wait_for_ever() {
    let mut lan = Lan::new(vec![vec![section(100)]]);
    lan.pass(secs(5));
    let now = lan.now;
    let m = &mut lan.machines[0];
    m.node.leave(now, &mut m.system, secs(5));
    lan.pass(ms(1510));
    assert!(lan.machines[0].node.has_left() && !lan.machines[0].has("10.0.0.100"));
}

#[test]
fn whoever_must_stop_at_once_leaves_no_address_behind() {
    let mut lan = pair();
    let now = lan.now;
    let m = &mut lan.machines[0];
    m.node.stop(now, &mut m.system);
    assert!(m.node.has_left() && m.system.addresses.is_empty());
    lan.pass(secs(5));
    assert_eq!(lan.machines[1].phase(), MASTER);
    assert!(lan.nowhere < secs(1), "the other one was told: {:?}", lan.nowhere);
}

#[test]
fn without_a_worker_the_address_goes_and_with_one_it_comes_back() {
    let mut lan = pair();
    // A worker that is replaced at once is no reason.
    let now = lan.now;
    lan.machines[0].node.serves(now, false);
    lan.pass(ms(2900));
    let now = lan.now;
    lan.machines[0].node.serves(now, true);
    lan.pass(secs(60));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    assert_eq!((lan.nowhere, lan.twice), (Duration::ZERO, Duration::ZERO));

    let now = lan.now;
    lan.machines[0].node.serves(now, false);
    lan.pass(secs(5));
    assert_eq!(lan.phases(), [OUT, MASTER]);
    assert!(lan.nowhere < secs(1), "{:?}", lan.nowhere);
    assert!(lan.machines[0].node.reports()[0].why.contains("no worker"));
    let now = lan.now;
    lan.machines[0].node.serves(now, true);
    lan.pass(secs(5));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    assert!(lan.nowhere <= ms(20), "{:?}", lan.nowhere);
}

#[test]
fn nobody_takes_part_before_there_is_a_worker() {
    let mut lan = pair();
    let m = &mut lan.machines[0];
    m.node = Default::default();
    m.node.configure(lan.now, &mut m.system, vec![section(255)]);
    lan.pass(secs(60));
    assert_eq!(lan.phases(), [OUT, MASTER]);
}

#[test]
fn two_masters_become_one_when_the_network_is_whole_again() {
    let mut lan = pair();
    lan.machines[1].part = 1;
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [MASTER, MASTER], "nobody can know better");
    let before = lan.machines[0].system.announced.len();
    lan.machines[1].part = 0;
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    assert!(lan.twice <= ms(1020), "{:?}", lan.twice);
    assert_eq!(lan.nowhere, Duration::ZERO);
    assert!(lan.machines[0].system.announced.len() >= before + 5, "the machines around have heard of the other one");
}

/// Whichever of the two speaks first when they hear each other again.
#[test]
fn after_two_masters_the_machines_around_believe_the_one_that_stays() {
    for later in (0..1000).step_by(50) {
        let mut lan = pair();
        lan.machines[0].part = 1;
        lan.pass(secs(100) + ms(later));
        assert_eq!((lan.phases(), lan.believed), (vec![MASTER, MASTER], 1));
        lan.machines[0].part = 0;
        lan.pass(secs(2));
        assert_eq!((lan.phases(), lan.believed), (vec![MASTER, BACKUP], 0), "after {later} ms");
    }
}

#[test]
fn a_master_tells_the_machines_around_from_time_to_time() {
    let mut lan = pair();
    let before = lan.machines[0].system.announced.len();
    lan.pass(secs(600));
    let told = lan.machines[0].system.announced.len() - before;
    assert!((9..=12).contains(&told), "{told}");
    assert!(lan.machines[1].system.announced.is_empty());
}

#[test]
fn a_cable_that_is_pulled_out_ends_the_part_of_a_machine() {
    let mut lan = pair();
    lan.machines[0].system.up = false;
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [OUT, MASTER]);
    assert!(!lan.machines[0].has("10.0.0.100"));
    lan.machines[0].system.up = true;
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    // For a moment only: nobody else has the address yet, so it stays.
    lan.machines[0].system.up = false;
    lan.pass(secs(2));
    lan.machines[0].system.up = true;
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    assert_eq!((lan.nowhere, lan.twice), (Duration::ZERO, Duration::ZERO));
}

#[test]
fn a_backup_without_a_cable_does_not_take_over() {
    let mut lan = pair();
    lan.machines[1].system.up = false;
    lan.pass(secs(60));
    assert_eq!(lan.phases(), [MASTER, OUT]);
    assert_eq!(lan.machines[1].node.reports()[0].taken, 0);
}

#[test]
fn without_preempt_the_address_stays_where_it_is() {
    let calm = |priority| Section { settings: uniproxy_vrrp::Settings { preempt: false, ..section(priority).settings }, ..section(priority) };
    let mut lan = Lan::new(vec![vec![calm(150)], vec![calm(100)]]);
    lan.pass(secs(6));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    lan.machines[0].alive = false;
    lan.pass(secs(10));
    lan.start(0, vec![calm(150)]);
    lan.pass(secs(60));
    assert_eq!(lan.phases(), [BACKUP, MASTER]);
    assert_eq!((lan.nowhere, lan.twice), (Duration::ZERO, Duration::ZERO));
}

/// The process has died with the address on the interface, and begins again.
#[test]
fn a_process_that_begins_again_copes_with_what_the_last_one_left() {
    // The other one is the master in the meantime, and is to stay it.
    let mut lan = Lan::new(vec![vec![section(100)], vec![section(150)]]);
    lan.machines[1].alive = false;
    lan.pass(secs(6));
    assert_eq!(lan.machines[0].phase(), MASTER);
    lan.machines[0].alive = false;
    lan.start(1, vec![section(150)]);
    lan.machines[0].system.addresses.insert(ip("10.0.0.100"), lan.now + secs(1000));
    lan.pass(secs(5));
    assert!(lan.machines[1].phase() == MASTER && lan.machines[0].has("10.0.0.100"));
    lan.start(0, vec![section(100)]);
    assert!(!lan.machines[0].has("10.0.0.100"));
    lan.pass(secs(20));
    assert_eq!(lan.phases(), [BACKUP, MASTER]);
    assert_eq!(lan.twice, Duration::ZERO);
    // It is the master itself, again.
    lan.machines[1].alive = false;
    lan.pass(secs(10));
    lan.machines[0].alive = false;
    lan.start(0, vec![section(100)]);
    lan.pass(secs(5));
    assert!(lan.machines[0].phase() == MASTER && lan.machines[0].has("10.0.0.100"));
}

#[test]
fn a_reload_does_not_move_the_address() {
    let mut lan = pair();
    let now = lan.now;
    let m = &mut lan.machines[0];
    m.node.configure(now, &mut m.system, vec![section(150)]);
    lan.pass(secs(10));
    assert_eq!((lan.nowhere, lan.twice), (Duration::ZERO, Duration::ZERO));
    assert_eq!(lan.machines[0].node.reports()[0].taken, 1);
    // Another address comes to it, and one leaves.
    let now = lan.now;
    let more = Section { addresses: vec![section(1).addresses[0], Shared { ip: ip("10.0.0.101"), prefix: 24 }], ..section(150) };
    for m in &mut lan.machines {
        m.node.configure(now, &mut m.system, vec![more.clone()]);
    }
    // (The second one has the same priority now, and a higher address.)
    lan.pass(secs(1));
    assert!(lan.machines[0].has("10.0.0.100") && lan.machines[0].has("10.0.0.101"));
    assert!(lan.machines[0].system.announced.contains(&ip("10.0.0.101")));
    let now = lan.now;
    let m = &mut lan.machines[0];
    m.node.configure(now, &mut m.system, vec![section(150)]);
    assert!(m.has("10.0.0.100") && !m.has("10.0.0.101"));
    // A section that is gone.
    m.node.configure(now, &mut m.system, Vec::new());
    assert!(m.system.addresses.is_empty() && m.node.reports().is_empty());
}

/// The system takes the other addresses of a network away together with the first one of it.
#[test]
fn a_reload_that_takes_an_address_away_leaves_the_others() {
    let of = |id, last: &[u8]| Section { name: format!("s{id}"), id, addresses: last.iter().map(|n| Shared { ip: [10, 0, 0, *n].into(), prefix: 24 }).collect(), ..section(100) };
    let before = vec![of(51, &[100, 101]), of(52, &[102])];
    for (after, left) in [
        // One address less, a section less, and an address that goes to another section.
        (vec![of(51, &[101]), of(52, &[102])], &["10.0.0.101", "10.0.0.102"][..]),
        (vec![of(52, &[102])], &["10.0.0.102"]),
        (vec![of(52, &[102]), of(53, &[100])], &["10.0.0.102"]),
    ] {
        let mut lan = Lan::new(vec![before.clone()]);
        lan.pass(secs(5));
        let now = lan.now;
        let m = &mut lan.machines[0];
        m.system.first_of_all = Some(ip("10.0.0.100"));
        m.node.configure(now, &mut m.system, after);
        // With the same turn of the thread, and not when they are renewed for the next time.
        m.node.run(now, &mut m.system);
        assert!(left.iter().all(|a| m.has(a)) && !m.has("10.0.0.100"), "{left:?}: {:?}", m.system.addresses);
    }
}

/// It does not listen to others any more, so there is nothing to wait for.
#[test]
fn a_backup_that_becomes_the_owner_takes_the_address_at_once() {
    let mut lan = pair();
    let now = lan.now;
    let m = &mut lan.machines[1];
    m.node.configure(now, &mut m.system, vec![section(255)]);
    lan.pass(ms(100));
    assert_eq!(lan.phases(), [BACKUP, MASTER]);
    let of = |i: usize| (lan.machines[i].node.reports()[0].why.clone(), lan.machines[i].system.said.join("\n"));
    assert_eq!(of(1).0, "the addresses belong to this machine");
    // (The one that yields has said once more that it was the master.)
    assert!(of(1).1.matches("wants to be the master").count() <= 1, "{}", of(1).1);
    assert!(lan.twice <= ms(20), "{:?}", lan.twice);
}

#[test]
fn a_reload_can_give_the_address_to_the_other_machine() {
    let mut lan = pair();
    let now = lan.now;
    let m = &mut lan.machines[0];
    m.node.configure(now, &mut m.system, vec![section(50)]);
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [BACKUP, MASTER]);
    assert!(lan.nowhere <= ms(20), "{:?}", lan.nowhere);
}

#[test]
fn two_sections_share_the_work() {
    let second = |priority| Section { name: "api".into(), id: 52, addresses: vec![Shared { ip: ip("10.0.0.101"), prefix: 24 }], ..section(priority) };
    let mut lan = Lan::new(vec![vec![section(150), second(100)], vec![section(100), second(150)]]);
    lan.pass(secs(6));
    let phases = |lan: &Lan, i: usize| lan.machines[i].node.reports().iter().map(|r| r.phase).collect::<Vec<_>>();
    assert_eq!((phases(&lan, 0), phases(&lan, 1)), (vec![MASTER, BACKUP], vec![BACKUP, MASTER]));
    lan.machines[1].alive = false;
    lan.pass(secs(5));
    assert_eq!(phases(&lan, 0), [MASTER, MASTER]);
    assert!(lan.machines[0].has("10.0.0.100") && lan.machines[0].has("10.0.0.101"));
}

#[test]
fn a_system_that_refuses_the_address_leaves_it_to_the_other_machine() {
    let mut lan = Lan::new(vec![vec![section(150)], vec![section(100)]]);
    lan.machines[0].system.refuses = true;
    lan.pass(secs(60));
    assert_eq!(lan.machines[1].phase(), MASTER);
    assert!(lan.nowhere < secs(5) && lan.twice == Duration::ZERO, "{:?} {:?}", lan.nowhere, lan.twice);
    let said = &lan.machines[0].system.said;
    assert!(said.iter().any(|line| line.contains("10.0.0.100 cannot be put on eth0")), "{said:?}");
    // It tries again.
    lan.machines[0].system.refuses = false;
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    // The same for a master that cannot keep it.
    lan.machines[0].system.refuses = true;
    lan.pass(secs(10));
    assert_eq!(lan.machines[1].phase(), MASTER);
}

#[test]
fn single_machines_can_be_spoken_with_instead_of_the_group() {
    let with = |priority, peer: &str| Section { peers: vec![ip(peer)], ..section(priority) };
    let mut lan = Lan::new(vec![vec![with(150, "10.0.0.2")], vec![with(100, "10.0.0.1")], vec![section(1)]]);
    lan.pass(secs(6));
    assert_eq!(lan.phases(), [MASTER, BACKUP, MASTER], "the third one hears nothing of them");
    assert!(lan.machines[1].node.reports()[0].received > 0);
    let refused = lan.machines[1].node.reports()[0].refused;
    assert!(refused > 0, "what the third one says to the group is not for them");
    assert!(lan.machines[1].system.said.iter().any(|line| line.contains("10.0.0.3 speaks for the same id, and is not listened to")));
}

/// What cannot be a message of another router changes nothing, whoever is the master.
#[test]
fn packets_that_break_a_rule_change_nothing() {
    let mut lan = pair();
    let best = message(51, 254, secs(1), "10.0.0.9");
    let group = ip("224.0.0.18");
    let mut packets: Vec<(Envelope, Vec<u8>)> = Vec::new();
    let e = Envelope { from: ip("10.0.0.9"), to: group, ttl: TTL };
    for ttl in [0, 1, 64, 254] {
        packets.push((Envelope { ttl, ..e }, best.clone()));
    }
    for len in 0..best.len() {
        packets.push((e, best[..len].to_vec()));
    }
    for bit in 0..best.len() * 8 {
        let mut bytes = best.clone();
        bytes[bit / 8] ^= 1 << (bit % 8);
        packets.push((e, bytes));
    }
    packets.push((Envelope { from: ip("10.0.0.8"), ..e }, best.clone()));
    packets.push((Envelope { from: ip("0.0.0.0"), ..e }, message(51, 254, secs(1), "0.0.0.0")));
    // To this machine alone, though it has no peers.
    for own in ["10.0.0.1", "10.0.0.2"] {
        let to = ip(own);
        let bytes = build(51, 254, Every::new(secs(1)).unwrap(), [ip("10.0.0.100")].into_iter(), e.from, to, Sum::WithHeader);
        packets.push((Envelope { to, ..e }, bytes));
    }
    let count = packets.len() as u64;
    for (e, bytes) in &packets {
        for m in &mut lan.machines {
            m.node.receive(lan.now, &mut m.system, "eth0", e, bytes);
        }
    }
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    assert!(lan.machines[1].node.reports()[0].refused > count / 2);
    lan.pass(secs(30));
    assert_eq!((lan.nowhere, lan.twice), (Duration::ZERO, Duration::ZERO));
}

#[test]
fn packets_for_another_id_or_interface_or_from_the_machine_itself_change_nothing() {
    let mut lan = pair();
    let e = |from: &str| Envelope { from: ip(from), to: ip("224.0.0.18"), ttl: TTL };
    for id in (1..=255).filter(|id| *id != 51) {
        lan.deliver(Some(ip("10.0.0.9")), ip("224.0.0.18"), 0, &message(id, 254, secs(1), "10.0.0.9"));
        lan.deliver(Some(ip("10.0.0.9")), ip("224.0.0.18"), 0, &message(id, 0, secs(1), "10.0.0.9"));
    }
    let best = message(51, 254, secs(1), "10.0.0.9");
    for m in &mut lan.machines {
        m.node.receive(lan.now, &mut m.system, "eth1", &e("10.0.0.9"), &best);
        let own = m.system.own.unwrap().to_string();
        m.node.receive(lan.now, &mut m.system, "eth0", &e(&own), &message(51, 254, secs(1), &own));
        // Other families have ids of their own.
        let v6 = Envelope { from: ip("fe80::9"), to: ip("ff02::12"), ttl: TTL };
        let bytes = build(51, 254, Every::new(secs(1)).unwrap(), [ip("fe80::64")].into_iter(), v6.from, v6.to, Sum::WithHeader);
        m.node.receive(lan.now, &mut m.system, "eth0", &v6, &bytes);
    }
    for m in &lan.machines {
        assert_eq!(m.node.reports()[0].refused, 0, "that is nothing to complain about");
        assert!(m.system.said.len() <= 2, "{:?}", m.system.said);
    }
    lan.pass(secs(30));
    assert_eq!((lan.phases(), lan.nowhere, lan.twice), (vec![MASTER, BACKUP], Duration::ZERO, Duration::ZERO));
}

/// Packets that keep to the protocol, a hundred thousand of them in ten seconds, all different.
#[test]
fn a_flood_costs_a_bounded_number_of_packets_lines_and_changes() {
    let mut lan = pair();
    let calls = |lan: &Lan| lan.machines.iter().map(|m| m.system.calls).sum::<usize>();
    let (before, lines) = (calls(&lan), lan.machines.iter().map(|m| m.system.said.len()).sum::<usize>());
    let mut answers = 0;
    for round in 0..1000u32 {
        for n in 0..100u32 {
            let from = IpAddr::from([10, 0, (n % 200) as u8, 200]);
            // The lowest priorities, the highest and those that leave, with the shortest interval.
            let priority = [0, 1, 254][((round + n) % 3) as usize];
            lan.deliver(Some(from), ip("224.0.0.18"), 0, &message(51, priority, ms(10), &from.to_string()));
            // And broken ones.
            lan.deliver(Some(from), ip("224.0.0.18"), 0, &[0x31, 51, 3, 4, 5]);
        }
        answers += lan.machines.iter().map(|m| m.system.out.len()).sum::<usize>();
        lan.pass(ms(10));
    }
    let said: Vec<&String> = lan.machines.iter().flat_map(|m| &m.system.said).skip(lines).collect();
    let most = 2 * (Few::AT_ONCE as usize + 3 + 8 * (1 + 10 / Seldom::EVERY.as_secs() as usize));
    assert!(said.len() <= most, "{} lines: {said:?}", said.len());
    let changes = calls(&lan) - before;
    println!("{} lines, {answers} answers, {changes} changes of an interface", said.len());
    assert!(answers <= 100, "{answers} answers");
    assert!(changes <= 100, "{changes} changes of an interface");
    // When it is over, everything is as before.
    lan.pass(secs(10));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
}

#[test]
fn whoever_counts_only_the_message_is_answered_in_the_same_way() {
    let mut lan = Lan::new(vec![vec![section(100)]]);
    let from = ip("10.0.0.9");
    let bytes = build(51, 50, Every::new(secs(1)).unwrap(), [ip("10.0.0.100")].into_iter(), from, ip("224.0.0.18"), Sum::MessageOnly);
    lan.pass(secs(5));
    lan.deliver(Some(from), ip("224.0.0.18"), 0, &bytes);
    let (to, said) = lan.machines[0].system.out.last().unwrap();
    let e = Envelope { from: ip("10.0.0.1"), to: *to, ttl: TTL };
    assert_eq!(uniproxy_vrrp::packet::parse(said, &e).unwrap().sum, Sum::MessageOnly);
}

#[test]
fn another_configuration_on_the_other_machine_is_told_and_does_not_make_two_masters() {
    let other = Section { addresses: vec![Shared { ip: ip("10.0.0.101"), prefix: 24 }], ..section(100) };
    let mut lan = Lan::new(vec![vec![section(150)], vec![other]]);
    lan.pass(secs(60));
    assert_eq!(lan.phases(), [MASTER, BACKUP]);
    let said: Vec<_> = lan.machines[1].system.said.iter().filter(|line| line.contains("10.0.0.1 has other addresses")).collect();
    assert_eq!(said.len(), 1, "{said:?}");
}
