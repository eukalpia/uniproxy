//! Selection strategies: round-robin, least-conn, random, rendezvous (HRW).

use std::sync::Arc;

use super::hashed::HashMethod;
use super::keys::mix64;
use super::picker::Picker;
use super::server::Server;

/// Состояние smooth-WRR одного потока.
pub(super) struct RrState {
    /// Допустимость на момент последнего выбора. Если набор меняется, состояние сбрасывается.
    pub(super) mask: Vec<bool>,
    /// Текущие веса smooth-WRR по индексам серверов.
    pub(super) current: Vec<i64>,
    /// Total effective weight of the tier at the previous pick: when weights drop, credits are
    /// scaled proportionally so no server is starved, while upward ramps keep their phase.
    pub(super) last_total: i64,
}

/// Один шаг smooth-WRR по допустимым серверам (как в nginx): каждому прибавить вес,
/// выбрать максимум (ничья — меньший индекс), у выбранного вычесть сумму весов.
fn wrr_step(servers: &[Arc<Server>], current: &mut [i64], elig: &[bool]) -> Option<usize> {
    let mut total: i64 = 0;
    let mut best: Option<usize> = None;
    for (i, (s, &e)) in servers.iter().zip(elig).enumerate() {
        if !e {
            continue;
        }
        let w = i64::from(s.effective_weight());
        total += w;
        current[i] += w;
        if best.is_none_or(|b| current[i] > current[b]) {
            best = Some(i);
        }
    }
    let b = best?;
    current[b] -= total;
    Some(b)
}

fn pick_hrw(servers: &[Arc<Server>], elig: &[bool], key: u64) -> Option<usize> {
    // Взвешенный HRW: у каждого сервера i свой u_i = U(client, i) в (0, 1);
    // score_i = -w_i / ln(u_i). Если -ln(u_i) ~ Exp(1), то P(сервер i максимален) = w_i / sum(w).
    // Сервер, которого нет в наборе, в сравнение не попадает, поэтому переезжают
    // только клиенты упавшего сервера.
    let mut best: Option<(f64, usize)> = None;
    for (i, (s, &e)) in servers.iter().zip(elig).enumerate() {
        if !e {
            continue;
        }
        let h = mix64(key ^ s.key);
        // 52 бита: u строго внутри (0, 1), ln(u) не равен 0 и не бесконечен.
        let u = ((h >> 12) as f64 + 0.5) / (1u64 << 52) as f64;
        let score = -f64::from(s.effective_weight()) / u.ln();
        if best.is_none_or(|(bs, _)| score > bs) {
            best = Some((score, i));
        }
    }
    best.map(|(_, i)| i)
}

/// The weight of the eligible servers together.
fn weight_of(servers: &[Arc<Server>], elig: &[bool]) -> u64 {
    servers.iter().zip(elig).filter(|(_, e)| **e).map(|(s, _)| u64::from(s.effective_weight())).sum()
}

impl Picker {
    /// Smooth WRR over the tier. Avoided servers are stepped over without resetting
    /// the state, so retries do not disturb the rotation.
    pub(super) fn pick_round_robin(&self, servers: &[Arc<Server>], tier: &[bool], elig: &[bool]) -> Option<usize> {
        let mut st = self.rr.borrow_mut();
        let RrState { mask, current, last_total } = &mut *st;

        let total: usize = servers
            .iter()
            .zip(tier)
            .filter(|(_, t)| **t)
            .map(|(s, _)| usize::from(s.effective_weight()))
            .sum();
        let total_i64 = total as i64;
        if mask.as_slice() != tier {
            mask.copy_from_slice(tier);
            current.iter_mut().for_each(|c| *c = 0);
            for _ in 0..self.thread_index % total.max(1) {
                wrr_step(servers, current, tier);
            }
        } else if total_i64 < *last_total && *last_total > 0 {
            // Scale accumulated credits down proportionally with the smaller total weight so a
            // weight reduction keeps the relative phase instead of starving a reduced server.
            let old = i128::from(*last_total);
            let new = i128::from(total_i64);
            for (c, &in_tier) in current.iter_mut().zip(tier) {
                if in_tier {
                    *c = (i128::from(*c) * new / old) as i64;
                }
            }
        }
        *last_total = total_i64;
        // Every server of the tier comes up within one full cycle of `total` steps, unless a weight has
        // changed meanwhile: then the one that would come up next is taken.
        for _ in 0..total.max(1) {
            let i = wrr_step(servers, current, tier)?;
            if elig[i] {
                return Some(i);
            }
        }
        (0..servers.len()).filter(|&i| elig[i]).max_by_key(|&i| current[i])
    }

    pub(super) fn pick_least_conn(&self, servers: &[Arc<Server>], elig: &[bool]) -> Option<usize> {
        let n = servers.len();
        let start = self.lc_next.get();
        let mut best: Option<usize> = None;
        for k in 0..n {
            let i = (start + k) % n;
            if !elig[i] {
                continue;
            }
            best = Some(match best {
                None => i,
                Some(b) => {
                    // active_i / w_i < active_b / w_b, без деления и без переполнения u64.
                    let (si, sb) = (&servers[i], &servers[b]);
                    let lhs = u64::from(si.active()) * u64::from(sb.effective_weight());
                    let rhs = u64::from(sb.active()) * u64::from(si.effective_weight());
                    if lhs < rhs { i } else { b }
                }
            });
        }
        let b = best?;
        self.lc_next.set((b + 1) % n);
        Some(b)
    }

    /// Power of N choices: N servers drawn at random by weight among the eligible (with replacement); the
    /// one with the lowest `active / weight` wins, and of equals the first. So the weights count also
    /// while nobody is busy.
    pub(super) fn pick_random_draws(&self, servers: &[Arc<Server>], elig: &[bool], draws: u32) -> Option<usize> {
        let total = weight_of(servers, elig);
        let mut best = self.draw(servers, elig, total)?;
        for _ in 1..draws {
            let i = self.draw(servers, elig, total)?;
            let (si, sb) = (&servers[i], &servers[best]);
            let lhs = u64::from(si.active()) * u64::from(sb.effective_weight());
            let rhs = u64::from(sb.active()) * u64::from(si.effective_weight());
            if lhs < rhs {
                best = i;
            }
        }
        Some(best)
    }

    pub(super) fn pick_random(&self, servers: &[Arc<Server>], elig: &[bool]) -> Option<usize> {
        self.draw(servers, elig, weight_of(servers, elig))
    }

    /// One of the eligible servers at random, by weight; `total` is the weight of them all.
    fn draw(&self, servers: &[Arc<Server>], elig: &[bool], total: u64) -> Option<usize> {
        if total == 0 {
            return None;
        }
        let r = self.next_random();
        // Равномерное целое в [0, total) через умножение (без взятия остатка).
        let target = ((u128::from(r) * u128::from(total)) >> 64) as u64;
        let mut acc = 0u64;
        let mut last = None;
        for (i, (s, &e)) in servers.iter().zip(elig).enumerate() {
            if !e {
                continue;
            }
            acc += u64::from(s.effective_weight());
            last = Some(i);
            if target < acc {
                return Some(i);
            }
        }
        last
    }

    /// Hash-selected pick for `balance source|uri|url_param|hdr`: rendezvous, or the table of
    /// `hash-type map-based|consistent`. `elig` is the eligibility snapshot, `tier` the servers in use.
    pub(super) fn pick_keyed(&self, servers: &[Arc<Server>], elig: &[bool], tier: &[bool], key: u64) -> Option<usize> {
        match self.pool.hash.method {
            HashMethod::Rendezvous => pick_hrw(servers, elig, key),
            _ => {
                let mut table = self.table.borrow_mut();
                table.sync(&self.pool.tables, self.pool.hash, servers, tier);
                // One that is out of date may have none of those who are left. Until the next one is there
                // the key goes to the server that it would have without a table.
                table.pick(elig, key as u32).or_else(|| pick_hrw(servers, elig, key))
            }
        }
    }

    pub(super) fn next_random(&self) -> u64 {
        // xorshift64 (Marsaglia), состояние ненулевое по построению.
        let mut x = self.rng.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng.set(x);
        x
    }
}
