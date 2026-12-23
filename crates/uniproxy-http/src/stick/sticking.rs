//! What the stick rules of one request do: the servers its match rules found, and the entries
//! its store rules keep. Request rules run when the request is decided, response rules when
//! the response comes; the entries are written when a server has answered, with that server.

use std::sync::Arc;

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use uniproxy_rules::StickKind;
use uniproxy_stick::{DataType, StickTable, Value};

use super::key::{converted, with_key};
use super::route::{RouteSticks, StickRt};

/// Most entries one request stores, request and response together (HAProxy's `store[8]`).
pub(crate) const MAX_STORES: usize = 8;

/// The stick state of one request.
#[derive(Default)]
pub(crate) struct Sticking {
    /// Server ids that match rules found, in rule order. Each is usable or not when a server is
    /// picked.
    found: Vec<i32>,
    /// Entries to write once a server has answered.
    stores: Vec<Store>,
}

struct Store {
    table: Arc<StickTable>,
    /// The key, already in the table's key type.
    key: Sample<'static>,
    /// From a store-response rule.
    response: bool,
}

/// Milliseconds on the clock of the stick tables, which starts at `epoch`.
pub(crate) fn clock(epoch: std::time::Instant) -> u64 {
    uniproxy_rt::now().saturating_duration_since(epoch).as_millis() as u64
}

impl Sticking {
    /// The server ids that match rules found, in order.
    pub(crate) fn hits(&self) -> &[i32] {
        &self.found
    }

    /// Whether a server with this stick id was found by a match rule.
    pub(crate) fn found(&self, id: i32) -> bool {
        self.found.contains(&id)
    }

    /// Writes the stored entries with the server that answered: its stick id.
    pub(crate) fn commit(self, server_id: i32, now: u64) {
        for st in self.stores {
            let Some(entry) = with_key(st.table.schema().key_type, &st.key, |k| st.table.lookup_or_insert(k, now).ok()).flatten() else {
                continue;
            };
            // A failed write leaves the entry as it was.
            let _ = entry.set(DataType::ServerId, 0, Value::Sint(server_id), now);
        }
    }

    fn has_store(&self, table: &Arc<StickTable>, response: bool) -> bool {
        self.stores.iter().any(|s| s.response == response && Arc::ptr_eq(&s.table, table))
    }
}

impl RouteSticks {
    /// The request's rules: match rules look up the server of their entry, store-request rules
    /// take the key of the request.
    pub(crate) fn on_request(&self, ctx: &dyn Ctx, scratch: &mut Scratch, now: u64) -> Sticking {
        let mut st = Sticking::default();
        for rule in &self.rules {
            match rule.kind {
                StickKind::Match => match_rule(rule, ctx, scratch, now, &mut st),
                StickKind::StoreRequest => store_rule(rule, ctx, scratch, &mut st, false),
                StickKind::StoreResponse => {}
            }
        }
        st
    }

    /// The response's rules: store-response rules, which take their key from the response. A
    /// table can get one key from the request and one from the response.
    pub(crate) fn on_response(&self, ctx: &dyn Ctx, scratch: &mut Scratch, st: &mut Sticking) {
        for rule in self.rules.iter().filter(|r| r.kind == StickKind::StoreResponse) {
            store_rule(rule, ctx, scratch, st, true);
        }
    }
}

/// `stick match`: the entry of the key, if there is one, gives its server; the entry is
/// refreshed, as HAProxy's `stktable_touch_local` does.
fn match_rule(rule: &StickRt, ctx: &dyn Ctx, scratch: &mut Scratch, now: u64, st: &mut Sticking) {
    if rule.cond.as_ref().is_some_and(|c| !c.eval(ctx, scratch)) {
        return;
    }
    let Some(sample) = rule.expr.eval(ctx, scratch) else { return };
    let table = &rule.table;
    let found = with_key(table.schema().key_type, &sample, |k| table.lookup(k).ok().flatten()).flatten();
    let Some(entry) = found else { return };
    entry.touch(now);
    if let Some(Value::Sint(id)) = entry.get(DataType::ServerId, now) {
        st.found.push(id);
    }
}

/// `stick store-request` and `stick store-response`. HAProxy keeps the first key per table and
/// kind, and at most [`MAX_STORES`] in all. The conditions of a table already stored are not
/// evaluated.
fn store_rule(rule: &StickRt, ctx: &dyn Ctx, scratch: &mut Scratch, st: &mut Sticking, response: bool) {
    if st.stores.len() >= MAX_STORES || st.has_store(&rule.table, response) {
        return;
    }
    if rule.cond.as_ref().is_some_and(|c| !c.eval(ctx, scratch)) {
        return;
    }
    let Some(sample) = rule.expr.eval(ctx, scratch) else { return };
    let Some(key) = converted(rule.table.schema().key_type, &sample) else { return };
    st.stores.push(Store { table: Arc::clone(&rule.table), key, response });
}
