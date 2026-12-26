//! The fetches that only pass on a [`Fact`]: names, limits, and how the request has gone so far
//! (7.3.2, 7.3.3 and 7.3.6).

use std::borrow::Cow;

use super::{ArgSpec, FetchDef};
use crate::ctx::Ctx;
use crate::fact::{Cost, Fact, Of, Peer, Stage};
use crate::sample::{Kind, Sample};

macro_rules! facts {
    ($($name:literal $out:ident $fact:expr;)*) => {
        &[$(FetchDef { name: $name, args: ArgSpec::None, out: Kind::$out, f: |ctx, _| ctx.fact($fact), each: None }),*]
    };
}

pub(super) static FACTS: &[FetchDef] = facts![
    "fe_name" Str Fact::FrontendName;
    "fe_id" Int Fact::FrontendId;
    "be_name" Str Fact::BackendName;
    "be_id" Int Fact::BackendId;
    "fe_client_timeout" Int Fact::Timeout(Stage::Client, Of::Frontend);
    "fe_tarpit_timeout" Int Fact::Timeout(Stage::Tarpit, Of::Frontend);
    "be_connect_timeout" Int Fact::Timeout(Stage::Connect, Of::Backend);
    "be_queue_timeout" Int Fact::Timeout(Stage::Queue, Of::Backend);
    "be_server_timeout" Int Fact::Timeout(Stage::Server, Of::Backend);
    "be_tarpit_timeout" Int Fact::Timeout(Stage::Tarpit, Of::Backend);
    "be_tunnel_timeout" Int Fact::Timeout(Stage::Tunnel, Of::Backend);
    "cur_client_timeout" Int Fact::Timeout(Stage::Client, Of::Request);
    "cur_connect_timeout" Int Fact::Timeout(Stage::Connect, Of::Request);
    "cur_queue_timeout" Int Fact::Timeout(Stage::Queue, Of::Request);
    "cur_server_timeout" Int Fact::Timeout(Stage::Server, Of::Request);
    "cur_tarpit_timeout" Int Fact::Timeout(Stage::Tarpit, Of::Request);
    "cur_tunnel_timeout" Int Fact::Timeout(Stage::Tunnel, Of::Request);
    "be_max_retries" Int Fact::MaxRetries(Of::Backend);
    "cur_max_retries" Int Fact::MaxRetries(Of::Request);
    "http_first_req" Bool Fact::FirstRequest;
    "fs.id" Int Fact::ClientStream;
    "bs.id" Int Fact::ServerStream;
    "fs.aborted" Bool Fact::Aborted(Peer::Client);
    "bs.aborted" Bool Fact::Aborted(Peer::Server);
    "fs.rst_code" Int Fact::ResetCode(Peer::Client);
    "bs.rst_code" Int Fact::ResetCode(Peer::Server);
    "srv_name" Str Fact::ServerName;
    "so_id" Int Fact::ListenerId;
    "so_name" Str Fact::ListenerName;
    "txn.status" Int Fact::Status;
    "server_status" Int Fact::ServerStatus;
    "res.ver" Str Fact::ServerVersion;
    "resp_ver" Str Fact::ServerVersion;
    "txn.conn_retries" Int Fact::Retries;
    "txn.redispatched" Bool Fact::Redispatched;
    "txn.sess_term_state" Str Fact::End;
    "bc_be_queue" Int Fact::QueuedForBackend;
    "bc_srv_queue" Int Fact::QueuedForServer;
    "bytes_in" Int Fact::FromClient;
    "bytes_out" Int Fact::FromServer;
    "req.bytes_in" Int Fact::FromClient;
    "req.bytes_out" Int Fact::ToServer;
    "res.bytes_in" Int Fact::FromServer;
    "res.bytes_out" Int Fact::ToClient;
    "res.cache_hit" Bool Fact::CacheHit;
    "res.cache_name" Str Fact::CacheName;
    "res.cache_status" Str Fact::CacheStatus;
    "res.comp_algo" Str Fact::Compression;
    "cpu_calls" Int Fact::Cost(Cost::Calls);
    "cpu_ns_tot" Int Fact::Cost(Cost::Ran);
    "cpu_ns_avg" Int Fact::Cost(Cost::RanPerCall);
    "lat_ns_tot" Int Fact::Cost(Cost::Waited);
    "lat_ns_avg" Int Fact::Cost(Cost::WaitedPerCall);
    "last_rule_file" Str Fact::LastRuleFile;
    "last_rule_line" Int Fact::LastRuleLine;
    "last_entity" Str Fact::LastEntity;
    "waiting_entity" Str Fact::WaitingEntity;
    "fc_pp_authority" Str Fact::Announced(0x02);
    "fc_pp_unique_id" Str Fact::Announced(0x05);
];

/// Whether the fetch `name` still has its value when the message is gone.
pub(super) fn stays(name: &str) -> bool {
    name == "res.comp" || FACTS.iter().any(|f| f.name == name)
}

/// `capture.res.ver`: `HTTP/1.1`.
pub(super) fn response_version<'c>(ctx: &'c dyn Ctx, _: &[crate::sample::Arg]) -> Option<Sample<'c>> {
    let Sample::Str(version) = ctx.fact(Fact::ServerVersion)? else { return None };
    Some(Sample::Str(Cow::Owned([b"HTTP/", &*version].concat())))
}

/// `res.comp`
pub(super) fn compressed<'c>(ctx: &'c dyn Ctx, _: &[crate::sample::Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(ctx.fact(Fact::Compression).is_some()))
}
