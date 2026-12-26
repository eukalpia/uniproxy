//! What rules and logs can ask of an exchange: how far it has got, and how.

use uniproxy_acl::fact::{Fact, Of, Peer, Stage};
use uniproxy_acl::sample::Sample;

use super::Exchange;
use crate::place::in_ms;

impl Exchange {
    pub(crate) fn fact(&self, which: Fact) -> Option<Sample<'static>> {
        let text = |s: &'static str| Sample::Str(s.as_bytes().into());
        let reset = |peer| match peer {
            Peer::Client => self.resets.client,
            Peer::Server => self.resets.server,
        };
        let bytes = |n: u64| Sample::Int(i64::try_from(n).unwrap_or(i64::MAX));
        Some(match which {
            Fact::Status => Sample::Int(i64::from(Some(self.status).filter(|&s| s != 0)?)),
            Fact::ServerStatus => Sample::Int(i64::from(self.answer.as_ref()?.status)),
            Fact::ServerVersion => text(self.answer.as_ref()?.version),
            Fact::Compression => text(self.coding?),
            Fact::Retries => Sample::Int(i64::from(self.retries)),
            Fact::Redispatched => Sample::Bool(self.redispatched),
            Fact::End => text(self.term),
            Fact::QueuedForBackend => bytes(self.ahead.pool as u64),
            Fact::QueuedForServer => bytes(self.ahead.server as u64),
            Fact::FromClient => bytes(self.bytes_in),
            Fact::ToClient => bytes(self.bytes_out.get()),
            Fact::ToServer => bytes(self.to_server),
            Fact::FromServer => bytes(self.from_server),
            Fact::Aborted(peer) => Sample::Bool(reset(peer).is_some()),
            Fact::ResetCode(peer) => bytes(reset(peer)?),
            Fact::CacheHit => Sample::Bool(self.cached),
            Fact::CacheStatus => text(self.cache?.as_str()),
            Fact::PriorityClass => Sample::Int(self.times?.priority.class().into()),
            Fact::PriorityOffset => Sample::Int(self.times?.priority.offset_ms().into()),
            Fact::MaxRetries(Of::Request) => Sample::Int(i64::from(self.times?.retries)),
            Fact::Timeout(stage, Of::Request) => {
                let times = self.times?;
                in_ms(match stage {
                    Stage::Connect => times.connect,
                    Stage::Queue => times.queue,
                    Stage::Server => times.request,
                    Stage::Tunnel => times.tunnel.server,
                    Stage::Client => times.client,
                    Stage::Tarpit => return None,
                })
            }
            _ => return None,
        })
    }
}
