//! What a request tracks counts its bytes while they move, and not only when it is over: a long download or a
//! tunnel is seen by the rules of other requests at once.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use uniproxy_core::stick::StickState;
use uniproxy_rt as rt;

use crate::txn::Txn;

/// Each time takes the locks of the entries.
const EVERY: Duration = Duration::from_secs(1);

/// Runs `work`. Meanwhile `tell` is called now and then, if the request tracks an entry that counts bytes. What
/// is left at the end is counted with the request.
pub(crate) async fn telling<T>(txn: Option<&Txn>, tell: impl Fn(&StickState), mut work: Pin<&mut impl Future<Output = T>>) -> T {
    let Some(stick) = txn.map(|t| &t.stick).filter(|s| s.counts_bytes()) else { return work.await };
    loop {
        match rt::timeout(EVERY, work.as_mut()).await {
            Ok(done) => return done,
            Err(_) => tell(stick),
        }
    }
}
