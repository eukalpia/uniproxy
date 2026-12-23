//! Holding an HTTP/1 request for a `pause` rule: the time passes, and the client is watched
//! meanwhile, so that a request does not outlive its client.

use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream};

use super::{fill, grow};

/// Waits for `time`. False when the client has gone meanwhile. What it sends stays in `buf`;
/// once that is full, the rest waits in the socket, and so does the news of the client's end.
pub(crate) async fn hold<S: AsyncStream>(client: &S, buf: &mut Option<Buf>, time: Duration) -> bool {
    let deadline = Instant::now() + time;
    while buf.as_ref().is_some_and(|b| b.len() < b.capacity()) {
        let left = deadline.saturating_duration_since(Instant::now());
        match cut_off(buf, left, async |buf| fill(client, buf).await).await {
            Err(rt::Elapsed) => return true,
            Ok(Ok(true)) => {}
            Ok(Ok(false) | Err(_)) => return false,
        }
    }
    rt::sleep_until(deadline).await;
    true
}

/// Runs `read` for at most `limit`. A read that is cut off takes the buffer with it: then `buf`
/// is what it was before.
pub(super) async fn cut_off<T>(buf: &mut Option<Buf>, limit: Duration, read: impl AsyncFnOnce(&mut Option<Buf>) -> T) -> Result<T, rt::Elapsed> {
    let before = buf.as_ref().map_or_else(Vec::new, |b| b.as_slice().to_vec());
    let r = rt::timeout(limit, read(buf)).await;
    if buf.is_none() {
        *buf = Some(holding(&before));
    }
    r
}

/// A buffer that holds `bytes`.
fn holding(bytes: &[u8]) -> Buf {
    let mut b = rt::small_buf_pool().get();
    if b.capacity() < bytes.len() {
        b = grow(b, bytes.len());
    }
    b.spare_mut()[..bytes.len()].copy_from_slice(bytes);
    b.commit(bytes.len());
    b
}
