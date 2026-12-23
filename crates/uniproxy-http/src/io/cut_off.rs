//! Reading into a buffer for a limited time.

use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_rt as rt;

use super::grow;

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
