//! `option redispatch`: on which retry a connection may leave the server it is meant for. One
//! rule for HTTP and TCP.

/// HAProxy's redispatch test for retry number `k` (counting from 1), with `retries` the retry
/// budget: a positive interval redispatches when `k % n == 0`; a negative one counts from the
/// last retry (`k % (retries + 1 + n) == 0`, so -1 is the last retry).
pub fn redispatch_due(interval: i32, k: u32, retries: u32) -> bool {
    match interval {
        0 => false,
        n if n > 0 => k.is_multiple_of(n.unsigned_abs()),
        n => {
            let modulus = i64::from(retries) + 1 + i64::from(n);
            modulus > 0 && i64::from(k) % modulus == 0
        }
    }
}
