//! `%lc` of the access log: the number of lines the frontend had written before this one, and
//! `%[so_id]` the number of the listener (configuration.txt 8.2.6 and 7.3.2).

use std::time::Duration;

use crate::support;

use support::*;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

#[test]
fn lc_counts_the_lines_the_frontend_wrote_before_each_one() {
    let (server, _) = counting_backend(Duration::ZERO);
    let seen = log_lines("%lc %[so_id] %[so_name]", &format!("    to: [\"{server}\"]\n"), 3, |p| {
        for _ in 0..3 {
            assert_eq!(one(p, GET).unwrap().status, 200);
        }
    });
    // The listener has no `name`, so so_name is absent and the log writes `-`.
    assert_eq!(seen, ["0 1 -", "1 1 -", "2 1 -"]);
}
