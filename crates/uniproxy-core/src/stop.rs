//! A graceful stop ends the connections of clients: each with its next answer, or spread over a
//! time (HAProxy `close-spread-time`). Clients that lose their connection come back at once, to
//! the next process or the next proxy: all of them in the same moment is a flood of handshakes.

use std::time::Duration;

use uniproxy_config::model::CloseSpread;
use uniproxy_rt as rt;

/// Whether the process stops, and the connection with this number is to end now.
pub fn ends(spread: CloseSpread, connection: u64) -> bool {
    let Some(began) = rt::shutdown_began() else { return false };
    match spread {
        CloseSpread::AtOnce => true,
        CloseSpread::Over(time) => rt::now().saturating_duration_since(began) >= moment(connection, time),
        CloseSpread::Never => false,
    }
}

/// When the turn of the connection comes. A multiple of the golden ratio: numbers that follow each
/// other get moments far from each other, and all of them together lie evenly over `time`.
fn moment(connection: u64, time: Duration) -> Duration {
    let part = connection.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    time.mul_f64(part as f64 / (1u64 << 32) as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In every tenth of the time about a tenth of the connections end, whoever has them: numbers
    /// in a row, and those of many threads.
    #[test]
    fn the_moments_lie_evenly_over_the_time() {
        const TIME: Duration = Duration::from_secs(10);
        let one_thread: Vec<u64> = (0..10_000).collect();
        let many: Vec<u64> = (0..100u64).flat_map(|t| (0..100).map(move |n| (t << 48) | n)).collect();
        for numbers in [one_thread, many] {
            let mut tenths = [0; 10];
            for n in &numbers {
                let at = moment(*n, TIME);
                assert!(at < TIME, "{at:?}");
                tenths[at.as_secs() as usize] += 1;
            }
            assert!(tenths.iter().all(|n| (800..1200).contains(n)), "{tenths:?}");
        }
    }
}
