//! The limit on open files of the process (`run.max_open_files`, `run.open_files_hard`).

use std::io;

use crate::sys::cvt;

/// The current soft and hard limit on open files.
#[allow(clippy::unnecessary_cast)] // `rlim_t` is signed on FreeBSD
pub fn open_files() -> io::Result<(u64, u64)> {
    let mut cur = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit writes both fields of `cur`, which lives for the call.
    cvt(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) })?;
    Ok((cur.rlim_cur as u64, cur.rlim_max as u64))
}

/// Sets the soft limit (`None`: keep the current one) and the hard limit (`None`: keep the
/// current one, unless the soft limit is above it). Raising a hard limit needs root; the
/// system refuses otherwise, and the error says so.
pub fn set_open_files(soft: Option<u64>, hard: Option<u64>) -> io::Result<()> {
    let (cur_soft, cur_hard) = open_files()?;
    let soft = soft.unwrap_or(cur_soft);
    let hard = hard.unwrap_or_else(|| cur_hard.max(soft));
    let new = libc::rlimit { rlim_cur: soft as libc::rlim_t, rlim_max: hard as libc::rlim_t };
    // SAFETY: setrlimit reads both fields of `new`, which lives for the call.
    cvt(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new) })?;
    Ok(())
}

/// Raises the soft limit to `wanted`, or as near to it as the system lets this process go. It
/// never becomes lower. Gives the limit that is now in force.
pub fn raise_open_files(wanted: u64) -> io::Result<u64> {
    let (soft, hard) = open_files()?;
    let within = wanted.min(hard);
    // Root may raise the hard limit as well. macOS has a second limit, which it tells about only
    // by a refusal.
    let tries = [(wanted, hard.max(wanted)), (within, hard), (within.min(per_process()), hard)];
    for (to, hard) in tries {
        if to > soft && set_open_files(Some(to), Some(hard)).is_ok() {
            break;
        }
    }
    Ok(open_files()?.0)
}

/// What macOS and FreeBSD allow one process, whatever its limits say.
fn per_process() -> u64 {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    return crate::sock::sysctl_int(c"kern.maxfilesperproc").map_or(u64::MAX, |n| u64::try_from(n).unwrap_or(0));
    #[allow(unreachable_code)]
    u64::MAX
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raising_gets_as_far_as_it_can_and_never_lowers() {
        let (before, _) = open_files().unwrap();
        assert_eq!(raise_open_files(1).unwrap(), before);
        let got = raise_open_files(before + 8).unwrap();
        assert!(got >= before, "{got} < {before}");
        // Nobody can have this many; what is there is given instead of an error.
        let most = raise_open_files(1 << 40).unwrap();
        assert!(most >= got, "{most} < {got}");
        assert_eq!(open_files().unwrap().0, most);
    }

    #[test]
    fn keeping_the_current_limits_succeeds() {
        let (soft, hard) = open_files().unwrap();
        assert!(soft <= hard);
        set_open_files(None, None).unwrap();
        set_open_files(Some(soft), Some(hard)).unwrap();
        assert_eq!(open_files().unwrap(), (soft, hard));
    }

    #[test]
    fn a_soft_limit_above_the_hard_one_is_refused() {
        let (_, hard) = open_files().unwrap();
        assert!(set_open_files(Some(hard + 1), Some(hard)).is_err());
    }
}
