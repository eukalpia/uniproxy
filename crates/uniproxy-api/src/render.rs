//! Output rendering. Byte layout follows HAProxy where tools parse it: `show servers state` version 1, the `show stat`
//! and `show info` forms (in [`numbers`]).

mod numbers;

pub use numbers::{render_info, render_stat, stat_begin, stat_end, stat_row};

use crate::model::{Activity, Resolver, ServerState, ThreadActivity};

/// The `show servers state` version 1 dump (`proxy.c`, `cli_io_handler_servers_state`).
pub fn render_servers_state(servers: &[ServerState]) -> String {
    let mut out = String::from(
        "1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n",
    );
    for s in servers {
        let dash = |v: &str| {
            if v.is_empty() {
                "-".to_string()
            } else {
                v.to_string()
            }
        };
        out.push_str(&format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
            s.be_id,
            s.be_name,
            s.srv_id,
            s.srv_name,
            dash(&s.srv_addr),
            s.srv_op_state,
            s.srv_admin_state,
            s.srv_uweight,
            s.srv_iweight,
            s.srv_last_change_secs,
            s.srv_check_status,
            s.srv_check_result,
            s.srv_check_health,
            s.srv_check_state & 0x0F,
            s.srv_agent_state & 0x1F,
            s.bk_f_forced_id,
            s.srv_f_forced_id,
            dash(&s.srv_fqdn),
            s.srv_port,
            dash(&s.srv_record),
            s.srv_use_ssl,
            s.srv_check_port,
            dash(&s.srv_check_addr),
            dash(&s.srv_agent_addr),
            s.srv_agent_port,
        ));
    }
    out
}

/// `show backend`.
pub fn render_backends(names: &[String]) -> String {
    let mut out = String::from("# name\n");
    for n in names {
        out.push_str(n);
        out.push('\n');
    }
    out
}

/// `show servers conn`, in HAProxy's columns. Only the connections in use are known: the idle
/// ones are kept per thread by the workers and are not counted, so their columns are zero, and
/// `used_max` is the current value (the highest is not kept).
pub fn render_servers_conn(conns: &crate::ServerConns) -> String {
    let threads = conns.threads;
    let mut out = format!(
        "# bkname/svname bkid/svid addr port - purge_delay served used_cur used_max need_est idle_sess unsafe_nb safe_nb idle_lim idle_cur idle_per_thr[{threads}]\n"
    );
    for c in &conns.rows {
        let idle: String = (0..threads).map(|_| " 0").collect();
        out.push_str(&format!(
            "{}/{} {}/{} {} {} - 0 {u} {u} {u} 0 0 0 0 0 0{idle}\n",
            c.be_name,
            c.srv_name,
            c.be_id,
            c.srv_id,
            c.addr,
            c.port,
            u = c.used,
        ));
    }
    out
}

/// `show libs`: one package per line, `<name> <version>`, after a header line.
pub fn render_libs(libs: &[(String, String)]) -> String {
    let mut out = String::from("# name version\n");
    for (name, version) in libs {
        out.push_str(&format!("{name} {version}\n"));
    }
    out
}

/// `show cli sockets`: the header of HAProxy, then `<address> <level> <processes>`.
pub fn render_cli_sockets(sockets: &[crate::CliSocket]) -> String {
    let mut out = String::from("# socket lvl processes\n");
    for s in sockets {
        out.push_str(&format!("{} {} all\n", s.address, s.level.as_str()));
    }
    out
}

/// `show resolvers`.
pub(crate) fn render_resolvers(resolvers: &[Resolver]) -> String {
    if resolvers.is_empty() {
        return "No resolvers found\n".into();
    }
    let mut out = String::new();
    for r in resolvers {
        out.push_str(&format!("Resolvers section {}\n", r.id));
        for (server, counters) in &r.servers {
            out.push_str(&format!(" nameserver {server}:\n"));
            for (name, n) in counters {
                out.push_str(&format!("  {:<14}{n}\n", format!("{name}:")));
            }
        }
    }
    out
}

/// `show activity`: a line for each figure, with its total (or its average, or the worst) and the value of each
/// thread between brackets. `thread`: that one alone, 0 for the total alone, -1 for all. The lines that HAProxy has too
/// are called as there.
pub fn render_activity(a: &Activity, thread: i64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let mut out = format!(
        "date_now: {}.{:06}\nuptime_now: {}.{:06}\n",
        now.as_secs(),
        now.subsec_micros(),
        a.up.as_secs(),
        a.up.subsec_micros()
    );
    let mut line = |name: &str, of: fn(&ThreadActivity) -> u64, total: fn(&[u64]) -> u64| {
        let each: Vec<u64> = a.threads.iter().map(of).collect();
        let is_one = each.len() < 2;
        let texts: Vec<String> = each.iter().map(u64::to_string).collect();
        let text = match thread {
            1.. => texts.get(thread as usize - 1).cloned().unwrap_or_default(),
            _ if is_one => texts.concat(),
            0 => total(&each).to_string(),
            _ => format!("{} [ {} ]", total(&each), texts.join(" ")),
        };
        out.push_str(&format!("{name}: {text}\n"));
    };
    let sum = |all: &[u64]| all.iter().sum();
    let most = |all: &[u64]| all.iter().copied().max().unwrap_or(0);
    let average = |all: &[u64]| (all.iter().sum::<u64>() + all.len() as u64 / 2) / (all.len() as u64).max(1);
    line("tasksw", |t| t.ran, sum);
    line("curr_rq", |t| t.ready as u64, sum);
    line("loops", |t| t.loops, sum);
    line("avg_cpu_pct", |t| t.busy.into(), average);
    line("tasks", |t| t.tasks as u64, sum);
    line("loop_lag_ms", |t| t.lag_ms, most);
    out.push_str(&format!("overload_level: {}\n", a.overload));
    out
}

/// `show threads`: how each thread is doing. HAProxy dumps the insides of its scheduler there, for its developers.
pub fn render_threads(a: &Activity) -> String {
    let line = |(n, t): (usize, &ThreadActivity)| {
        format!("  Thread {:<2}: act={} rq={} tasks={} loops={} tasksw={} cpu={}% lag={}ms\n", n + 1, u8::from(t.busy > 0), t.ready, t.tasks, t.loops, t.ran, t.busy, t.lag_ms)
    };
    a.threads.iter().enumerate().map(line).collect()
}
