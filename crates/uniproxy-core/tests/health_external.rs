//! `option external-check`: a program says whether a server is well. (What a process may start, and how
//! many at once, is said once for the whole process: here two of them, for all tests of this file.)

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{CheckKind, HealthCheck, InitState};
use uniproxy_core::health::{CheckParams, check_server};
use uniproxy_core::health::external::{Allowed, ExternalProbe, allow};
use uniproxy_core::lb::{Algo, Origin, Pool, ServerSpec};
use uniproxy_io::inherit;
use uniproxy_rt as rt;

/// A directory of a test, gone with it.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("uniproxy-external-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn script(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_default()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check(command: &Path, timeout: Duration) -> CheckParams {
    allow(Allowed { keep_env: false, setuid: false, at_once: 2 });
    let h = HealthCheck {
        kind: CheckKind::External { command: command.to_str().unwrap().into(), path: "/usr/bin:/bin".into() },
        path: None,
        every: Duration::from_millis(20),
        timeout,
        rise: 1,
        fall: 1,
        init_state: InitState::FullyDown,
        ..HealthCheck::default()
    };
    CheckParams::compile(&h, &AclSet::new()).unwrap()
}

fn pool(servers: usize) -> Arc<Pool> {
    let of = |i: usize| ServerSpec { max_connections: Some(7), ..ServerSpec::new(std::net::SocketAddr::from(([10, 0, 0, 1 + i as u8], 8080))) };
    Pool::with_limits((0..servers).map(of).collect(), Algo::RoundRobin)
}

/// All of them count as down from now on until they have been checked.
fn begin(pool: &Pool, check: &CheckParams) {
    pool.servers().iter().for_each(|server| check_server(server, check, Duration::ZERO));
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(30), "{what}");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

const SOON: Duration = Duration::from_secs(20);

#[test]
fn the_code_of_the_program_is_the_state_of_the_server() {
    rt::block_on(async {
        let dir = Dir::new("code");
        let program = dir.script("check", &format!("#!/bin/sh\nexit `cat {}`\n", dir.path("say").display()));
        std::fs::write(dir.path("say"), "0").unwrap();
        let pool = pool(1);
        begin(&pool, &check(&program, SOON));
        let server = pool.servers()[0].clone();
        until("0 is well", || server.is_up()).await;
        assert_eq!((server.check_status(), server.check_result()), (20, 3), "PROCOK, passed");
        std::fs::write(dir.path("say"), "3").unwrap();
        until("another code is not", || !server.is_up()).await;
        assert_eq!((server.check_status(), server.check_result()), (18, 2), "PROCERR, failed");
        std::fs::write(dir.path("say"), "0").unwrap();
        until("and it comes back", || server.is_up()).await;
        // Nothing to run is no good sign either.
        std::fs::remove_file(&program).unwrap();
        until("without its program", || !server.is_up()).await;
    });
}

/// configuration.txt, `external-check command`: four arguments, and the variables. No shell reads any of
/// them, and nothing else of this process is there.
#[test]
fn the_program_gets_the_arguments_and_the_variables_of_haproxy() {
    let told = |origin: Option<Origin>| {
        let dir = Dir::new(if origin.is_some() { "listener" } else { "route" });
        let program = dir.script("check", &format!("#!/bin/sh\n{{ echo \"$#|$1|$2|$3|$4\"; env; }} > {0}.new && mv {0}.new {0}\n", dir.path("told").display()));
        rt::block_on(async {
            let pool = pool(2);
            pool.is_of(origin.unwrap_or(Origin { name: "app; $(id)".into(), id: 9, is_http: true, listener: None }));
            let _held = pool.picker(0).pick(None::<std::net::IpAddr>, &[pool.servers()[0].number()]);
            // The second server alone, or both would write into the file.
            check_server(&pool.servers()[1], &check(&program, SOON), Duration::ZERO);
            until("it is told", || !dir.read("told").is_empty()).await;
            assert_eq!(pool.servers()[1].active(), 1);
        });
        let text = dir.read("told");
        let (args, vars) = text.split_once('\n').unwrap();
        let mut vars: Vec<String> = vars.lines().filter(|l| !["PWD=", "SHLVL=", "_=", "OLDPWD="].iter().any(|own| l.starts_with(own))).map(str::to_string).collect();
        vars.sort();
        (args.to_string(), vars)
    };
    let (args, vars) = told(None);
    assert_eq!(args, "4|NOT_USED|NOT_USED|10.0.0.2|8080");
    assert_eq!(
        vars,
        [
            "HAPROXY_MASTER_ID=",
            "HAPROXY_PROXY_ADDR=",
            "HAPROXY_PROXY_ID=9",
            "HAPROXY_PROXY_NAME=app; $(id)",
            "HAPROXY_PROXY_PORT=",
            "HAPROXY_SERVER_ADDR=10.0.0.2",
            "HAPROXY_SERVER_CURCONN=1",
            "HAPROXY_SERVER_ID=2",
            "HAPROXY_SERVER_MAXCONN=7",
            "HAPROXY_SERVER_NAME=10.0.0.2:8080",
            "HAPROXY_SERVER_PORT=8080",
            "HAPROXY_SERVER_PROTO=h1",
            "HAPROXY_SERVER_SSL=0",
            "HAPROXY_WORKER_ID=",
            "PATH=/usr/bin:/bin",
        ]
    );
    let listener = Some("10.9.8.7:5432".parse().unwrap());
    let (args, vars) = told(Some(Origin { name: "db".into(), id: 3, is_http: false, listener }));
    assert_eq!(args, "4|10.9.8.7|5432|10.0.0.2|8080");
    for var in ["HAPROXY_PROXY_ADDR=10.9.8.7", "HAPROXY_PROXY_PORT=5432", "HAPROXY_SERVER_PROTO=tcp"] {
        assert!(vars.iter().any(|v| v == var), "{var}: {vars:?}");
    }
}

/// It does not listen to a request to end, and neither does what it has started.
#[test]
fn a_program_that_takes_too_long_is_ended_with_its_children() {
    rt::block_on(async {
        let dir = Dir::new("slow");
        let said = dir.path("pids");
        let program = dir.script("check", &format!("#!/bin/sh\ntrap '' TERM\nsleep 600 &\necho \"$$ $!\" >> {}\nwait\nwait\nsleep 600\n", said.display()));
        let pool = pool(1);
        begin(&pool, &check(&program, Duration::from_secs(1)));
        let server = pool.servers()[0].clone();
        until("the time is up", || server.check_status() == 19).await;
        assert!(!server.is_up());
        let pids: Vec<u32> = dir.read("pids").lines().next().unwrap().split(' ').map(|n| n.parse().unwrap()).collect();
        until("both are gone", || pids.iter().all(|pid| inherit::kill(*pid, 0).is_err())).await;
    });
}

/// Of ten servers no more than two are looked at together, and every one has its turn. Its time begins
/// with that, so that nobody fails for having waited.
#[test]
fn no_more_than_so_many_run_at_once_and_all_have_their_turn() {
    rt::block_on(async {
        let dir = Dir::new("many");
        let (here, most) = (dir.path("here"), dir.path("most"));
        std::fs::create_dir(&here).unwrap();
        let text = format!("#!/bin/sh\ntouch {0}/$$\nls {0} | wc -l >> {1}\nsleep 0.1\nrm {0}/$$\n", here.display(), most.display());
        let program = dir.script("check", &text);
        let pool = pool(10);
        begin(&pool, &check(&program, Duration::from_secs(5)));
        until("all are up", || pool.servers().iter().all(|s| s.is_up())).await;
        let counts: Vec<u32> = dir.read("most").lines().map(|l| l.trim().parse().unwrap()).collect();
        assert!(counts.len() >= 10 && counts.iter().all(|n| *n <= 2), "{counts:?}");
    });
}

#[test]
fn a_program_is_looked_for_where_the_process_will_be() {
    let dir = Dir::new("jail");
    dir.script("usr/bin/good", "binary");
    dir.script("usr/bin/script", "#!/bin/sh -e\n");
    dir.script("usr/bin/lost", "#! /opt/none\n");
    std::fs::write(dir.path("usr/bin/data"), "text").unwrap();
    // As from in there: `/bin` is `/usr/bin` of the jail, and nothing leads out of it.
    std::os::unix::fs::symlink("/usr/bin", dir.path("bin")).unwrap();
    dir.script("usr/bin/sh", "binary");
    std::os::unix::fs::symlink("../../../../../../../../bin/ls", dir.path("usr/bin/out")).unwrap();
    std::os::unix::fs::symlink("round", dir.path("usr/bin/round")).unwrap();
    let find = |command: &str| ExternalProbe { command: command.into(), path: "/sbin:/bin".into() }.find(Some(&dir.0));
    assert_eq!(find("good"), Ok("/bin/good".into()));
    assert_eq!(find("/usr/bin/script"), Ok("/usr/bin/script".into()));
    for (command, why) in [("lost", "needs /opt/none"), ("data", "no program data"), ("/bin/nothing", "no program /bin/nothing"), ("out", "no program out"), ("round", "no program round"), ("/usr/bin", "no program /usr/bin")] {
        let e = find(command).unwrap_err();
        assert!(e.contains(why) && e.contains("(run.chroot)"), "{command}: {e}");
    }
    let here = |command: &str| ExternalProbe { command: command.into(), path: "/usr/bin:/bin".into() }.find(None);
    // (On many systems `/bin` is `/usr/bin` by now, and the first directory that has it counts.)
    let first = ["/usr/bin/sh", "/bin/sh"].into_iter().find(|path| std::path::Path::new(path).exists()).unwrap();
    assert_eq!(here("sh"), Ok(first.into()));
    assert!(here("no-such-program-at-all").is_err());
}
