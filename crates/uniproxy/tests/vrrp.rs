//! `vrrp` with the real program: where it cannot work it says why, and as root (`as_root` of the CI) one
//! machine alone takes the address, keeps it, and leaves none behind. Several machines together are for
//! scripts/vrrp-netns.sh.

use std::process::{Command, Output};

use crate::support::{BIN, free_port, write_config};

fn config(name: &str, interface: &str) -> std::path::PathBuf {
    let text = format!(
        "listen: {{http: \"127.0.0.1:{}\"}}\nvrrp:\n  web: {{interface: {interface}, id: 51, addresses: [\"10.9.0.100/24\"]}}\n\
         sites:\n  a.test:\n    tls: off\n    to: 127.0.0.1:1\n",
        free_port()
    );
    write_config(name, &text)
}

/// Runs it with a configuration that it refuses, and returns what it says.
fn refusal(config: &std::path::Path, more: &[&str]) -> String {
    let Output { status, stderr, .. } = Command::new(BIN).arg("-c").arg(config).args(["--threads", "1"]).args(more).output().unwrap();
    let said = String::from_utf8_lossy(&stderr).into_owned();
    assert!(!status.success(), "{said}");
    said
}

#[test]
fn what_cannot_work_is_refused_at_start_with_the_reason() {
    let nosuch = config("vrrp-nosuch", "nosuch0");
    let why = if cfg!(target_os = "linux") { "vrrp web: there is no interface nosuch0" } else { "vrrp: only Linux can share addresses" };
    for more in [&[][..], &["--check"]] {
        let said = refusal(&nosuch, more);
        assert!(said.contains(why), "{more:?}: {said}");
    }
    let said = refusal(&nosuch, &["--no-supervisor"]);
    assert!(said.contains("start without --no-supervisor"), "{said}");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn a_process_without_the_rights_says_which_it_needs() {
        if uniproxy_io::effective_uid() == 0 {
            return; // it has them
        }
        let said = refusal(&config("vrrp-rights", "lo"), &[]);
        assert!(said.contains("it takes root, or CAP_NET_RAW and CAP_NET_ADMIN"), "{said}");
    }

    /// Processes in a network of their own, which exists as long as this one lives.
    struct Network(Child);

    impl Network {
        fn new() -> Network {
            let network = Network(Command::new("unshare").args(["-n", "sleep", "600"]).spawn().unwrap());
            // (Until then it is in the network of the test.)
            let of = |pid: u32| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
            until("there is no network", || of(network.0.id()) != of(std::process::id()));
            for line in ["link set lo up", "link add va type veth peer name vb", "addr add 10.9.0.1/24 dev va", "link set va up", "link set vb up"] {
                network.run(&format!("ip {line}"));
            }
            network
        }

        fn command(&self, line: &str) -> Command {
            let mut c = Command::new("nsenter");
            c.args(["-t", &self.0.id().to_string(), "-n"]).args(line.split(' '));
            c
        }

        fn run(&self, line: &str) -> String {
            let done = self.command(line).output().unwrap();
            assert!(done.status.success(), "{line}: {done:?}");
            String::from_utf8(done.stdout).unwrap()
        }

        /// What the interface says of the shared address.
        fn shared(&self) -> Option<String> {
            // (Each address on one line.)
            self.run("ip -o addr show dev va").lines().find(|line| line.contains(" 10.9.0.100/")).map(str::to_owned)
        }

        fn api(&self, command: &str) -> String {
            let done = self.command("curl -s -m 5 http://127.0.0.1:9000/api --data-binary").arg(command).output().unwrap();
            String::from_utf8(done.stdout).unwrap()
        }

        /// Whether the site answers at the shared address.
        fn serves(&self) -> bool {
            let done = self.command("curl -s -m 5 -o /dev/null -w %{http_code} -H host:a.test http://10.9.0.100:8080/").output().unwrap();
            done.stdout == b"301"
        }

        fn start(&self, config: &std::path::Path) -> Child {
            // `nsenter` becomes the program.
            self.command(BIN).arg("-c").arg(config).args(["--threads", "1"]).stderr(Stdio::inherit()).spawn().unwrap()
        }
    }

    impl Drop for Network {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn until(what: &str, mut holds: impl FnMut() -> bool) -> Duration {
        let began = Instant::now();
        while !holds() {
            assert!(began.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
        began.elapsed()
    }

    fn signal(name: &str, pid: &str) {
        assert!(Command::new("kill").args([name, pid]).status().unwrap().success());
    }

    #[test]
    fn as_root_one_machine_takes_the_address_keeps_it_and_leaves_none_behind() {
        if uniproxy_io::effective_uid() != 0 {
            eprintln!("not root: skipped");
            return;
        }
        let network = Network::new();
        // It listens on the shared address itself, which is not there at that time.
        let text = "listen: {http: \"10.9.0.100:8080\", admin: \"127.0.0.1:9000\"}\n\
                    vrrp:\n  web: {interface: va, id: 51, addresses: [\"10.9.0.100/24\"], every: 100ms}\n\
                    sites:\n  a.test:\n    tls: off\n    routes:\n      - redirect: {to: \"https://b.test/\", code: 301}\n";
        let config = write_config("vrrp-root", text);
        let mut proxy = network.start(&config);
        until("the address does not come", || network.shared().is_some());
        assert!(network.shared().unwrap().contains("sec"), "it is there for a time only: {:?}", network.shared());
        until("nobody answers", || network.serves());
        let state = network.api("show vrrp");
        assert!(state.contains("web: state=master priority=100 interface=va id=51 "), "{state}");
        let metrics = network.run("curl -s -m 5 http://127.0.0.1:9000/metrics");
        assert!(metrics.contains("uniproxy_vrrp_state{section=\"web\",interface=\"va\",id=\"51\",state=\"master\"} 1"), "{metrics}");

        // Neither a crash of the worker nor a reload moves it.
        let pid = proxy.id().to_string();
        let worker = || String::from_utf8(Command::new("pgrep").args(["-P", &pid]).output().unwrap().stdout).unwrap().trim().to_owned();
        let first = worker();
        signal("-KILL", &first);
        until("no new worker", || !worker().is_empty() && worker() != first);
        until("nobody answers after a crash", || network.serves());
        signal("-HUP", &pid);
        until("nobody answers after a reload", || network.serves());
        let state = network.api("show vrrp");
        assert!(state.contains("state=master") && state.contains(" taken=1 "), "{state}");

        // Whoever is stopped takes it away.
        signal("-TERM", &pid);
        assert!(proxy.wait().unwrap().success());
        assert_eq!(network.shared(), None);

        // Whoever is killed cannot, but the system does.
        let mut proxy = network.start(&config);
        until("the address does not come again", || network.shared().is_some());
        proxy.kill().unwrap();
        proxy.wait().unwrap();
        let stays = until("the address of a dead process stays", || network.shared().is_none());
        assert!(stays < Duration::from_secs(8), "{stays:?}");

        // One that the system itself has is no shared one.
        network.run("ip addr add 10.9.0.100/24 dev va");
        let refused = network.command(BIN).arg("-c").arg(&config).output().unwrap();
        let said = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(!refused.status.success() && said.contains("va has the address 10.9.0.100 already"), "{said}");
        assert!(network.shared().is_some(), "it is not taken away");
    }
}
