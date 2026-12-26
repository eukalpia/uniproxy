//! A server that is added while the proxy runs: what it is made of.

use std::path::PathBuf;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{Backend, BackendTls, HealthCheck, ServerSocket};

use crate::announce::Introduction;
use crate::health::{CheckParams, ChecksBuilder};
use crate::mail::Alert;
use crate::lb::{Addrs, ServerSpec};
use crate::upstream::TlsBuilder;

/// What is wanted, as the configuration would say it of a route with this one server.
#[derive(Debug, Clone)]
pub struct Wanted {
    pub backend: Backend,
    pub tls: BackendTls,
    pub socket: ServerSocket,
    pub health: HealthCheck,
}

/// A server that is ready to join a pool.
pub struct Newcomer {
    pub spec: ServerSpec,
    /// `None`: it is not checked.
    pub check: Option<CheckParams>,
    /// Where the changes of its state are mailed: the alerts of its route or listener.
    pub alert: Option<Alert>,
}

/// Refuses converters that open files from disk (`map*`, `mmdb`, `jwt_verify*`) in expressions supplied
/// over the runtime API (`add server`). (Nothing else that is compiled there opens one: see `without_file_reads`.)
pub fn reject_file_converters(text: &str, what: &str) -> Result<(), String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b',' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i > start {
                let name = text[start..i].to_ascii_lowercase();
                if name.starts_with("map_") || matches!(name.as_str(), "map" | "mmdb" | "jwt_verify" | "jwt_verify_cert") {
                    return Err(format!("{what}: file-reading converter '{name}' is not allowed at runtime"));
                }
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

impl Newcomer {
    /// `shared` are the check and the `server_socket` of the route it joins, `dir` is where relative
    /// paths begin. Runtime TLS files are confined strictly to `dir`.
    pub fn new(wanted: &Wanted, addrs: Addrs, shared: (&HealthCheck, &ServerSocket), acls: &AclSet, dir: Option<PathBuf>) -> Result<Newcomer, String> {
        let Wanted { backend, tls, socket, health } = wanted;
        let (shared, around) = shared;
        if let Some(uniproxy_config::model::Sni::Format(text)) = &backend.tls_as(tls).sni {
            reject_file_converters(text, "sni")?;
        }
        if let Some(text) = &backend.pool_name {
            reject_file_converters(text, "pool-conn-name")?;
        }
        let socket = backend.socket_as(socket).clone().or(around);
        let backend = &Backend { own_socket: Some(Box::new(socket)), ..backend.clone() };
        let mut builder = TlsBuilder::confined(dir);
        let to_server = builder.server(backend, tls)?;
        let health = joined(health, shared);
        let runtime_acls = acls.clone().without_file_reads();
        let mut checks = ChecksBuilder::new(&health, tls, &runtime_acls)?;
        checks.add(backend, 1, &mut builder)?;
        // What the command says: whoever gives it does not see the secrets of the environment, and
        // the check above is that of the configuration.
        let introduction = Introduction::compile(backend, tls, around, &runtime_acls.clone().without_environment())?;
        Ok(Newcomer { spec: ServerSpec::of(backend, around, addrs, to_server, introduction), check: checks.done().of(0).cloned(), alert: None })
    }
}

/// As in HAProxy: what is asked and what must be answered is said once for all servers, when and
/// where by each of them.
fn joined(own: &HealthCheck, shared: &HealthCheck) -> HealthCheck {
    HealthCheck {
        enabled: own.enabled,
        every: own.every,
        timeout: if shared.enabled { shared.timeout } else { own.timeout },
        rise: own.rise,
        fall: own.fall,
        fastinter: own.fastinter,
        downinter: own.downinter,
        init_state: own.init_state,
        agent: own.agent.clone(),
        sni: own.sni.clone(),
        observe: own.observe,
        error_limit: own.error_limit,
        on_error: own.on_error,
        port: own.port,
        addr: own.addr,
        tls: own.tls,
        send_proxy: own.send_proxy,
        h2: own.h2 || shared.h2,
        ..shared.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use uniproxy_config::model::{Address, Sni};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let d = std::env::temp_dir().join(format!("uniproxy-newcomer-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            TempDir(d)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base_wanted(ca: Option<PathBuf>, sni: Option<Sni>) -> Wanted {
        let addr: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mut backend = Backend::new(Address::Ip(addr));
        backend.tls = true;
        let tls = BackendTls { verify: true, ca, sni, ..BackendTls::default() };
        Wanted { backend, tls, socket: ServerSocket::default(), health: HealthCheck::default() }
    }

    #[test]
    fn runtime_newcomer_confines_tls_files_and_refuses_file_converters() {
        let root = TempDir::new("confine");
        let cfg_dir = root.0.join("cfg");
        fs::create_dir_all(&cfg_dir).unwrap();

        let outside = root.0.join("outside.pem");
        fs::write(&outside, "not-a-cert").unwrap();
        fs::write(cfg_dir.join("inside.pem"), "not-a-cert").unwrap();
        std::os::unix::fs::symlink(&outside, cfg_dir.join("escape.pem")).unwrap();

        let acls = AclSet::new().with_base_dir(&cfg_dir);
        let addr: Addrs = "127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap().into();
        let shared = (HealthCheck::default(), ServerSocket::default());

        // Relative file inside config dir is read and reaches PEM validation.
        let in_err = Newcomer::new(&base_wanted(Some(PathBuf::from("inside.pem")), None), addr.clone(), (&shared.0, &shared.1), &acls, Some(cfg_dir.clone()))
            .err()
            .unwrap();
        assert!(in_err.contains("no CA certificate"), "expected PEM parse error for in-dir file, got: {in_err}");

        // Absolute path, parent traversal, and escaping symlink must all be refused BEFORE opening,
        // without leaking cfg_dir or reading the file contents.
        for bad in [outside.clone(), PathBuf::from("../outside.pem"), PathBuf::from("escape.pem")] {
            let err = Newcomer::new(&base_wanted(Some(bad.clone()), None), addr.clone(), (&shared.0, &shared.1), &acls, Some(cfg_dir.clone()))
                .err()
                .unwrap_or_else(|| panic!("runtime newcomer must refuse {}", bad.display()));
            assert!(err.contains("within the configuration directory"), "{}: {err}", bad.display());
            assert!(!err.contains(&root.0.display().to_string()), "error leaked host path: {err}");
        }

        // A FIFO inside cfg_dir must be refused immediately without blocking.
        let fifo = cfg_dir.join("pipe.pem");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let fifo_err = Newcomer::new(&base_wanted(Some(PathBuf::from("pipe.pem")), None), addr.clone(), (&shared.0, &shared.1), &acls, Some(cfg_dir.clone()))
            .err()
            .unwrap();
        assert!(fifo_err.contains("not a regular file"), "{fifo_err}");

        // File-reading converter in runtime SNI expression must be refused.
        let map_file = root.0.join("secret.map");
        fs::write(&map_file, "a b\n").unwrap();
        for reading in ["str(a),map(FILE)", "src,mmdb(FILE,city)", "src, mmdb(FILE,city)", "str(a),jwt_verify(RS256,FILE)"] {
            let sni = Sni::Format(format!("%[{}]", reading.replace("FILE", &map_file.display().to_string())));
            let err = Newcomer::new(&base_wanted(None, Some(sni)), addr.clone(), (&shared.0, &shared.1), &acls, Some(cfg_dir.clone()))
                .err()
                .unwrap_or_else(|| panic!("a file is read at runtime: {reading}"));
            assert!(err.contains("not allowed at runtime"), "{reading}: {err}");
            assert!(!err.contains(&root.0.display().to_string()), "error leaked path: {err}");
        }
    }

    #[test]
    fn what_a_command_says_does_not_read_the_environment() {
        let acls = AclSet::new();
        let addr: Addrs = "127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap().into();
        let shared = (HealthCheck::default(), ServerSocket::default());
        let joins = |wanted: &Wanted| Newcomer::new(wanted, addr.clone(), (&shared.0, &shared.1), &acls, None).map(|_| ());
        let unchecked = HealthCheck { enabled: false, ..HealthCheck::default() };
        let sni = |text: &str| Wanted { health: unchecked.clone(), ..base_wanted(None, Some(Sni::Format(text.into()))) };
        joins(&sni("%[req.hdr(host),host_only]")).expect("a name of the request");
        let refused = joins(&sni("a%[env(PATH),bytes(0,30),hex].test")).expect_err("the environment");
        assert!(refused.contains("env()"), "{refused}");
        let mut pooled = sni("a.test");
        pooled.backend.pool_name = Some("%[env(PATH)]".into());
        assert!(joins(&pooled).is_err());
    }
}
