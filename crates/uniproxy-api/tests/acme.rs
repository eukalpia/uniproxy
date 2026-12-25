//! `acme status`, `acme renew` and `acme challenge_ready`: parsed, executed against a backend
//! with ACME certificates, and answered in the documented form.

use uniproxy_api::acme::{AcmeControl, AcmeRow, AcmeState};
use uniproxy_api::{Backend, Command, FrontendControl, Info, Level, Response, ServerControl, ServerState, Session, StatRow, execute, parse_line};

#[derive(Default)]
struct Acme;

impl AcmeControl for Acme {
    fn rows(&self) -> Vec<AcmeRow> {
        vec![AcmeRow {
            name: "ecdsa.pem".into(),
            section: "LE".into(),
            state: AcmeState::Scheduled,
            expires: Some(1_754_308_254),
            scheduled: Some(1_753_660_255),
        }]
    }
    fn renew(&self, cert: &str) -> Result<String, String> {
        if cert == "busy.pem" {
            return Err("A task is already running for busy.pem.".into());
        }
        Ok(format!("Task started for {cert}."))
    }
    fn challenge_ready(&self, cert: &str, domain: &str) -> Result<String, String> {
        let _ = (cert, domain);
        Ok("0 authorization(s) still awaiting acknowledgement.".into())
    }
}

struct Fake {
    acme: Option<Acme>,
}

impl Backend for Fake {
    fn info(&self) -> Info {
        Info::default()
    }
    fn stats(&self) -> Vec<StatRow> {
        Vec::new()
    }
    fn servers(&self) -> Vec<ServerState> {
        Vec::new()
    }
    fn backend_names(&self) -> Vec<String> {
        Vec::new()
    }
    fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn ServerControl> {
        None
    }
    fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> {
        None
    }
    fn acme(&self) -> Option<&dyn AcmeControl> {
        self.acme.as_ref().map(|a| a as &dyn AcmeControl)
    }
}

fn run(backend: &mut Fake, line: &str) -> Vec<Response> {
    let mut session = Session::new(Level::Admin);
    parse_line(line).unwrap().iter().map(|cmd| execute(cmd, &mut session, backend)).collect()
}

#[test]
fn the_three_commands_are_parsed() {
    assert!(matches!(parse_line("acme status").unwrap()[0], Command::AcmeStatus));
    assert!(matches!(&parse_line("acme renew ecdsa.pem").unwrap()[0], Command::AcmeRenew { cert } if cert == "ecdsa.pem"));
    assert!(matches!(
        &parse_line("acme challenge_ready ecdsa.pem domain *.example.com").unwrap()[0],
        Command::AcmeChallengeReady { cert, domain } if cert == "ecdsa.pem" && domain == "*.example.com"
    ));
    // The domain word is required, as in HAProxy.
    assert!(!matches!(parse_line("acme challenge_ready ecdsa.pem example.com").unwrap_or_default().first(), Some(Command::AcmeChallengeReady { .. })));
}

#[test]
fn status_prints_a_header_and_the_columns_in_order() {
    let mut b = Fake { acme: Some(Acme) };
    let out = run(&mut b, "acme status");
    let lines: Vec<&str> = out[0].text.lines().collect();
    assert!(lines[0].starts_with("# certificate\tsection\tstate\texpiration date (UTC)"));
    let f: Vec<&str> = lines[1].split('\t').collect();
    assert_eq!(f[0], "ecdsa.pem");
    assert_eq!(f[1], "LE");
    assert_eq!(f[2], "Scheduled");
    assert_eq!(f[3], "2025-08-04T11:50:54Z");
}

#[test]
fn renew_and_challenge_ready_report_what_the_backend_says() {
    let mut b = Fake { acme: Some(Acme) };
    let out = run(&mut b, "acme renew ecdsa.pem");
    assert!(!out[0].error);
    assert!(out[0].text.contains("Task started"));
    let out = run(&mut b, "acme renew busy.pem");
    assert!(out[0].error, "a second task for a running certificate is refused");
    let out = run(&mut b, "acme challenge_ready ecdsa.pem domain a.example.com");
    assert!(!out[0].error);
    assert!(out[0].text.contains("awaiting"));
}

#[test]
fn a_backend_without_acme_says_it_is_not_implemented() {
    let mut b = Fake { acme: None };
    for line in ["acme status", "acme renew x.pem", "acme challenge_ready x.pem domain a.b.c"] {
        let out = run(&mut b, line);
        assert!(out[0].error, "{line}");
        assert!(out[0].text.contains("not implemented"), "{}", out[0].text);
    }
}
