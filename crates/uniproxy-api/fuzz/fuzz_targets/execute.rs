#![no_main]

//! Parse and execute against a backend that accepts every change. Checks that the executor
//! never panics for any parsed command at any permission level.

use libfuzzer_sys::fuzz_target;
use uniproxy_api::{
    AdminState, Backend, FrontendControl, HealthState, Info, Level, ServerControl, ServerState,
    Session, StatRow, Weight, execute, parse_line,
};

/// A backend that accepts every change. Holds its own control objects, so no per-call allocation.
struct Sink {
    accept: Accept,
}

struct Accept;

impl ServerControl for Accept {
    fn set_admin_state(&mut self, _: AdminState) -> Result<(), String> {
        Ok(())
    }
    fn set_weight(&mut self, _: Weight) -> Result<(), String> {
        Ok(())
    }
    fn weights(&self) -> (u32, u32) {
        (1, 1)
    }
    fn set_addr(&mut self, _: &str, _: Option<u16>) -> Result<(), String> {
        Ok(())
    }
    fn set_health(&mut self, _: HealthState) -> Result<(), String> {
        Ok(())
    }
    fn set_agent(&mut self, _: bool) -> Result<(), String> {
        Ok(())
    }
    fn set_health_check(&mut self, _: bool) -> Result<(), String> {
        Ok(())
    }
    fn set_agent_check(&mut self, _: bool) -> Result<(), String> {
        Ok(())
    }
    fn set_maxconn(&mut self, _: u32) -> Result<(), String> {
        Ok(())
    }
    fn shutdown_sessions(&mut self) -> Result<(), String> {
        Ok(())
    }
}

impl FrontendControl for Accept {
    fn set_enabled(&mut self, _: bool) -> Result<(), String> {
        Ok(())
    }
    fn set_maxconn(&mut self, _: u32) -> Result<(), String> {
        Ok(())
    }
    fn shutdown(&mut self) -> Result<(), String> {
        Ok(())
    }
}

impl Backend for Sink {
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
        vec!["b".into()]
    }
    fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn ServerControl> {
        Some(&mut self.accept)
    }
    fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> {
        Some(&mut self.accept)
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(cmds) = parse_line(line) else {
        return;
    };
    let mut backend = Sink { accept: Accept };
    for level in [Level::User, Level::Operator, Level::Admin] {
        let mut session = Session::new(level);
        for cmd in &cmds {
            let _ = execute(cmd, &mut session, &mut backend);
        }
    }
});
