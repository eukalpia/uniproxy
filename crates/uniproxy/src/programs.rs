//! The programs of health checks (`health.external`): whether each of them can run where this process is
//! going to be.

use uniproxy_config::model::{Action, CheckKind, Config, HealthCheck};
use uniproxy_core::health::external::{self, Allowed, ExternalProbe};

/// Lets the checks start programs, if the configuration says so.
pub(crate) fn allow(config: &Config) {
    if let Some(how) = config.run.external_checks {
        external::allow(Allowed { keep_env: how.preserve_env, setuid: how.setuid, at_once: how.at_once });
    }
}

/// Looks for each program, inside of the `chroot` if there is one. (Whether its libraries are there as well is
/// seen by the first check.)
pub(crate) fn find(config: &Config) -> Result<(), String> {
    let of_routes = config.sites.iter().flat_map(|s| &s.routes).filter_map(|r| match &r.action {
        Action::Proxy(p) => Some((&p.health, &p.backends)),
        _ => None,
    });
    let of_pools = config.streams().flat_map(|t| t.pools()).map(|p| (&p.health, &p.backends));
    let checks = of_routes.chain(of_pools).flat_map(|(health, backends)| {
        let named = backends.iter().filter_map(|b| b.check.as_ref()?.base.as_deref());
        std::iter::once(health).chain(named)
    });
    checks.filter(|check| check.enabled).try_for_each(|check| find_one(check, config))
}

fn find_one(check: &HealthCheck, config: &Config) -> Result<(), String> {
    let CheckKind::External { command, path } = &check.kind else { return Ok(()) };
    let probe = ExternalProbe { command: command.clone(), path: path.clone() };
    probe.find(config.run.chroot.as_deref()).map(drop)
}
