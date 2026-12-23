//! The frontends, backends and servers that a rule may name.

use std::collections::{HashMap, HashSet};

/// What there is to name in `nbsrv(<backend>)`, `srv_conn(<backend>/<server>)`, `fe_conn(<frontend>)`.
#[derive(Debug, Clone, Default)]
pub struct Names {
    pub frontends: HashSet<String>,
    /// The servers of each backend, by all the names they go by.
    pub backends: HashMap<String, HashSet<String>>,
}

impl Names {
    pub(crate) fn check_frontend(&self, name: &str) -> Result<(), String> {
        match self.frontends.contains(name) {
            true => Ok(()),
            false => Err(format!("there is no frontend '{name}'")),
        }
    }

    pub(crate) fn check_backend(&self, name: &str) -> Result<(), String> {
        match self.backends.contains_key(name) {
            true => Ok(()),
            false => Err(format!("there is no backend '{name}'")),
        }
    }

    /// `[<backend>/]<server>`. Which backend it is without a name is only known for a request, so
    /// any that has the server will do.
    pub(crate) fn check_server(&self, name: &str) -> Result<(), String> {
        let found = match name.split_once('/') {
            Some((backend, server)) => {
                self.check_backend(backend)?;
                self.backends[backend].contains(server)
            }
            None => self.backends.values().any(|servers| servers.contains(name)),
        };
        if found { Ok(()) } else { Err(format!("there is no server '{name}'")) }
    }
}
