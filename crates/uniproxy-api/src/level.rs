//! Permission levels of the stats socket (`level user|operator|admin` on `stats socket`).

/// A permission level. Ordered: `User < Operator < Admin`. A command runs when the session level
/// is at least the command's level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    User,
    Operator,
    Admin,
}

impl Level {
    /// Parses the HAProxy spelling (`user`, `operator`, `admin`).
    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "user" => Some(Level::User),
            "operator" => Some(Level::Operator),
            "admin" => Some(Level::Admin),
            _ => None,
        }
    }

    /// The HAProxy spelling of the level.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::User => "user",
            Level::Operator => "operator",
            Level::Admin => "admin",
        }
    }
}
