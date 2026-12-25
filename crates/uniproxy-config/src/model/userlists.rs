//! Списки пользователей (`userlists`).

/// Список пользователей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserlistDef {
    pub name: String,
    pub users: Vec<UserDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDef {
    pub name: String,
    /// Хеш crypt(3) (`$6$…`, `$5$…`, `$2b$…`) или открытый пароль (`insecure_password`).
    pub password: UserPassword,
    pub groups: Vec<String>,
    /// Где пользователь объявлен (для сообщений об ошибках хеша).
    pub file: String,
    pub line: usize,
}

#[derive(Clone, PartialEq, Eq)]
pub enum UserPassword {
    Hash(String),
    Insecure(String),
}

impl std::fmt::Debug for UserPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A hash may be printed; a password is not.
        match self {
            UserPassword::Hash(hash) => f.debug_tuple("Hash").field(hash).finish(),
            UserPassword::Insecure(_) => f.debug_tuple("Insecure").field(&"<redacted>").finish(),
        }
    }
}
