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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserPassword {
    Hash(String),
    Insecure(String),
}
