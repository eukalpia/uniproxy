//! Сокеты команд (`listen.command_sockets`): stats-сокет HAProxy.

use super::listen::{Address, ListenOptions};
use super::secret::Secret;

/// Один сокет команд.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSocket {
    pub address: Address,
    /// Параметры сокета. Права на файл unix-сокета, если их нет, — 0600.
    pub opts: ListenOptions,
    /// Что можно тому, кто подключился. По умолчанию, как в HAProxy, `operator`.
    pub level: AccessLevel,
    /// В каком виде приходит важность сообщений, пока соединение не попросит другой.
    pub severity_output: SeverityOutput,
    /// Что надо сказать первым делом: `auth <токен>`.
    pub token: Option<Secret>,
    /// Порт открыт другим машинам без токена, и так задумано.
    pub insecure: bool,
}

/// Уровень доступа к командам, как у `stats socket ... level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessLevel {
    User,
    #[default]
    Operator,
    Admin,
}

/// `stats socket ... severity-output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeverityOutput {
    #[default]
    None,
    Number,
    String,
}
