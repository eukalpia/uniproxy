//! Как открываются соединения к серверам: откуда и с какими параметрами сокета.

use std::net::SocketAddr;
use std::time::Duration;

use super::listen::TcpKeepAlive;
use super::secret::Secret;

/// `server_socket` маршрута и TCP-листенера; `socket` сервера, где он отличается. У соединений к
/// unix-сокетам ничего этого нет.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSocket {
    /// Адрес, с которого подключаться (HAProxy `source`). Проверки идут с него же.
    pub source: Option<Source>,
    /// Адрес, которым показаться серверу вместо своего (HAProxy `source ... usesrc`).
    pub transparent: Option<Transparent>,
    /// Интерфейс, через который идти, что бы ни говорили маршруты (`source ... interface`; Linux).
    pub interface: Option<String>,
    /// Сетевое пространство имён, из которого подключаться (HAProxy `namespace`; Linux).
    pub namespace: Option<String>,
    /// Keep-alive TCP (HAProxy `option srvtcpka`).
    pub keepalive: Option<TcpKeepAlive>,
    /// Закрывать сбросом (HAProxy `option nolinger`).
    pub nolinger: bool,
    /// Сколько отправленному ждать подтверждения сервера (HAProxy `tcp-ut`; Linux).
    pub tcp_user_timeout: Option<Duration>,
    /// TCP Fast Open (HAProxy `tfo`; Linux).
    pub tfo: bool,
    /// Алгоритм, который решает, как быстро слать (HAProxy `cc`; Linux, FreeBSD).
    pub congestion_control: Option<String>,
    /// Пароль, которым подписан каждый пакет (HAProxy `tcp-md5sig`; Linux).
    pub tcp_md5: Option<Secret>,
    /// Прокси SOCKS4, через который подключаться (HAProxy `socks4`). Остальные параметры тогда
    /// относятся к соединению с ним.
    pub socks4: Option<SocketAddr>,
}

/// `source`: адрес, адрес с портом или с диапазоном портов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// Порт 0: любой. Адрес `0.0.0.0` или `::`: тот, что выберет система.
    pub addr: SocketAddr,
    /// Первый и последний из портов, если они не любые (Linux 6.3).
    pub ports: Option<(u16, u16)>,
}

/// `transparent`: чей адрес видит сервер. Слова те же, что у HAProxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transparent {
    /// `clientip`: адрес клиента, порт любой.
    ClientIp,
    /// `client`: адрес и порт клиента.
    Client,
    /// Один адрес для всех.
    Address(SocketAddr),
    /// Формат с `%[…]`, который даёт адрес, с портом или без.
    Format(String),
}

impl ServerSocket {
    /// То, чего здесь не сказано, как в `base`. Адрес со всем, что к нему относится, берётся целиком
    /// отсюда или оттуда, как в HAProxy.
    pub fn or(self, base: &ServerSocket) -> ServerSocket {
        let own = self.source.is_some() || self.transparent.is_some() || self.interface.is_some();
        let from = if own { self.clone() } else { base.clone() };
        ServerSocket {
            source: from.source,
            transparent: from.transparent,
            interface: from.interface,
            namespace: self.namespace.or_else(|| base.namespace.clone()),
            keepalive: self.keepalive.or_else(|| base.keepalive.clone()),
            nolinger: self.nolinger || base.nolinger,
            tcp_user_timeout: self.tcp_user_timeout.or(base.tcp_user_timeout),
            tfo: self.tfo || base.tfo,
            congestion_control: self.congestion_control.or_else(|| base.congestion_control.clone()),
            tcp_md5: self.tcp_md5.or_else(|| base.tcp_md5.clone()),
            socks4: self.socks4.or(base.socks4),
        }
    }
}
