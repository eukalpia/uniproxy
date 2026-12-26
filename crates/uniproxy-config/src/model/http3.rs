//! HTTP/3 к клиентам: где его слушать и сколько клиенту можно.

use std::time::Duration;

use super::{Address, ListenOptions};

/// `listen.http3`: QUIC (UDP) для тех же сайтов и сертификатов, что у `listen.https`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http3Listen {
    /// `:port` или IP и порт.
    pub address: Address,
    /// Из параметров сокета у UDP есть только `interface`, `v4v6`, `v6only` и `transparent`.
    pub opts: ListenOptions,
    pub advertise: Advertise,
    /// `early_data`: как у `listen.https` (0-RTT).
    pub early_data: bool,
}

/// Что ответы по HTTPS говорят клиентам об HTTP/3 в поле `alt-svc` (RFC 7838): без него браузер о
/// нём не узнает.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Advertise {
    Off,
    /// Порт, на котором HTTP/3 слушают.
    #[default]
    Own,
    /// Другой порт: перед машиной стоит то, что порты меняет.
    Port(u16),
}

/// `limits.http3`: предел каждого соединения HTTP/3. По умолчанию — как для открытого сайта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http3 {
    /// Запросов одновременно на соединение. От 1 до 10 000.
    pub max_streams: u32,
    /// Запросов за жизнь соединения: после последнего клиент открывает новое. `None`: без предела.
    pub max_total_streams: Option<u32>,
    /// Сколько тела одного запроса клиент может прислать, пока его не прочли. От 64 КиБ до 4 МиБ.
    pub stream_window: u32,
    /// То же для всех запросов соединения: столько памяти может занять один клиент. От 64 КиБ до
    /// 16 МиБ.
    pub connection_window: u32,
    /// Сколько ответов соединения хранится, пока клиент не подтвердил их получение. От 64 КиБ до
    /// 16 МиБ.
    pub send_window: u32,
    /// Соединение, по которому столько времени ничего не приходит, закончено. От 1 секунды до 10
    /// минут.
    pub idle_timeout: Duration,
    /// Как выбирается скорость отправки.
    pub congestion: Congestion,
    /// Когда столько рукопожатий потока ещё не закончены, новый клиент должен сначала подтвердить
    /// свой адрес, что стоит ему одного обмена. 0: всегда.
    pub retry_from: u32,
    /// То же, но незаконченные рукопожатия считаются на всех потоках вместе (HAProxy `tune.quic.fe.sec.retry-threshold`).
    /// От 0 до 1 000 000.
    pub retry_from_total: Option<u32>,
    /// HAProxy `tune.quic.mem.tx-max`: сколько неподтверждённых ответов хранят все соединения вместе. От 1 МиБ. `None`:
    /// каждое ограничивает только `send_window`.
    pub send_memory: Option<u64>,
    /// Рукопожатий одновременно на поток. Сверх — без ответа. От 1 до 100 000.
    pub max_handshakes: u32,
    /// Отменённых запросов клиента в секунду, сверх — соединение закрывается. От 1 до 1000.
    pub max_resets_per_second: u32,
    /// HAProxy `tune.quic.sec.stateless-reset-rate`: сколько раз в секунду сказать клиенту, что его
    /// соединения здесь уже нет (Stateless Reset), на все потоки вместе. От 1 до 1 000 000.
    pub stateless_resets_per_second: Option<u32>,
    /// Нарушений протокола за жизнь соединения, затем оно закрывается. От 1 до 100 000.
    pub glitches_threshold: u32,
    /// Клиент может продолжить с другого адреса: телефон перешёл из Wi-Fi в сотовую сеть.
    pub migration: bool,
    /// Много датаграмм одним системным вызовом, где система умеет.
    pub segmentation: bool,
    /// WebSocket внутри соединения HTTP/3 (RFC 9220).
    pub websocket: bool,
}

/// Управление перегрузкой соединений QUIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Congestion {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

impl Default for Http3 {
    fn default() -> Self {
        Http3 {
            max_streams: 100,
            max_total_streams: None,
            stream_window: 512 * 1024,
            connection_window: 1024 * 1024,
            send_window: 1024 * 1024,
            idle_timeout: Duration::from_secs(30),
            congestion: Congestion::Cubic,
            retry_from: 100,
            retry_from_total: None,
            send_memory: None,
            max_handshakes: 1000,
            max_resets_per_second: 100,
            stateless_resets_per_second: None,
            glitches_threshold: 100,
            migration: true,
            segmentation: true,
            websocket: true,
        }
    }
}
