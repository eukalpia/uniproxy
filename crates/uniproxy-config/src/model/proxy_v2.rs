//! `proxy_v2` сервера: что заголовок PROXY версии 2 говорит кроме адресов.

use super::route::RuleText;

/// `proxy_v2: { send: [tls, authority, ...], fields: { 0x20: "%[src]" } }` (HAProxy
/// `proxy-v2-options`, `send-proxy-v2-ssl`, `set-proxy-v2-tlv-fmt`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyV2 {
    /// Был ли TLS у клиента, его версия и проверен ли сертификат клиента.
    pub tls: bool,
    /// Имя (CN) из проверенного сертификата клиента. Как и три следующих, включает `tls`.
    pub tls_cn: bool,
    pub tls_cipher: bool,
    /// Чем подписан сертификат, показанный клиенту, и какой у него ключ (`RSA2048`, `EC256`).
    pub cert_sig_alg: bool,
    pub cert_key_alg: bool,
    /// Имя, которое назвал клиент: из заголовка PROXY перед нами или SNI.
    pub authority: bool,
    /// Контрольная сумма заголовка.
    pub checksum: bool,
    /// Id запроса (`unique_id` сайта).
    pub unique_id: bool,
    /// Свои поля: тип и формат значения, как в правилах.
    pub fields: Vec<(u8, RuleText)>,
}
