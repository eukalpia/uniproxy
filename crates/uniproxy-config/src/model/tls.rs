//! TLS: глобальные настройки, клиентская аутентификация, версии.

use std::path::PathBuf;

use super::acme_dns::{DnsProvider, OnDemand};

/// Версия TLS: `1.2` или `1.3` (TLS 1.0 и 1.1 не поддерживаются).
pub use uniproxy_tls::TlsVersion;
/// The crt-list parser, which the importer uses to read the files that a `crt-list` names.
pub use uniproxy_tls::parse_crt_list;
/// Чей порядок решает, какой из общих наборов шифров берётся (`cipher_order`).
pub use uniproxy_tls::CipherOrder;
/// The errors of client certificates, in the words of OpenSSL.
pub use uniproxy_tls::{CertErrors, Ignored};
pub use uniproxy_tls::{
    ListRead, curve_canonical_name, curve_names, read_ciphers, read_ciphersuites, read_curves, read_sigalgs, sigalg_names, suite_iana_name, suite_version,
    suites_of_version,
};

/// TLS админ-эндпоинта: сертификат и ключ, и необязательная проверка клиентских сертификатов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// `client_auth` как у сайта: CA клиентов и требование сертификата.
    pub client_auth: Option<ClientAuth>,
}

/// Глобальные настройки TLS: и для сайтов, и для TLS-листенера.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalTls {
    /// Почта для ACME. Пока не задана, автоматический HTTPS работает без неё.
    pub acme_email: Option<String>,
    /// Адрес каталога ACME. `None` — Let's Encrypt (боевой).
    pub acme_ca: Option<String>,
    /// Каталог для аккаунта и сертификатов ACME. `None` — значение по умолчанию бинарника.
    pub storage: Option<PathBuf>,
    /// Для сайтов, и для TCP-слушателей, у которых не сказано иное.
    pub policy: TlsPolicy,
    /// Файлы сертификатов и каталоги с ними (`certs`), по порядку конфигурации.
    pub certs: Vec<CertRef>,
    /// Клиент, чьё имя не покрыто сертификатом, и клиент без SNI, получают сертификат из этого
    /// файла или каталога (`default_cert`; каталог — его первый файл), или пары `{cert, key}`.
    /// Файл тоже обслуживается под своими именами. `None` — не получают.
    pub default_cert: Option<CertRef>,
    /// Файлы списков сертификатов (`crt_lists`, crt-list HAProxy): строка на сертификат, с
    /// параметрами в скобках и фильтрами SNI. Читаются процессом и перечитываются при перезагрузке.
    pub crt_lists: Vec<PathBuf>,
    /// `crt_store`: certificates that ACME issues for names given here (HAProxy `crt-store` with
    /// `load ... acme`). Each names its section.
    pub crt_store: Vec<CrtStoreAcme>,
    /// `strict_sni`: a name that no certificate has, and a client without a name, get no
    /// certificate (the handshake fails), instead of the default one (HAProxy `strict-sni`).
    pub strict_sni: bool,
    /// `key_del_ext`: the key of `foo.crt` is `foo.key`, not `foo.crt.key` (HAProxy
    /// `ssl-load-extra-del-ext`). Only the key file beside a certificate is looked up this way.
    pub key_del_ext: bool,
    /// `jwt_certs`: сертификаты и открытые ключи для `jwt_verify_cert`: имя, которое может стоять в правиле или в
    /// переменной, и файл (HAProxy `load ... jwt on` в crt-store).
    pub jwt_certs: Vec<(String, PathBuf)>,
    /// Правила и журнал видят ключи TLS-сессий (`keylog`, HAProxy `tune.ssl.keylog`): кто их прочтёт, расшифрует
    /// запись трафика.
    pub keylog: bool,
    /// HAProxy `issuers-chain-path`: a directory with the chains for certificates that come alone.
    pub issuers: Option<PathBuf>,
    /// `ocsp`: the automatic update of the OCSP responses that are stapled (HAProxy `ocsp-update`).
    pub ocsp: OcspUpdate,
    /// `cert_options`: the OCSP of single certificate files (HAProxy `load ... ocsp issuer
    /// ocsp-update`).
    pub cert_options: Vec<CertOptions>,
    /// `acme_eab`: the CA's external account binding for creating the ACME account (HAProxy
    /// `eab-key-id`, `eab-mac-key`, `eab-mac-alg`). `None` — no binding.
    pub acme_eab: Option<AcmeEab>,
    /// `acme_profile`: the certificate profile requested from the CA (HAProxy `profile`). `None` —
    /// the CA's default.
    pub acme_profile: Option<String>,
    /// `acme_key_curve`: the curve of the certificate key (HAProxy `keytype ECDSA` with `curves`).
    /// P-256 by default; HAProxy's default is P-384.
    pub acme_key_curve: AcmeKeyCurve,
    /// `acme_account_key`: the file of the account key (HAProxy `account-key`). Created if missing.
    /// `None` — `account.key.pem` in `storage`.
    pub acme_account_key: Option<PathBuf>,
    /// `acme_challenge`: `http-01` (default) or `dns-01`, which proves wildcard names (HAProxy
    /// `challenge`). With `dns-01` the TXT records are written by the operator, and the CA is asked
    /// after `acme_dns_delay`.
    pub acme_challenge: AcmeChallengeType,
    /// `acme_dns_delay`: the pause after the TXT records are published, before they are checked
    /// (HAProxy `challenge-ready delay` with `dns-delay`). Required with `dns-01`; more than zero.
    pub acme_dns_delay: Option<std::time::Duration>,
    /// `acme_dns_cli`: wait until the operator says the TXT record is there, with `acme
    /// challenge_ready` (HAProxy `challenge-ready cli`).
    pub acme_dns_cli: bool,
    /// `acme_dns_timeout`: the longest wait for that signal (HAProxy `dns-timeout`). `None`: 600s. It
    /// is not counted against the order's own deadline.
    pub acme_dns_timeout: Option<std::time::Duration>,
    /// `acme_provider_name`: the DNS provider name passed to the external provisioning tool (HAProxy
    /// `provider-name`). Printed with the TXT record for dns-01; no `dpapi` sink exists here.
    pub acme_provider_name: Option<String>,
    /// `acme_vars`: free text for the external tool (HAProxy `acme-vars`), printed with the record.
    pub acme_vars: Option<String>,
    /// `acme_dns_check`: before the CA is asked, the TXT record is looked up at the resolvers of
    /// `dns` until it has the value (HAProxy `challenge-ready dns`).
    pub acme_dns_check: bool,
    /// `acme_dns_provider`: who writes the TXT records of `dns-01`. `None`: the operator does.
    pub acme_dns_provider: Option<DnsProvider>,
    /// `acme_reuse_key`: the next certificate has the key of the last one (HAProxy `reuse-key`).
    pub acme_reuse_key: bool,
    /// `on_demand`: for the sites with `tls: on_demand`.
    pub on_demand: Option<OnDemand>,
    /// `acme_scheduler`: `auto` renews the certificates by itself; `off` only on `acme renew`
    /// (HAProxy `acme.scheduler`).
    pub acme_scheduler: AcmeScheduler,
}

/// `acme_scheduler`: whether the ACME tasks renew the certificates by themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcmeScheduler {
    #[default]
    Auto,
    Off,
}

/// One ACME section: the keys `tls.acme_*` (the section `default`), or `acme.<name>` with the
/// same keys without the prefix. Each section has its own account and state directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcmeSection {
    /// `email`: contact address of the account. `None`: no contact.
    pub email: Option<String>,
    /// `ca`: the directory URL. `None`: Let's Encrypt.
    pub ca: Option<String>,
    /// `eab`: the external account binding (HAProxy `eab-key-id`, `eab-mac-key`, `eab-mac-alg`).
    pub eab: Option<AcmeEab>,
    /// `profile`: the certificate profile the CA is asked for. `None`: the CA's default.
    pub profile: Option<String>,
    /// `key_curve`: the curve of the certificate key.
    pub key_curve: AcmeKeyCurve,
    /// `account_key`: the account key file. `None`: `account.key.pem` in the state directory.
    pub account_key: Option<PathBuf>,
    /// `challenge`: the challenge type.
    pub challenge: AcmeChallengeType,
    /// `dns_delay`: the pause after the TXT records are published.
    pub dns_delay: Option<std::time::Duration>,
    /// `dns_cli`: wait for `acme challenge_ready` before the CA is asked.
    pub dns_cli: bool,
    /// `dns_timeout`: the longest wait for that signal. `None`: 600 s.
    pub dns_timeout: Option<std::time::Duration>,
    /// `dns_check`: see `acme_dns_check`.
    pub dns_check: bool,
    /// `provider_name`: see `acme_provider_name`.
    pub provider_name: Option<String>,
    /// `vars`: see `acme_vars`.
    pub vars: Option<String>,
    /// `dns_provider`: see `acme_dns_provider`.
    pub dns_provider: Option<DnsProvider>,
    /// `reuse_key`: see `acme_reuse_key`.
    pub reuse_key: bool,
}

/// `tls.crt_store`: a certificate that a section issues for the names given (HAProxy `load crt
/// ... acme NAME domains ... ips ...`). The first name is the certificate's name unless `alias` is
/// given; `acme status` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrtStoreAcme {
    /// `alias`: the name of the certificate. `None`: the first domain, or the first IP address.
    pub alias: Option<String>,
    /// `acme`: the section that issues it.
    pub section: String,
    /// `domains`: the DNS names in the certificate. The first one is the CN.
    pub domains: Vec<String>,
    /// `ips`: IP addresses in the certificate as IP SANs (RFC 8738).
    pub ips: Vec<std::net::IpAddr>,
    /// `keytype: ECDSA` with `curves`. The key of the certificate; `P-256` unless `curves` says otherwise.
    pub key_curve: AcmeKeyCurve,
    /// `generate_dummy`: the temporary certificate of the entry is made with the key given here, at
    /// once, and not with the default one (HAProxy `generate-dummy`).
    pub generate_dummy: bool,
}

impl CrtStoreAcme {
    /// The name of the certificate: in the state, in `acme status` and in `acme renew`.
    pub fn cert_name(&self) -> String {
        let first_ip = || self.ips.first().map(|ip| ip.to_string());
        self.alias.clone().or_else(|| self.domains.first().cloned()).or_else(first_ip).unwrap_or_default()
    }
}

/// A section of the top-level `acme` block, with its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedAcme {
    pub name: String,
    pub section: AcmeSection,
}

impl GlobalTls {
    /// The section `default`: the `tls.acme_*` keys.
    pub fn default_acme(&self) -> AcmeSection {
        AcmeSection {
            email: self.acme_email.clone(),
            ca: self.acme_ca.clone(),
            eab: self.acme_eab.clone(),
            profile: self.acme_profile.clone(),
            key_curve: self.acme_key_curve,
            account_key: self.acme_account_key.clone(),
            challenge: self.acme_challenge,
            dns_delay: self.acme_dns_delay,
            dns_cli: self.acme_dns_cli,
            dns_timeout: self.acme_dns_timeout,
            dns_check: self.acme_dns_check,
            provider_name: self.acme_provider_name.clone(),
            vars: self.acme_vars.clone(),
            dns_provider: self.acme_dns_provider.clone(),
            reuse_key: self.acme_reuse_key,
        }
    }
}

/// The challenge of the ACME certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcmeChallengeType {
    #[default]
    Http01,
    Dns01,
    /// `tls-alpn-01` (RFC 8737): the TLS listener answers the CA's handshake itself.
    TlsAlpn01,
}

/// The curve of the ACME certificate key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcmeKeyCurve {
    #[default]
    P256,
    P384,
}

/// `tls.acme_eab`: the credential the CA gives for an account. The key id and the MAC key are
/// read from their files when the account is created, as HAProxy does, so the secret stays out of
/// the configuration. Only account creation uses them. An empty file means no binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeEab {
    /// The key id, plain ASCII, one line (HAProxy `eab-key-id`).
    pub key_id_file: PathBuf,
    /// The MAC key, base64url, one line (HAProxy `eab-mac-key`).
    pub mac_key_file: PathBuf,
    /// The MAC algorithm of the binding (HAProxy `eab-mac-alg`).
    pub mac_alg: AcmeMacAlg,
}

/// The MAC algorithm of `acme_eab`. HS256 by default, as in HAProxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcmeMacAlg {
    #[default]
    Hs256,
    Hs384,
    Hs512,
}

/// `tls.ocsp`: how the stapled OCSP responses are kept up to date. Off by default: no request
/// goes to a responder unless `update` is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspUpdate {
    /// `update: on|off`. Off: responses are stapled only when they are given as files.
    pub update: bool,
    /// `min_delay`: the shortest time between two requests for one certificate (HAProxy
    /// `tune.ssl.ocsp-update.mindelay`). 5 minutes.
    pub min_delay: std::time::Duration,
    /// `max_delay`: the longest time between two requests (`tune.ssl.ocsp-update.maxdelay`). 1 hour.
    pub max_delay: std::time::Duration,
    /// `timeout`: one deadline for a whole request to a responder (`ocsp-update.timeout`). 10 seconds.
    pub timeout: std::time::Duration,
    /// `proxy`: an `http://` proxy that the requests go through (`ocsp-update.httpproxy`).
    pub proxy: Option<String>,
}

impl Default for OcspUpdate {
    fn default() -> Self {
        OcspUpdate {
            update: false,
            min_delay: std::time::Duration::from_secs(300),
            max_delay: std::time::Duration::from_secs(3600),
            timeout: std::time::Duration::from_secs(10),
            proxy: None,
        }
    }
}

/// An entry of `certs`: a file or a directory with the key inside or beside it (`<file>.key`), or
/// a certificate file whose key is another file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertRef {
    Path(PathBuf),
    Pair { cert: PathBuf, key: PathBuf },
}

impl From<PathBuf> for CertRef {
    fn from(p: PathBuf) -> CertRef {
        CertRef::Path(p)
    }
}

/// `tls.cert_options`: the OCSP of one certificate, found by the path that names it elsewhere.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertOptions {
    /// `cert`: the path as `certs`, `default_cert` or a site writes it.
    pub cert: PathBuf,
    /// `ocsp`: a file with a DER response, instead of `<cert>.ocsp`.
    pub ocsp: Option<PathBuf>,
    /// `issuer`: a PEM with the issuer, when the chain does not have it.
    pub issuer: Option<PathBuf>,
    /// `ocsp_update`: the response is updated even when `tls.ocsp.update` is off.
    pub ocsp_update: bool,
}

/// Какой TLS принимает слушатель.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPolicy {
    /// Наименьшая версия TLS (`min_version`). По умолчанию `1.2`.
    pub min_version: TlsVersion,
    /// Наибольшая версия TLS (`max_version`). По умолчанию `1.3`.
    pub max_version: TlsVersion,
    /// Наборы шифров (`cipher_suites`): TLS 1.2 `ciphers` и TLS 1.3 `ciphersuites` вместе.
    /// Пусто — все, что есть в rustls и ring.
    pub cipher_suites: Vec<String>,
    /// `client`, по умолчанию: берётся первый набор клиента, `server`: первый из `cipher_suites`.
    pub cipher_order: CipherOrder,
    /// Кривые для ECDHE (`curves`). Пусто — все.
    pub curves: Vec<String>,
    /// Билеты сессии (`tickets`). По умолчанию `true`.
    pub tickets: bool,
    /// Алгоритмы подписи сервера (`sigalgs`) именами OpenSSL. Пусто — все.
    pub sigalgs: Vec<String>,
    /// Алгоритмы подписи клиентских сертификатов (`client_sigalgs`). Пусто — все.
    pub client_sigalgs: Vec<String>,
    /// Файл ключей билетов сессии (`ticket_keys`, `tls-ticket-keys` в HAProxy). `None`: ключи
    /// этого процесса, случайные.
    pub ticket_keys: Option<std::path::PathBuf>,
    /// Сколько живёт сессия: в кеше и в билете (`session_lifetime`, `tune.ssl.lifetime`). 5 минут.
    pub session_lifetime: std::time::Duration,
    /// Сколько сессий помнит кеш идентификаторов (`session_cache`, `tune.ssl.cachesize`). 0 — нет кеша.
    pub session_cache: u32,
    /// Отдавать сертификаты сжатыми тем, кто умеет их раскрыть (`certificate_compression`, RFC 8879,
    /// `tune.ssl.certificate-compression`). По умолчанию `true`.
    pub certificate_compression: bool,
    /// Наибольшая запись TLS в байтах (`max_record`, `tune.ssl.hard-maxrecord`). `None` — сколько
    /// позволяет TLS, 16 КиБ.
    pub max_record: Option<u16>,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        TlsPolicy {
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            cipher_suites: Vec::new(),
            cipher_order: CipherOrder::Client,
            curves: Vec::new(),
            tickets: true,
            sigalgs: Vec::new(),
            client_sigalgs: Vec::new(),
            ticket_keys: None,
            session_lifetime: std::time::Duration::from_secs(300),
            session_cache: 20_000,
            certificate_compression: true,
            max_record: None,
        }
    }
}

/// `tcp[].tls`: слушатель заканчивает TLS сам, к серверам идёт расшифрованный поток.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpTls {
    /// Сертификат для клиента, чьё имя не покрыто `certs`, и клиента без SNI: файл или каталог (его
    /// первый файл). Без него такой клиент получает отказ.
    pub cert: Option<PathBuf>,
    /// Ключ `cert`. `None`: он в том же файле или в `<файл>.key`.
    pub key: Option<PathBuf>,
    /// Файлы сертификатов и каталоги с ними; клиент получает сертификат по имени.
    pub certs: Vec<CertRef>,
    pub policy: TlsPolicy,
    /// Протоколы ALPN в порядке предпочтения. Пусто — ALPN клиента не важен.
    pub alpn: Vec<String>,
    pub client_auth: Option<ClientAuth>,
    /// Файлы crt-list (`crt_lists`), как у `tls`.
    pub crt_lists: Vec<PathBuf>,
    /// `strict_sni`, как у `tls`: без имени в строках и без SNI рукопожатие отказывает.
    pub strict_sni: bool,
}

/// `client_auth: { ca, verify, crl }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuth {
    /// PEM с CA, которыми подписаны клиентские сертификаты.
    pub ca: PathBuf,
    /// `true` (`required`, по умолчанию): без сертификата соединение не принимается.
    /// `false` (`optional`): без сертификата можно, с неверным — нет.
    pub required: bool,
    /// PEM со списками отзыва этих CA.
    pub crl: Option<PathBuf>,
    /// `ca_verify`: PEM с CA, которыми дополняется проверка цепочки, но которые не называются клиенту
    /// (HAProxy `ca-verify-file`). Название в запросе — только из `ca`.
    pub ca_verify: Option<PathBuf>,
    /// `true` (по умолчанию): CertificateRequest называет CA файла, как HAProxy. `false`
    /// (`ca_names: false`, bind `no-ca-names`): названий нет, клиент шлёт любой свой сертификат.
    pub ca_names: bool,
    /// `ignore_errors` и `ignore_ca_errors`: ошибки сертификатов, с которыми клиента пускают (bind
    /// `crt-ignore-err`, `ca-ignore-err`). По умолчанию — никакие.
    pub ignored: Ignored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsMode {
    /// The certificate is issued by ACME, in the section `section` (`default` for `tls: auto`).
    Auto { section: String },
    /// Every name that a client asks for and `tls.on_demand.ask` allows gets a certificate of its own, by ACME in the
    /// section `section`, at the first handshake.
    OnDemand { section: String },
    /// The certificate is of an authority of this server's own, for names that no public one knows.
    Internal,
    /// Только HTTP для этого сайта.
    Off,
    /// Сертификат и ключ из файлов.
    Manual { cert: PathBuf, key: PathBuf },
}
