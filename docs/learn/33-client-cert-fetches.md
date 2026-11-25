# 33. Сэмплы клиентского сертификата (`ssl_c_*`)

Прочитано:
- `reference/haproxy/doc/configuration.txt`, раздел 7.3.4 (строки 27870–28060): смысл каждого `ssl_c_*`,
  формат `<entry>,<occ>,<format>`, пример `ssl_c_san`.
- `reference/haproxy/src/ssl_sample.c`: `smp_fetch_ssl_x_*` (`der`, `serial`, `sha1`, `notafter`,
  `notbefore`, `i_dn`, `s_dn`, `san`, `version`, `sig_alg`, `key_alg`), `val_dnfmt`.
- `reference/haproxy/src/ssl_utils.c`: `ssl_sock_get_serial`, `ssl_sock_get_time`,
  `ssl_sock_get_dn_entry`, `ssl_sock_get_dn_formatted`, `ssl_sock_get_dn_oneline`.
- `reference/haproxy/reg-tests/ssl/ssl_client_samples.vtci`: ожидаемые значения для `client1.pem`.

Код: `crates/uniproxy-acl/src/fetch/cert.rs` (сэмплы и разбор DER), `cert/dn.rs` (имена и
экранирование DN), `cert/san.rs` (subjectAltName). Тесты: `crates/uniproxy-acl/tests/fetch_cert.rs`,
модули `#[cfg(test)]` в тех же файлах, цель `crates/uniproxy-acl/fuzz/fuzz_targets/cert_fetches.rs`.

## Что сделано

Реализованы `ssl_c_s_dn`, `ssl_c_i_dn`, `ssl_c_serial`, `ssl_c_sha1`, `ssl_c_notbefore`,
`ssl_c_notafter`, `ssl_c_version`, `ssl_c_sig_alg`, `ssl_c_key_alg`, `ssl_c_san`, `ssl_c_err`,
`ssl_c_ca_err`, `ssl_c_ca_err_depth`. Не реализованы `ssl_c_r_dn` и `ssl_c_chain_der`: им нужна
проверенная цепочка, а `Ctx` отдаёт только лист. `ssl_c_policies` не входит в этот этап.
Ключевого слова `ssl_c_err_depth` в HAProxy 7.3.4 нет, поэтому оно не добавлено.

Разбор выполняет `x509-parser` 0.18.1 без проверки подписи (`default-features = false`). Он уже
есть в `Cargo.lock` через rcgen и `uniproxy-acme`, новых пакетов не добавляет. SHA-1 берётся из
`ring`, который crate и так использует.

## Что важно знать

- **Строка по умолчанию без экранирования.** `ssl_c_s_dn` печатает `/sn=значение` в порядке DER,
  значения как есть. `/`, `,`, `+`, `=` в значении остаются, поэтому строка неоднозначна. Это
  поведение HAProxy, мы его повторяем. В формате `rfc2253` значения экранируются
  (`,+"\<>;` получают `\`, управляющие и не-ASCII байты становятся `\XX`), порядок RDN обратный.
- **Для атрибута без короткого имени** в RFC 2253 печатается точечный OID и значение как `#` плюс
  hex его DER (`1.2.3.4.5=#0C05...`). В строке по умолчанию значение печатается текстом.
- **Серийный номер** хранится OpenSSL без лишнего нулевого байта, а отрицательное значение как
  модуль. `00 80 01` даёт `80 01`, `80 01` даёт `7F FF`. Проверено на libcrypto 3.6.
- **Даты.** UTCTime отдаётся как есть, но если год начинается с цифры 5 и больше, сэмпла нет.
  GeneralizedTime теряет префикс `20`: `20500421185942Z` даёт `500421185942Z`, как в регтесте.
- **SAN** печатается как `GENERAL_NAME_print`: `email:` в нижнем регистре, `IP Address:` с
  верхним регистром IPv6 без сжатия, `DirName:` в ONELINE-форме (`C = FR, O = Foo`), UPN
  `othername:UPN:...`, остальные otherName `othername:<unsupported>`.
- **Ошибочные поля всегда 0** на TLS. Проверка сертификата в этом прокси обрывает рукопожатие
  (нет `crt-ignore-err`), поэтому `ssl_c_err`, `ssl_c_ca_err`, `ssl_c_ca_err_depth` отвечают 0.

## Как проверено

Ожидаемые строки сверены не только с исходниками HAProxy, но и с C-обвязкой над libcrypto
3.6 (Homebrew). Она вызывает те же функции: `X509_NAME_print_ex`, `GENERAL_NAME_print`,
`OBJ_nid2sn`, `ASN1_STRING`-данные. Сертификат `client1` из регтеста даёт все значения регтеста.
Сертификаты OpenSSL (повторяющийся CN, многозначный RDN, UTF-8, все виды SAN) лежат в
`crates/uniproxy-acl/tests/fixtures/`. Остальные выпускает rcgen с фиксированными значениями.
Фаззинг `cert_fetches` прогнан 60 секунд, 333 тысячи запусков, без падений.

## Отступления

- Алгоритм вне таблицы (`OBJ_nid2sn` знает больше) даёт отсутствие сэмпла, а не `UNDEF`.
- Некорректный UTF-8 или неподдерживаемый тип значения в RFC 2253 даёт отсутствие сэмпла.
- Дубликат расширения SAN, данные после DER сертификата, IP длиной не 4 и не 16 байт дают
  отсутствие сэмпла. HAProxy в первом случае берёт первое расширение.
- Печать `X400Address` и `EDIPartyName` взята по памяти OpenSSL и не проверена.
