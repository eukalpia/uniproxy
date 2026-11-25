# 29. TCP-правила: tcp-request connection, session, content и tcp-response content

Прочитано: `reference/haproxy/doc/configuration.txt`: раздел 4.3 (матрица, колонки TCP RqCon,
RqSes, RqCnt, RsCnt), 4.4 (`accept`, `capture`, `close`, `expect-proxy`, `expect-netscaler-cip`,
`reject`, `silent-drop`, `set-dst`, `set-src`, `sc-*`, `switch-mode`, `track-sc*`, `use-service`),
описания `tcp-request connection|session|content`, `tcp-response content` и `inspect-delay`,
7.1.2 (целые и версии), 7.3.5 (буферные выборки: `req.len`, `req.payload`, `req.payload_lv`,
`req.ssl_*`, `req.rdp_cookie`, `res.payload`). Исходники: `reference/haproxy/src/tcp_rules.c`
(цикл `tcp_inspect_request`, `tcp_action_track_sc`, `tcp_action_capture`), `acl.c` (ACL_TEST_MISS,
строки 1080-1125), `payload.c` (`req.ssl_hello_type`, `req.ssl_ver`), `tools.c`
(`strl2llrc_dotted`).

Код: `crates/uniproxy-rules/src/{rule,parse,eval,edits,matrix}.rs`,
`crates/uniproxy-acl/src/{wire,tls,rdp,ctx,cond,fetch,fetch/buffer}.rs`.
Тесты: `crates/uniproxy-rules/tests/tcp_{parse,eval}.rs`,
`crates/uniproxy-acl/tests/{tls_client_hello,tls_props,rdp_cookie,payload_fetch}.rs`.
Фаззер: `crates/uniproxy-acl/fuzz/fuzz_targets/client_hello.rs`.

## Как устроено в HAProxy

Четыре TCP-фазы, у каждой своя колонка матрицы:

- `tcp-request connection` (RqCon): вызывается на новом соединении, до чтения данных. Условия не
  могут смотреть на содержимое.
- `tcp-request session` (RqSes): вызывается после того, как сессия подтверждена (рукопожатия
  пройдены). Буферов ещё нет.
- `tcp-request content` (RqCnt): вызывается при каждом пополнении буфера запроса, пока не
  сработает решение (`accept`, `reject`, `switch-mode`) или не истечёт `inspect-delay`.
- `tcp-response content` (RsCnt): то же для буфера ответа сервера.

Правила идут по порядку. `accept`, `reject`, `silent-drop`, `close`, `switch-mode`, `use-service`
заканчивают список. Остальные (`track-sc*`, `sc-*`, `set-var`, `capture`, `set-src`, `set-dst`,
`expect-*`) записывают эффект и идут дальше. Если ни одно правило не решило, соединение
принимается.

Ключевое место: `tcp_inspect_request` (tcp_rules.c). Условие, которое нельзя решить, потому что
данные могут ещё прийти, даёт `ACT_RET_YIELD`, а в `acl.c` это `ACL_TEST_MISS`. Выборка
`SMP_F_MAY_CHANGE` отсутствует, пока её буфер полный. Правила при этом не выполняются повторно:
`missing_data` запоминает правило, с которого продолжать. Когда `inspect-delay` истекает,
проверка идёт ещё раз с `SMP_OPT_FINAL`, и неразрешённые `MISS` становятся `FAIL`.

Логика трёх значений (`acl.c`, `acl_exec_cond`):

- совпадение (PASS) считается окончательным, даже если данные ещё меняются;
- несовпадение или отсутствие выборки при изменяющихся данных даёт MISS;
- несовпадение полной выборки даёт FAIL, потому что её байты уже не изменятся.

Поэтому `req.len eq 0` совпадает сразу, а `req.len gt 3` ждёт данных. `unless` и `!` MISS не
превращают в PASS, MISS остаётся MISS.

## API

```rust
let rs = RuleSet::parse(&lines, &acls, Phase::TcpRequestContent)?;
let mut edits = Edits::default();              // одна на соединение и фазу
let v = rs.eval_tcp(&ctx, &mut scratch, &mut edits, final_call);
```

- `Phase`: `TcpRequestConnection`, `TcpRequestSession`, `TcpRequestContent`,
  `TcpResponseContent`. Ключевые слова: `tcp-request connection` и т. д.
- `TcpVerdict`: `Continue` (ничего не решено, соединение принимается), `Accept`, `Reject`,
  `SilentDrop { rst_ttl }`, `Close`, `NeedMoreData`, `SwitchHttp { proto }`, `UseService(name)`.
- `Edits` (для TCP): `stick_ops()`, `src()`, `dst()`, `expect()`, `captures()`, переменные и
  `log_level()`. Крейт не трогает таблицы стика: он записывает запросы, а вызывающий код
  применяет их.
- `RuleSet::inspect_delay()`: `Option<Duration>`.

Решение о `inspect-delay`: это отдельная строка правил, а не параметр фазы. Строка
`inspect-delay 5s` (или `500`, `250us`, `2m`, `1h`, `1d`; без единицы это миллисекунды) в
списках `tcp-request content` и `tcp-response content` задаёт время ожидания. В остальных фазах
она отвергается. Допустима одна такая строка на список, с условием она не принимается. Так
конфигурация в HAProxy выглядит одинаково: строка в том же месте, что и правила.

### Протокол NeedMoreData

1. Первый вызов: `eval_tcp(ctx, ..., false)`, где `ctx` отдаёт буфер, который есть сейчас.
2. Если правило не решено, возвращается `NeedMoreData`, а позиция сохраняется в `Edits`.
3. Когда приходят новые байты, тот же `Edits` передаётся снова. Выполнение продолжается с того
   же правила, уже выполненные правила не повторяются (`track-sc0` записан один раз).
4. По истечении `inspect-delay` вызывается `eval_tcp(..., true)`. Тогда неразрешённые MISS
   считаются FAIL, и ожидания больше нет.

Без `inspect-delay` правила сразу окончательные (`!inspect_delay` в tcp_rules.c). Фазы
connection и session никогда не ждут. Вызывающий код отвечает за таймер и за выбор момента
`final_call`, в том числе когда буфер полон или соединение закрыто.

`eval_tcp` на HTTP-наборе возвращает `Continue` без действий. `eval` на TCP-наборе делает то же.

## Что реализовано

Действия по матрице TCP (24 из 43 строк таблицы 4.3 с колонками TCP):

- решения: `accept`, `reject [no-warn]`, `silent-drop [rst-ttl N] [no-warn]`, `close`,
  `switch-mode http [proto N]`, `use-service prometheus-exporter|lua.NAME`;
- соединение: `expect-proxy layer4`, `expect-netscaler-cip layer4`, `set-src <expr>`,
  `set-dst <expr>`;
- таблицы стика: `track-sc0|1|2 <key> [table <t>]` (первый `track` каждого счётчика, по
  HAProxy), `sc-inc-gpc(idx,sc)`, `sc-inc-gpc0(sc)`, `sc-inc-gpc1(sc)`, `sc-add-gpc(idx,sc) <v>`,
  `sc-set-gpt(idx,sc) <v>`, `sc-set-gpt0(sc) <v>`. Индекс 0..99, sc 0..2;
- переменные и журнал: `set-var`, `set-var-fmt`, `unset-var`, `set-log-level`, `capture <expr>
  len N` (только `tcp-request content`).

Ещё 19 действий таблицы стоят в `TCP_NOT_IMPLEMENTED` с причиной, например `do-log`,
`set-src-port`, `set-bc-mark`, `set-nice`. Тест сверяет каждую строку TCP-матрицы: она либо
реализована, либо перечислена ровно один раз. Колонки TCP-матрицы взяты из таблицы 4.3 скриптом;
тест `matrix_entries_agree_with_configuration_txt_4_3` проверяет выборку строк.

Выборки слоёв 5/6 (7.3.5):

- `req.len`, `req_len`, `res.len`;
- `req.payload(off,len)`, `payload(off,len)`, `res.payload(off,len)`, где `len = 0` значит до
  конца буфера;
- `req.payload_lv(off1,len1[,off2])`, `payload_lv`, `res.payload_lv`; `+N` и `-N` в `off2`
  считаются от конца поля длины;
- `req.ssl_sni` (`req_ssl_sni`), `req.ssl_ver` (`req_ssl_ver`), `req.ssl_hello_type`
  (`req_ssl_hello_type`);
- `req.rdp_cookie([name])` (`rdp_cookie`).

## Разбор ClientHello

`crates/uniproxy-acl/src/tls.rs`. Разбирается запись (RFC 8446 5.1; TLS 1.0-1.2 по RFC 5246
6.2.1), рукопожатие и ClientHello (RFC 8446 4.1.2, размеры полей из RFC 5246 7.4.1.2) и
расширение `server_name` (RFC 6066 3).

Проверки строгие. Длина записи не больше 2^14. Каждое поле проверяется по доступным байтам.
Для SNI: один `host_name` на тип, не пустой, только ASCII. Повтор расширения `server_name`
недопустим. Версия `legacy_version` принимается в диапазоне 0x0300-0x0303, потому что клиент
TLS 1.3 тоже шлёт 0x0303, а `supported_versions` (0x0304) лежит в расширении.

Тестовые данные: три ClientHello, снятых с локального `openssl` (LibreSSL 3.3.6) через
`openssl s_client -servername example.test` с `-tls1`, `-tls1_2` и `-tls1_3`. Они подключались к
`nc -l`, который записал первые байты. Версии записи и hello у TLS 1.0 равны 0x0301, у TLS 1.2
и 1.3 hello равен 0x0303. Во всех SNI `example.test`. Остальные случаи строятся из байт по
RFC, см. `tests/tls_common.rs`.

## Отличия от HAProxy

Записаны намеренно или потому что HAProxy здесь не описан:

- `req.ssl_ver` возвращает `major * 256 + minor` (`0x0303` для TLS 1.2), а не `major * 65536 +
  minor`, как в HAProxy. Причина: `pattern.rs` и его тесты уже кодируют `3.0` как `0x0300`.
  Запись `req.ssl_ver 3.1` в ACL даёт то же совпадение, что и в HAProxy. Число в логе или
  литерал `196609` не совпадут.
- SSLv2-совместимые hello не разбираются (HAProxy разбирает). `req.ssl_hello_type` читает только
  записи рукопожатия (0x16). HAProxy принимает и 0x14-0x17, и 0xFF.
- Некорректный hello в фазе содержимого ждёт `inspect-delay` и даёт FAIL на последнем вызове.
  HAProxy отвечает FAIL сразу, если видит, что это не hello. Итог тот же, отличается время.
- Только первый ClientHello потока. HRR, renegotiation и ECH в HAProxy описаны так же.
- `rdp_cookie`: зарезервированный байт TPKT должен быть 0 (HAProxy не проверяет). Cookie
  начинается со смещения 11, как у HAProxy.
- `set-var` не ждёт данных, которые могут прийти. Для `track-sc*`, `sc-*`, `capture`,
  `set-src` и `set-dst` ожидание есть. Поведение `set-var` в tcp_rules.c я не проверял.
- Таблиц стика в крейте нет. `track-sc*` запоминает запрос, а не создаёт запись. Повторный
  `track` того же счётчика в другом `Edits` вызывающий код должен отбрасывать сам.
- `FetchDef` не получил поля: волатильность выбирается по имени в `fetch::volatility`. Так
  публичная структура и литералы в существующих тестах не меняются.
- Не реализованы `req.rdp_cookie_cnt`, `req.proto_http`, `req.ssl_alpn`, `req.ssl_cipherlist`,
  `req.ssl_sigalgs` и остальные выборки 7.3.5 из списка `NOT_IMPLEMENTED`. Для
  `req.ssl_ec_ext`, `req.ssl_st_ext` и других записаны причины.

## Проверка

- `cargo test -p uniproxy-rules -p uniproxy-acl`: 541 тест, 0 падений. Новые:
  `tcp_parse` 26, `tcp_eval` 30, `tls_client_hello` 29, `tls_props` 6 (proptest, по 512
  случаев), `payload_fetch` 30, `rdp_cookie` 18, плюс два модульных теста в `tls.rs`.
- Фаззер `client_hello` (`cargo +nightly fuzz run client_hello -- -max_total_time=60`):
  3 267 260 запусков за 61 секунду, падений нет. Проверяются отсутствие паники и правило
  префикса: префикс либо неполон, либо даёт тот же результат, что и вся строка.
- `cargo clippy -p uniproxy-rules -p uniproxy-acl --all-targets -- -D warnings`: чисто.
- rustfmt: новые файлы отформатированы. В уже существовавших файлах (`cond.rs`, `conv.rs`,
  `pattern.rs`, `ctx.rs`, `http.rs` и тесты) есть отличия от rustfmt, которые были до этой
  работы. Их я не трогал, чтобы не менять код вне задачи.
