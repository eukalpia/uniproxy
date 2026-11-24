# 06. PROXY protocol v1/v2: строгий разбор

Спецификация: `reference/haproxy/doc/proxy-protocol.txt`. Код: `crates/uniproxy-core/src/proxy_protocol.rs`.
Тесты: `crates/uniproxy-core/tests/proxy_protocol.rs`.

Модуль sans-IO: `parse(&[u8])` и `encode_v1/encode_v2` не трогают сокеты. Вызывающий код
копит байты, вызывает `parse`, при `Ok(None)` ждёт ещё данных (с таймаутом), при `Err` закрывает соединение.

## API

- `ProxyHeader { src, dst: SocketAddr }`, `ProxyInfo::{Proxied(ProxyHeader), Local}`.
- `parse(buf) -> Result<Option<(ProxyInfo, usize)>, ProxyError>`: `Ok(None)` только если уже
  полученные байты являются префиксом корректного заголовка; `usize` — длина заголовка.
- `encode_v1(&h, &mut Vec<u8>)`, `encode_v2(&h, &mut Vec<u8>)`.
- Константы `MAX_V1_LINE = 107`, `MAX_V2_HEADER = 4096`.

## Строгие правила, которые мы enforce

### v1 (текст)

| Правило | Тест |
|---|---|
| Ровно один пробел между полями, без хвостового пробела и табов | `v1_rejects_extra_space_between_fields` |
| Порты 0..=65535, без `+`/`-`, без ведущих нулей | `v1_rejects_port_out_of_range_or_signed_or_padded`, `v1_accepts_port_bounds` |
| IPv4: ровно 4 десятичных октета, без ведущих нулей (кроме `0`) | `v1_rejects_ipv4_leading_zeros`, `v1_rejects_ipv4_with_too_few_or_too_many_octets`, `v1_accepts_single_zero_octet` |
| Семейство строки совпадает с видом адреса (TCP4 ↔ IPv4) | `v1_family_must_match_address_kind` |
| Имена `TCP4`/`TCP6`/`UNKNOWN` только заглавными | `v1_rejects_unknown_protocol_names_and_lowercase` |
| `UNKNOWN` → `Local`; после него допустимо что угодно до CRLF | `v1_unknown_is_local`, `v1_unknown_ignores_everything_up_to_crlf` |
| Конец строки только CRLF; голый LF или CR в середине — ошибка сразу | `v1_bare_lf_is_not_a_line_end` |
| Лимит 107 байт вместе с CRLF; без CRLF в первых 107 байтах — ошибка, а не ожидание | `v1_line_limit_is_107_bytes_including_crlf`, `v1_without_crlf_within_limit_is_error_not_wait` |
| Частичная строка: если уже видно, что она не может стать заголовком, — ошибка сразу | `v1_prefix_that_cannot_be_a_header_fails_immediately` |
| Любой префикс валидной строки → `Ok(None)` | `v1_every_prefix_of_valid_line_is_none`, `every_prefix_of_valid_v1_header_is_none` |
| IPv6: группы до 4 hex-цифр, одно `::` | `v1_tcp6_rejects_groups_wider_than_four_hex_digits` |

### v2 (бинарный)

| Правило | Тест |
|---|---|
| Сигнатура из 12 байт; мисматч — ошибка на первом несовпавшем байте | `v2_bad_signature_fails_at_first_mismatching_byte` |
| Версия (старший ниббл 13-го байта) должна быть 2 | `v2_wrong_version_is_rejected`, `v2_bad_version_fails_before_rest_arrives` |
| Команда: 0 (LOCAL) или 1 (PROXY), иначе ошибка | `v2_command_above_one_is_rejected` |
| Семейство: `0x00` UNSPEC → `Local`; `0x11`/`0x21` (TCP over IPv4/IPv6) поддержаны; `0x12/0x22` (UDP) и `0x31/0x32` (AF_UNIX) → `Unsupported`; прочие байты → `InvalidFamily` | `v2_unix_and_datagram_families_are_unsupported`, `v2_invalid_family_byte_is_rejected`, `v2_proxy_unspec_is_local` |
| LOCAL: семейство игнорируется, блок адресов пропускается по длине | `v2_local_skips_address_block_and_ignores_family` |
| Длина адресного блока не меньше размера семейства (12 / 36) | `v2_address_length_must_cover_family` |
| TLV: тип(1) + длина(2) + значение; длина не выходит за границу заголовка | `v2_tlv_past_end_is_rejected`, `v2_tlvs_are_skipped_and_counted` |
| Заголовок > 4096 байт — ошибка по полю длины, даже если пришли только 16 байт | `v2_header_size_limit_is_decided_from_length_field` |
| Ровно 4096 байт — принимается | `v2_header_of_exactly_max_size_is_accepted` |
| Любой префикс валидного заголовка → `Ok(None)` | `v2_every_prefix_of_valid_header_is_none`, `v2_local_every_prefix_is_none`, `every_prefix_of_valid_v2_header_is_none` |

### Общее

- Ни один входной байтовый массив не вызывает панику: `arbitrary_bytes_never_panic`,
  `arbitrary_bytes_after_v1_prefix_never_panic`, `arbitrary_bytes_after_v2_signature_never_panic`.
- Round-trip `encode → parse` для обоих семейств и обеих версий: `v1_round_trip_ipv4`,
  `v1_round_trip_ipv6`, `v2_round_trip_ipv4`, `v2_round_trip_ipv6`.

## Неоднозначности спецификации и наши решения

1. **IPv6-текст.** Спецификация говорит «наборы из 4 hex-цифр», но не запрещает видеть
   std-формы. Мы разбираем IPv6 через `std::net::Ipv6Addr`, как и просил план. Это принимает
   сокращённые группы и хвост с точечной нотацией (`::ffff:1.2.3.4`). Причина: `Display` у std
   печатает IPv4-mapped именно так, и наш encoder должен round-trip'иться; `inet_pton` в HAProxy
   тоже такое принимает. Ведущие нули в хвосте отвергаются (`v1_tcp6_accepts_dotted_ipv4_tail_but_not_leading_zeros`).
   Группы шире 4 цифр отвергаются (`v1_tcp6_rejects_groups_wider_than_four_hex_digits`).
2. **Частичный IPv6 в v1.** Проверка префикса для IPv6 приближённая (символы, число `:`, `::`,
   длина групп). Точную проверку делает std, когда строка полная. Если приближение пропустило
   «невозможный» префикс, мы всё равно завершаем ожидание не позже 107 байт, так что зависания
   нет.
3. **Голый LF в v1.** Спецификация: «не терпеть одиночный CR или LF как конец строки». Мы
   отвергаем его сразу, а не ждём (`v1_bare_lf_is_not_a_line_end`).
4. **Смешанные семейства при encode.** IPv4 src + IPv6 dst нельзя записать ни TCP4, ни TCP6 без
   подмены адреса. Пишем `PROXY UNKNOWN` (v1) и LOCAL (v2). Спецификация разрешает UNKNOWN,
   когда строку нельзя заполнить корректно (`mixed_families_encode_as_unknown_and_local`).
   Если бы мы писали IPv4-mapped IPv6, получатель видел бы другой адрес.
5. **v2 PROXY + AF_UNSPEC.** Спецификация: получатель вправе принять или отвергнуть. Мы принимаем
   как `Local` и не проверяем TLV (адресная часть «игнорируется»).
6. **TLV и CRC32C.** Спецификация: проверять CRC32C обязательно, *если получатель его поддерживает*.
   Мы не заявляем поддержку checksum, поэтому TLV только проходятся по длине и не интерпретируются.
   Это зафиксированное решение; если когда-нибудь понадобится CRC, его нужно добавить отдельно.
7. **Адреса IPv6 scope/flowinfo.** Wire-формат их не несёт. Encoder их не пишет, parser возвращает 0.
8. **Версия v1 vs v2.** Различаем по первому байту: `0x0D` → v2, иначе v1. Сигнатура v2 начинается с `0x0D`,
   v1 — с `P`, поэтому пересечений нет.

## Что мы видели в HAProxy (`src/connection.c`)

Прочитано по коду, **динамически не проверено** (HAProxy не собирали и не запускали):

- `conn_recv_proxy`: v1 TCP4/TCP6 разбираются собственными функциями (`inetaddr_host_lim_ret`,
  `read_uint`), а не строгим grammar. Строгость у нас выше.
- v1 в этом пути не ограничивает длину 107 байтами: строка ограничена размером буфера.
- v2, команда PROXY с семейством, не входящим в `0x11`/`0x21`: переменная `tlv_offset` остаётся
  0, и цикл разбора TLV начинается с начала заголовка (с байтов сигнатуры). По коду такой
  заголовок почти наверняка отвергается как `bad_header`. Мы же принимаем UNSPEC как `Local`.
- v2 LOCAL: TLV начинаются сразу после 16 байт, длина адресного блока не учитывается. Спецификация
  требует пропускать блок по длине. Мы следуем спецификации.
- CRC32C HAProxy проверяет; мы нет (см. пункт 6 выше).

## Исторические баги HAProxy: что проверено

Проверено только по заголовкам результатов поиска, без чтения содержимого:

- Коммит с заголовком `BUG/MAJOR: proxy_protocol: Properly validate TLV lengths` существует
  (зеркало `git01.mediatek.com/.../haproxy`). Содержимое коммита и версия-источник бага **не
  проверены**: страница вернула 401.
- На страницах known bugs (haproxy.org, ветки 2.1, 2.8.x) встречается запись о CRC32C TLV
  (`connection: reserve the whole CRC32C TLV before saving its pointer`). Детали **не проверены**.
- Найденная в поиске уязвимость CVE-2026-48059 относится к `netty-codec-haproxy` (Java), а не к
  HAProxy. Найденный CVE-2019-14243 относится к Go-библиотеке `mastercactapus/proxyprotocol`.
  К HAProxy они не относятся.

Вывод: исторических багов HAProxy по этому разделу мы подтвердить не смогли, кроме существования
коммита с заголовком про TLV. Перед тем как ссылаться на конкретную версию или CVE, нужно открыть
`haproxy.org/bugs/` и git-лог upstream.

## Что не сделано

- Нет fuzz-тестов сверх proptest.
- IPv6 partial-check приближённый (см. пункт 2).
- Нет динамических проверок поведения HAProxy.

## Требование после ревью

С `accept_proxy: true` любой, кто может подключиться к порту, сообщает прокси произвольный
адрес клиента. От этого зависят балансировка `source`, журнал и будущие ACL. HAProxy оставляет
это на ACL пользователя. Мы сделаем обязательный список доверенных отправителей
(`accept_proxy: { from: [10.0.0.0/8] }`): соединение от адреса не из списка закрывается.
До этого `accept_proxy: true` допустим только за доверенным балансировщиком, и `docs/config.md`
должен это говорить.
