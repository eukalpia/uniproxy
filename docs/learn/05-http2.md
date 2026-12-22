# Урок 5. HTTP/2: кадры, HPACK и защиты от злоупотреблений

Этап 4 плана (`docs/superpowers/specs/2026-11-25-uniproxy-design.md`). Код: `crates/uniproxy-h2`.
Источники: `reference/haproxy/src/h2.c`, `hpack-dec.c`, `hpack-huff.c`, `hpack-tbl.c`, `mux_h2.c`
(читали для понимания, код не переносили; GPLv2). Таблицы RFC 7541 взяты из текста RFC.

## 1. Что такое HTTP/2 в двух словах

- Одно TCP-соединение несёт много **потоков** (stream). Поток состоит из **кадров** (frame).
- Кадр: заголовок 9 байт (длина 24 бита, тип, флаги, id потока 31 бит) и полезная нагрузка.
- Заголовки HTTP передаются блоком (`field block`) из HEADERS и CONTINUATION. Блок сжат **HPACK**.
- У HPACK есть **динамическая таблица**, общая для всего соединения. Поэтому ошибка в одном блоке
  ломает все следующие: ошибка HPACK всегда означает ошибку соединения (COMPRESSION_ERROR).
- Управление потоком: окна WINDOW_UPDATE. Состояния потоков и окна - в слое соединения (этап 4,
  следующая задача), здесь их нет.

## 2. Как устроено у HAProxy

- **Разбор кадров** (`h2.c`, `mux_h2.c`). Заголовок разбирается, длина проверяется против
  SETTINGS_MAX_FRAME_SIZE до чтения полезной нагрузки. Для каждого типа кадра есть отдельные проверки.
- **Счётчик glitch-ов** (`mux_h2.c`, `_h2c_report_glitch`). Каждая неожиданность (лишний RST,
  CONTINUATION без HEADERS, WINDOW_UPDATE с нулевым приращением, превышение лимита потоков) увеличивает
  счётчик соединения. На 75% порога соединение получает GOAWAY, на 100% закрывается с
  ENHANCE_YOUR_CALM. **Но** решение о закрытии зависит и от загрузки CPU (`th_ctx->idle_pct`).
  Поведение становится недетерминированным, и его трудно тестировать. Мы берём детерминированные лимиты.
- **HPACK-декодер** (`hpack-dec.c`). Индекс 0 - ошибка. Обновление размера таблицы допустимо только в начале
  блока. Пустое имя поля отклоняется. Целые числа проверяются на переполнение. Длина строки
  проверяется до копирования.
- **Huffman** (`hpack-huff.c`). Таблицы декодирования построены по префиксам кодов (устройство описано
  в комментариях файла). Коды взяты из RFC 7541, Appendix B.

## 3. Что сделано у нас

| Часть | Файлы | Что проверяем |
|---|---|---|
| Кадры | `frame/mod.rs`, `frame/encode.rs` | Все правила RFC 9113 раздел 4 и 6, код ошибки и её область (соединение или поток) |
| Заголовок кадра | `FrameHeader::parse` | Бит R маскируется; длина > `max_frame_size` отвергается **до** буферизации тела |
| Префейс | `preface.rs` | Расхождение с `PRI * HTTP/2.0...` видно сразу, на первом несовпавшем байте |
| HPACK | `hpack/` | Таблицы RFC 7541 (сгенерированы из Appendix A и B); Huffman по полубайтам; лимиты во время декодирования |
| Поля | `headers.rs` | Псевдозаголовки (RFC 9113 8.3), имена и значения (8.2.1), соединительные поля, `te` |

### Таблицы
Таблицы статической таблицы и Хаффмана сгенерированы скриптом из текста RFC 7541. Проверка: сумма Крафта
равна 1, а тесты Appendix C (C.2-C.6) совпадают байт в байт. Генератор лежит вне репозитория,
результат - `src/hpack/tables.rs`.

### Лимиты HPACK (`DecodeLimits`)
- `max_header_list_size`: сумма `name + value + 32` по полям (RFC 9113 6.5.2).
- `max_header_size`: то же для одного поля.
- `max_headers`: число полей.

Лимит проверяется **до** того, как строка попала в буфер. Для Huffman бюджет передаётся в декодер, и
декодер останавливается, как только выход превысил бюджет. Так работает защита от «HPACK-бомбы»:
короткий блок не развернётся в большой список.

## 4. Угрозы: урок, где защищаемся

| Что | Урок | Где у нас | Где у слоя соединения |
|---|---|---|---|
| **CVE-2018-20615** (HAProxy 1.8.x-1.9.x): флаг PRIORITY в короткой HEADERS, чтение за границей | Длины полей проверяются до чтения | `parse_frame`: HEADERS с PRIORITY и короткой нагрузкой - FRAME_SIZE_ERROR; тест `headers_priority_flag_with_short_payload...` | - |
| **CVE-2018-14645** (HAProxy до 1.8.14): чтение за границей в HPACK, проверка индекса | Каждый индекс проверяется, индекс 0 и выход за таблицы - ошибка | `lookup` возвращает `None`, тесты `decoder_index_beyond_tables_is_invalid` | - |
| **Rapid Reset, CVE-2023-44487**: HEADERS и сразу RST_STREAM, сервер тратит работу на каждый поток | Лимит по частоте и числу потоков, а не по сети | Строгий разбор RST (длина 4, поток не 0) | Считать RST, полученные раньше ответа; ограничивать скорость создания потоков; MAX_CONCURRENT_STREAMS; закрывать соединение с ENHANCE_YOUR_CALM |
| **MadeYouReset, CVE-2025-8671**. По открытым описаниям сервер сам сбрасывает поток (например, на некорректный запрос), и реализация не учитывает такой сброс в лимите параллельных потоков. Механику перед реализацией сверить с текстом CVE | Спецификация и реализация расходятся; защита должна учитывать и RST, отправленные нами | - | Все потоки, включая закрытые нами, учитываются в лимитах и в счётчиках |
| **CONTINUATION flood, CVE-2024-27316** (Apache и др., 2024): бесконечная цепочка CONTINUATION | Размер блока заголовков ограничен до декодирования | CONTINUATION разбирается без состояния; его блок - это срез, а не копия | Ограничить суммарный размер блока и число кадров; неожиданный CONTINUATION - PROTOCOL_ERROR |
| **HPACK-бомба** (малый блок, огромный выход) | Лимиты до материализации; бюджет в Huffman | `DecodeLimits`, тесты `decoder_huffman_literal_is_limited_before_materializing`, `huffman_output_limit_is_enforced_while_decoding`, proptest `arbitrary_blocks_never_panic_and_respect_limits` | Выставить разумные лимиты из своих SETTINGS |
| **Ping flood, CVE-2019-9512; SETTINGS flood, CVE-2019-9515; пустые кадры, CVE-2019-9518** | Каждый PING и SETTINGS требует ответа; пустые кадры тоже стоят работы | Кадры возвращаются отдельными вариантами, их легко считать; SETTINGS ACK проверяется (непустой ACK - ошибка) | Лимит PING и SETTINGS в окне времени; счёт пустых DATA/HEADERS/CONTINUATION без END_STREAM |
| **Zero window / медленное чтение** | Буферы ограничены, окна не сводятся к нулю навсегда | Не относится к кодеку | Таймауты, лимит буфера на поток и на соединение, GOAWAY при зависании |

Про PRIORITY-флуд отдельный CVE я не проверял. Отмечу его общим требованием: кадры PRIORITY тоже считаются.

## 5. Требования к слою соединения (этап 4, следующая задача)

1. Первый кадр клиента - SETTINGS после префейса. Иначе PROTOCOL_ERROR.
2. Перед буферизацией использовать `decode_frame(buf, our_max_frame_size)`. Он возвращает `Ok(None)`, пока
   кадр не пришёл целиком.
3. **Последовательность CONTINUATION.** После HEADERS или PUSH_PROMISE без END_HEADERS допустим только
   CONTINUATION того же потока. Любой другой кадр, включая неизвестный, - PROTOCOL_ERROR соединения
   (RFC 9113 4.3). Ограничить суммарный размер блока и число CONTINUATION (CVE-2024-27316).
4. **Ошибка HPACK** (`HpackError`) всегда ведёт к COMPRESSION_ERROR соединения. Частичные поля надо отбросить.
   Важно: при превышении `max_header_list_size` декодер останавливается, и таблица рассинхронизируется.
   Поэтому решение, закрывать соединение или продолжать декодирование без материализации, принимает слой
   соединения. Пока выбрано закрывать соединение. Это открытый вопрос.
5. Передавать в `Decoder::decode` один полный блок (HEADERS или HEADERS + CONTINUATION), а не куски.
6. Состояние потоков: DATA и HEADERS на закрытом потоке - STREAM_CLOSED. RST_STREAM или WINDOW_UPDATE на
   idle-потоке - PROTOCOL_ERROR. PUSH_PROMISE от клиента - PROTOCOL_ERROR.
7. Идентификаторы клиентских потоков: нечётные, по возрастанию. Повтор - PROTOCOL_ERROR.
8. MAX_CONCURRENT_STREAMS. Сверх лимита - REFUSED_STREAM или PROTOCOL_ERROR. RST, отправленные нами,
   учитываются в лимитах (MadeYouReset).
9. Счётчики злоупотреблений: RST от клиента, создание потоков, PING, SETTINGS (каждый ждёт ACK, иначе
   SETTINGS_TIMEOUT), пустые кадры без END_STREAM, PRIORITY. Превышение - GOAWAY с ENHANCE_YOUR_CALM.
   Пороги конфигурируемые и детерминированные, без зависимости от загрузки CPU.
10. Управление потоком: DATA сверх окна - FLOW_CONTROL_ERROR; сумма окна выше 2^31-1 - FLOW_CONTROL_ERROR.
    Лимиты буферов на поток и на соединение, таймауты.
11. HTTP-уровень: `content-length` сверяется с суммой DATA (RFC 9113 8.1.1). Трейлеры - HEADERS с END_STREAM.
    Заголовки проходят `headers::validate_fields`, ошибка - поток PROTOCOL_ERROR. При пересылке в HTTP/1.1
    заголовки проверяются ещё раз, иначе возможен smuggling.
12. Кадры с неизвестным типом пропускаются, но в середине блока заголовков - ошибка (п. 3).

## 6. Решения, которые приняты

- `ErrorCode` - newtype над `u32`: неизвестные коды сохраняются как есть.
- Кодек без состояния, кроме HPACK. Проверки, которые требуют состояния (порядок CONTINUATION, потоки),
  вынесены в слой соединения.
- Ошибка размера кадра: соединением, если кадр несёт блок заголовков, SETTINGS, или поток 0, либо если
  явно указано в RFC (RST_STREAM, WINDOW_UPDATE, PING). В остальных случаях - поток.
- Huffman при кодировании: если закодированная строка не длиннее исходной. Так кодирует RFC 7541 C.6.2
  (`307`). Строго короче - не совпадает с примером.
- Размер таблицы декодера при уменьшении SETTINGS не меняется сразу: таблицу сужает только пир через
  обновление размера. Иначе декодер и кодер пира разойдутся.
- Зависимость потока от самого себя (PRIORITY, HEADERS) - ошибка потока. Это правило из RFC 7540 5.3.1.
  RFC 9113 его не повторяет, поэтому мы сохраняем его осознанно.
- Совпадение `:authority` и `host` проверяется: если оба есть и различаются, запрос отклоняется.

## 7. Что проверено

- RFC 7541 Appendix C.2-C.6 байт в байт: декодирование и кодирование, таблица после каждого блока.
- Модульные тесты на каждое правило кадров и валидации полей.
- Proptest: round trip кадров и HPACK, произвольные байты не вызывают паники, лимиты не превышаются.
- Fuzz-цели в `crates/uniproxy-h2/fuzz/` (кадры, HPACK) собраны, но не запускались (нет nightly).
- Микробенчмарк: см. вывод в отчёте (`cargo test -p uniproxy-h2 --release -- --ignored --nocapture`).

## 8. Слой соединения: что реализовано

Крейт `crates/uniproxy-h2conn`: sans-IO. Байты от клиента уходят в `feed(input, now_ms)`, которая возвращает
число принятых байт. Непринятое (неполный кадр или backpressure) подаётся снова. События забираются
`poll_event()`, байты клиенту - `pending_output()` и `consume_output(n)`. Ответ и управление: `send_headers`,
`send_data`, `send_reset`, `go_away`, `set_header_table_size`, `tick(now_ms)`. Часов внутри нет.

Тесты: `cargo test -p uniproxy-h2conn` - 85 проходят, 1 игнорируется (бенчмарк). Клиент в тестах собран из
энкодеров кодека и не разделяет состояния с сервером. Поведенческие тесты сначала падали на заглушке
(`todo!()`), потом реализация.

| Требование (раздел 5) | Тесты |
|---|---|
| 1. Первый кадр - SETTINGS после префейса | `first_frame_that_is_not_settings_is_protocol_error`, `client_settings_are_acknowledged`, `preface_split_across_reads_is_consumed_once_complete`, `wrong_preface_is_rejected_on_the_first_wrong_byte` |
| 2. Кадр разбирается, когда пришёл целиком | `partial_frame_is_not_consumed_until_it_is_complete`, `arbitrary_bytes_never_panic_and_stay_bounded` |
| 3. Последовательность CONTINUATION | `new_headers_while_a_block_is_open_is_protocol_error`, `continuation_on_a_different_stream_is_protocol_error`, `ping_during_a_header_block_is_protocol_error`, `continuation_without_open_block_is_protocol_error`, `headers_split_into_continuation_frames_yield_one_request` |
| 3a. CVE-2024-27316: лимиты блока | `continuation_flood_is_bounded_by_frame_count`, `header_block_byte_limit_is_enforced_before_the_block_grows` |
| 4. Ошибка HPACK - COMPRESSION_ERROR соединения | `invalid_hpack_block_is_connection_compression_error`, `header_list_over_our_limit_is_compression_error` |
| 5. Блок декодируется целиком, даже для отказанного потока | `refused_stream_block_is_still_decoded_so_hpack_stays_in_sync` |
| 6. Состояния потоков | `data_after_client_end_stream_is_stream_closed`, `data_on_idle_stream_is_connection_protocol_error`, `rst_stream_on_idle_stream_is_connection_protocol_error`, `window_update_on_idle_stream_is_connection_protocol_error`, `push_promise_from_client_is_protocol_error`, `peer_rst_stream_produces_reset_event_by_peer`, `finished_stream_frees_its_slot` |
| 7. Идентификаторы клиентских потоков | `even_stream_id_is_connection_protocol_error`, `decreasing_stream_id_is_connection_protocol_error` |
| 8. MAX_CONCURRENT_STREAMS | `one_hundred_streams_are_accepted_and_the_101st_is_refused`, `refused_stream_block_is_still_decoded_so_hpack_stays_in_sync` |
| 9. Rapid Reset, CVE-2023-44487 | `rapid_reset_over_the_limit_closes_with_enhance_your_calm`, `rapid_reset_spread_over_windows_is_allowed` |
| 9a. MadeYouReset-подобный счётчик (наши RST) | `own_resets_for_peer_errors_over_the_limit_close_the_connection` |
| 9b. SETTINGS, PING, пустые кадры, PRIORITY | `settings_flood_is_limited`, `ping_flood_is_limited_and_every_allowed_ping_is_answered`, `empty_data_flood_is_limited`, `priority_flood_is_limited` |
| 9c. Glitches | `glitches_send_a_graceful_goaway_then_close` |
| 9d. Таймаут ACK на SETTINGS | `settings_ack_timeout_closes_the_connection`, `settings_ack_clock_starts_at_the_first_call_not_at_zero` |
| 10. Управление потоком, обе стороны | `data_beyond_stream_window_is_stream_flow_control_error`, `data_beyond_connection_window_is_connection_flow_control_error`, `padding_counts_toward_flow_control`, `our_window_updates_keep_a_well_behaved_client_going`, `response_data_is_limited_by_the_peer_windows_until_updated`, `data_frames_respect_the_peer_max_frame_size`, `settings_change_of_initial_window_adjusts_open_streams`, `window_overflow_on_stream_is_stream_flow_control_error`, `window_overflow_on_connection_is_connection_flow_control_error` |
| 11. content-length, трейлеры, поля | `content_length_matching_the_body_is_accepted`, `content_length_exceeded_resets_stream`, `content_length_not_reached_at_end_resets_stream`, `malformed_content_length_resets_stream`, `trailers_yield_trailers_event`, `trailers_without_end_stream_are_stream_error`, `trailers_must_end_the_stream`, `request_without_path_is_stream_protocol_error`, `invalid_connection_specific_field_is_stream_error`, `uppercase_field_name_is_stream_error`, `invalid_response_fields_are_refused_before_encoding` |
| 12. Смена SETTINGS_HEADER_TABLE_SIZE | `lowering_header_table_size_obliges_a_size_update_at_the_next_block`, `lowered_table_size_is_accepted_when_the_peer_signals_it`, `raising_header_table_size_needs_no_update`, `size_update_above_the_advertised_limit_is_compression_error`, `size_update_after_a_header_field_is_compression_error` |
| GOAWAY, graceful | `graceful_go_away_lets_in_flight_streams_finish`, `goaway_last_stream_id_never_increases`, `error_go_away_closes_at_once`, `peer_goaway_produces_event` |
| Backpressure | `feed_stops_when_output_is_not_drained`, `feed_stops_when_events_are_not_taken` |
| Инварианты на произвольных входах | `arbitrary_bytes_never_panic_and_stay_bounded`, `frame_shaped_input_never_panics_and_stays_bounded` |
| Бенчмарк (`#[ignore]`) | `bench_get_flood_requests_per_second` |

**Лимиты по умолчанию.** Окна счётчиков - 1 с. RST от клиента - 100. Наши RST - 100. SETTINGS - 32.
PING - 100. PRIORITY - 100. Пустые кадры - 100. CONTINUATION на блок - 32. Блок заголовков - 128 KiB.
Полей - 256. Glitches - 100. Таймаут ACK на SETTINGS - 10 с. Окно соединения - 16 MiB. Таблица HPACK не
больше 1 MiB.

**Решения, которые отличаются от буквы или от HAProxy:**

- Окна счётчиков фиксированные. На границе окна возможен всплеск до двойного лимита. Это цена простоты и
  детерминированности.
- Glitches накапливаются за соединение. На 3/4 порога сервер шлёт GOAWAY(NO_ERROR) и перестаёт принимать
  новые потоки, на порог закрывает с ENHANCE_YOUR_CALM. Загрузка CPU в решении не участвует.
- Поток, отклонённый из-за MAX_CONCURRENT_STREAMS, - glitch: клиент вышел за объявленный лимит. Поток,
  отклонённый после нашего финального GOAWAY, и поток, сброшенный из-за ошибки клиента, - «наш сброс»
  (счётчик MadeYouReset).
- Блок, который не влезает в `max_header_list_size`, нельзя пропустить, не рассинхронизировав HPACK. Поэтому
  закрываем соединение: COMPRESSION_ERROR для списка полей и ENHANCE_YOUR_CALM для буфера CONTINUATION.
- HEADERS на id меньше максимального, которого нет в таблице, - PROTOCOL_ERROR соединения. Исключение - 256
  последних сброшенных потоков. Их запоздавшие кадры тихо отбрасываются (гонка после RST).
- Окно приёма возвращается при `poll_event`, а не при получении. Медленное приложение тормозит клиента, и
  `feed` перестаёт потреблять вход при `max_pending_events`.
- Таймер ACK на SETTINGS стартует с первого `feed` или `tick` после постановки SETTINGS. Старт с нуля дал бы
  немедленный таймаут на настоящих часах.

**Замер.** Release, одно соединение, один поток, без сокетов: 2,28; 2,36 и 2,00 млн GET в секунду
(три прогона). Блоки запросов собираются до замера. Внутри: декодирование HPACK, проверка полей,
`send_headers`, вывод.

**Открыто.**

- Fuzz-цели слоя соединения не написаны, и 85 тестов не заменяют fuzz.
- Зависшие потоки и keepalive - у I/O-слоя. Слой отдаёт `is_stalled()` и `tick`.
- Клиентский GOAWAY - только событие. Пока ничего не закрываем.
- Событие `Data` копирует байты в `Vec`. Для прокси это лишняя аллокация на кадр.
- Лимиты (CONTINUATION 32, блок 128 KiB, счётчики по 100) выбраны без замеров на реальном трафике.
- Описание MadeYouReset здесь по памяти. Перед включением в релиз сверить с первоисточником CVE.

**Пробелы кодека** (`uniproxy-h2`, не менялся):

- При ошибке уровня потока `decode_frame` не возвращает длину кадра, поэтому слой соединения читает её сам
  (`frame_len`). Нужна функция, которая возвращает длину или пропускает кадр.
- Декодер не знает, что SETTINGS_HEADER_TABLE_SIZE уменьшили. Обязательное обновление таблицы проверяет слой
  соединения (`expect_table_update`).
- При превышении `DecodeLimits` декодер оставляет таблицу частично обновлённой. Для соединения это фатально,
  но в API это не сказано.
- `Encoder::encode` не знает лимита пира на список полей. Проверка сделана в `send_headers`.


## Дополнения после ревью

- **`Frame::Data` несёт `flow_len`, полную длину с паддингом.** Окна управления потоком надо
  уменьшать на неё, а не на `data.len()` (RFC 9113 §6.1). Иначе клиент может слать паддинг
  сверх окна, и мы не заметим.
- **Требование к слою соединения:** если мы уменьшили `SETTINGS_HEADER_TABLE_SIZE`, первый
  блок заголовков после ACK обязан начинаться с обновления размера таблицы (RFC 7541 §4.2).
  Декодер этого пока не проверяет: он принимает обновления не больше лимита, но не требует их.

## Ревью слоя соединения

- **Окно соединения по умолчанию 1 МиБ, а не 16 МиБ.** Кредит окна возвращается, только когда
  прокси забрал данные. Поэтому окно — это ещё и предел памяти на одного клиента, который
  шлёт тело запроса, а бэкенд его не принимает. При 16 МиБ десять тысяч таких клиентов
  потребовали бы 160 ГБ. Тест `buffered_request_data_is_bounded_by_the_connection_window`.
