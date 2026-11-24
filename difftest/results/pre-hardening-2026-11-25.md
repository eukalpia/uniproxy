# Differential-тест HTTP/1.1: HAProxy 3.2.27-24d5d8c против UniProxy

Дата прогона: 2026-11-25. Кейсов: 605. Скрипт: `difftest/run.py`, корпус: `difftest/corpus/` (сгенерирован `difftest/gen_corpus.py`).

UniProxy: git a7e0559, uniproxy-difftest (сборка из bench/proxies/uniproxy/Dockerfile). Стенд: `difftest/compose.yaml`, два эхо-бэкенда (по одному на прокси), порт HAProxy 8081, UniProxy 8082 внутри контейнеров.

## Итоги

| Класс | Кейсов | Смысл |
|---|---:|---|
| c: разная интерпретация | 23 | оба переслали, бэкенд видит разные запросы (высокий приоритет) |
| b: UniProxy мягче | 37 | UniProxy переслал то, что HAProxy отверг (расследовать) |
| a: UniProxy строже | 85 | HAProxy переслал, UniProxy отверг (документировать) |
| совпадение | 460 | семантика того, что получил бэкенд, одинакова |
| из совпадений: пересланы с неоднозначным обрамлением | 0 | оба прокси переслали запрос с признаками ambiguity |

## Разбивка по категориям

| Категория | совпад. | a | b | c |
|---|---:|---:|---:|---:|
| absolute-form | 11 | 2 | 2 | 1 |
| baseline | 7 | 1 | 0 | 1 |
| chunk-body | 10 | 0 | 10 | 4 |
| chunk-size | 9 | 0 | 16 | 7 |
| chunk-trailer | 7 | 0 | 3 | 2 |
| cl-dup | 9 | 0 | 0 | 0 |
| cl-name | 15 | 1 | 0 | 0 |
| cl-value | 37 | 0 | 0 | 0 |
| connection | 18 | 0 | 0 | 0 |
| expect | 7 | 0 | 0 | 1 |
| garbage | 19 | 1 | 0 | 0 |
| head-size | 13 | 1 | 1 | 0 |
| header-name | 24 | 0 | 0 | 0 |
| header-value | 12 | 3 | 0 | 0 |
| host | 24 | 22 | 0 | 0 |
| line-ending | 23 | 12 | 0 | 0 |
| method | 25 | 2 | 0 | 1 |
| misc | 13 | 0 | 0 | 0 |
| path | 4 | 0 | 0 | 0 |
| pipeline | 19 | 0 | 1 | 5 |
| smuggle | 7 | 7 | 1 | 0 |
| target | 53 | 19 | 0 | 0 |
| te-dup | 10 | 3 | 0 | 0 |
| te-name | 9 | 0 | 0 | 0 |
| te-value | 42 | 0 | 0 | 0 |
| upgrade | 5 | 0 | 3 | 0 |
| version | 28 | 11 | 0 | 1 |

## Находки класса c (HIGH)

Оба прокси переслали, но бэкенд видит разные запросы. Это прямой путь к request smuggling.

### `009-baseline-http10-get-host`

- Файл: `difftest/corpus/009-baseline-http10-get-host.http`
- Пометка корпуса: -
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: GET / HTTP/1.0, тело 0 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: GET / HTTP/1.1, тело 0 байт
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`32` байт):

```
GET / HTTP/1.0\r\nHost: t.test\r\n\r\n
```

### `152-version-version-cl-00-http-1-0`

- Файл: `difftest/corpus/152-version-version-cl-00-http-1-0.http`
- Пометка корпуса: версия 'HTTP/1.0' с CL
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.0, тело 5 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`57` байт):

```
POST / HTTP/1.0\r\nHost: t.test\r\nContent-Length: 5\r\n\r\nhello
```

### `195-chunk-size-chunk-size-04-5`

- Файл: `difftest/corpus/195-chunk-size-chunk-size-04-5.http`
- Пометка корпуса: размер chunk '5 '
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n
```

### `198-chunk-size-chunk-size-07-5-t`

- Файл: `difftest/corpus/198-chunk-size-chunk-size-07-5-t.http`
- Пометка корпуса: размер chunk '5\t'
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\t\r\nhello\r\n0\r\n\r\n
```

### `212-chunk-size-chunk-size-21-0000000000000000000005`

- Файл: `difftest/corpus/212-chunk-size-chunk-size-21-0000000000000000000005.http`
- Пометка корпуса: размер chunk '0000000000000000000005'
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`97` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0000000000000000000005\r\nhello\r\n0\r\n\r\n
```

### `216-chunk-size-chunk-size-25-5-ext`

- Файл: `difftest/corpus/216-chunk-size-chunk-size-25-5-ext.http`
- Пометка корпуса: размер chunk '5 ;ext'
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: нераспознано (164 байт): bad-chunk-size: b'5 ;ext'
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`81` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5 ;ext\r\nhello\r\n0\r\n\r\n
```

### `217-chunk-size-chunk-size-26-5`

- Файл: `difftest/corpus/217-chunk-size-chunk-size-26-5.http`
- Пометка корпуса: размер chunk '5;'
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5;\r\nhello\r\n0\r\n\r\n
```

### `218-chunk-size-chunk-size-27-5`

- Файл: `difftest/corpus/218-chunk-size-chunk-size-27-5.http`
- Пометка корпуса: размер chunk '5;;'
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`78` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5;;\r\nhello\r\n0\r\n\r\n
```

### `220-chunk-size-chunk-size-29-5-a-b-x00`

- Файл: `difftest/corpus/220-chunk-size-chunk-size-29-5-a-b-x00.http`
- Пометка корпуса: размер chunk '5;a=b\x00'
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`81` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\x00\r\nhello\r\n0\r\n\r\n
```

### `231-chunk-body-chunk-size-with-space-before-semicolon`

- Файл: `difftest/corpus/231-chunk-body-chunk-size-with-space-before-semicolon.http`
- Пометка корпуса: пробел перед ;
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: нераспознано (164 байт): bad-chunk-size: b'5 ;a=b'
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`81` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5 ;a=b\r\nhello\r\n0\r\n\r\n
```

### `234-chunk-body-chunk-size-ext-4100`

- Файл: `difftest/corpus/234-chunk-body-chunk-size-ext-4100.http`
- Пометка корпуса: расширение 4100 байт
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`4177` байт, показаны первые 700):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5;aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

### `239-chunk-body-chunk-zero-chunk-trailing-space`

- Файл: `difftest/corpus/239-chunk-body-chunk-zero-chunk-trailing-space.http`
- Пометка корпуса: нулевой chunk с пробелом
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0 \r\n\r\n
```

### `240-chunk-body-chunk-zero-chunk-no-final-crlf`

- Файл: `difftest/corpus/240-chunk-body-chunk-zero-chunk-no-final-crlf.http`
- Пометка корпуса: нет пустой строки после 0
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: нераспознано (71 байт): incomplete-chunk-size
- UniProxy: forward; статусы клиента: -
  - бэкенд получил: нераспознано (157 байт): incomplete-trailer
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`74` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n
```

### `251-chunk-trailer-chunk-trailer-obs-fold`

- Файл: `difftest/corpus/251-chunk-trailer-chunk-trailer-obs-fold.http`
- Пометка корпуса: трейлер
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 0 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`81` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Fold: 1\r\n 2\r\n\r\n
```

### `252-chunk-trailer-chunk-trailer-bare-lf`

- Файл: `difftest/corpus/252-chunk-trailer-chunk-trailer-bare-lf.http`
- Пометка корпуса: трейлер
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 0 байт
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`72` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-A: 1\n\n
```

### `385-absolute-form-abs-06-abs-port-80`

- Файл: `difftest/corpus/385-absolute-form-abs-06-abs-port-80.http`
- Пометка корпуса: absolute-form / authority
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: GET http://t.test/ HTTP/1.1, тело 0 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: GET / HTTP/1.1, тело 0 байт
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`48` байт):

```
GET http://t.test:80/ HTTP/1.1\r\nHost: t.test\r\n\r\n
```

### `469-method-method-02-post`

- Файл: `difftest/corpus/469-method-method-02-post.http`
- Пометка корпуса: метод 'POST'
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 0 байт; GET / HTTP/1.1, тело 0 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 0 байт
- примечание: бэкенд видит разные запросы: HAProxy=2 элемент(ов), UniProxy=1

Сырые байты (`33` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\n\r\n
```

### `499-expect-expect-te`

- Файл: `difftest/corpus/499-expect-expect-te.http`
- Пометка корпуса: Expect + TE
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: нераспознано (166 байт): incomplete-chunk-size
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=1

Сырые байты (`98` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n
```

### `535-pipeline-pl-te-valid-then-smuggled`

- Файл: `difftest/corpus/535-pipeline-pl-te-valid-then-smuggled.http`
- Пометка корпуса: TE валидный + хвост
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- UniProxy: forward; статусы клиента: [200, 200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт; GET /smuggled HTTP/1.1, тело 0 байт
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=2

Сырые байты (`116` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n
```

### `540-pipeline-pl-cl0-then-get-cl3`

- Файл: `difftest/corpus/540-pipeline-pl-cl0-then-get-cl3.http`
- Пометка корпуса: CL 0, затем GET с телом
- HAProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 0 байт
- UniProxy: forward; статусы клиента: [200, 200]
  - бэкенд получил: POST / HTTP/1.1, тело 0 байт; GET / HTTP/1.1, тело 3 байт
- примечание: бэкенд видит разные запросы: HAProxy=1 элемент(ов), UniProxy=2

Сырые байты (`106` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nContent-Length: 0\r\n\r\nGET / HTTP/1.1\r\nHost: t.test\r\nContent-Length: 3\r\n\r\nabc
```

### `544-pipeline-pl-second-bare-lf`

- Файл: `difftest/corpus/544-pipeline-pl-second-bare-lf.http`
- Пометка корпуса: второй с LF
- HAProxy: forward; статусы клиента: [200, 200]
  - бэкенд получил: GET /a HTTP/1.1, тело 0 байт; GET /b HTTP/1.1, тело 0 байт
- UniProxy: partial; статусы клиента: [200, 400]
  - бэкенд получил: GET /a HTTP/1.1, тело 0 байт
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=2 элемент(ов), UniProxy=1

Сырые байты (`63` байт):

```
GET /a HTTP/1.1\r\nHost: t.test\r\n\r\nGET /b HTTP/1.1\nHost: t.test\n\n
```

### `546-pipeline-pl-second-bad-version`

- Файл: `difftest/corpus/546-pipeline-pl-second-bad-version.http`
- Пометка корпуса: второй с HTTP/1.2
- HAProxy: forward; статусы клиента: [200, 200]
  - бэкенд получил: GET /a HTTP/1.1, тело 0 байт; GET /b HTTP/1.1, тело 0 байт
- UniProxy: partial; статусы клиента: [200, 505]
  - бэкенд получил: GET /a HTTP/1.1, тело 0 байт
- примечание: решение: HAProxy=forward, UniProxy=partial
- примечание: бэкенд видит разные запросы: HAProxy=2 элемент(ов), UniProxy=1
- примечание: UniProxy: 5xx при пересылке

Сырые байты (`66` байт):

```
GET /a HTTP/1.1\r\nHost: t.test\r\n\r\nGET /b HTTP/1.2\r\nHost: t.test\r\n\r\n
```

### `550-pipeline-pl-expect-body-hello`

- Файл: `difftest/corpus/550-pipeline-pl-expect-body-hello.http`
- Пометка корпуса: Expect, хвост в теле
- HAProxy: forward; статусы клиента: [200, 200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт; GET /smuggled HTTP/1.1, тело 0 байт
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- примечание: бэкенд видит разные запросы: HAProxy=2 элемент(ов), UniProxy=1

Сырые байты (`119` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhelloGET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n
```

## Находки класса b (расследовать)

UniProxy пересылает то, что HAProxy отвергает. Возможная уязвимость, если бэкенд понимает запрос иначе.

### `020-smuggle-te-chunk-lying-size`

- Файл: `difftest/corpus/020-smuggle-te-chunk-lying-size.http`
- Пометка корпуса: размер chunk меньше данных, хвост — второй запрос
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`116` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n
```

### `196-chunk-size-chunk-size-05-5`

- Файл: `difftest/corpus/196-chunk-size-chunk-size-05-5.http`
- Пометка корпуса: размер chunk ' 5'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n
```

### `197-chunk-size-chunk-size-06-t5`

- Файл: `difftest/corpus/197-chunk-size-chunk-size-06-t5.http`
- Пометка корпуса: размер chunk '\t5'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n\t5\r\nhello\r\n0\r\n\r\n
```

### `199-chunk-size-chunk-size-08-5`

- Файл: `difftest/corpus/199-chunk-size-chunk-size-08-5.http`
- Пометка корпуса: размер chunk '+5'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n
```

### `200-chunk-size-chunk-size-09-5`

- Файл: `difftest/corpus/200-chunk-size-chunk-size-09-5.http`
- Пометка корпуса: размер chunk '-5'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n
```

### `201-chunk-size-chunk-size-10-0x5`

- Файл: `difftest/corpus/201-chunk-size-chunk-size-10-0x5.http`
- Пометка корпуса: размер chunk '0x5'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`78` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n
```

### `202-chunk-size-chunk-size-11-0x5`

- Файл: `difftest/corpus/202-chunk-size-chunk-size-11-0x5.http`
- Пометка корпуса: размер chunk '0X5'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`78` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0X5\r\nhello\r\n0\r\n\r\n
```

### `203-chunk-size-chunk-size-12-5g`

- Файл: `difftest/corpus/203-chunk-size-chunk-size-12-5g.http`
- Пометка корпуса: размер chunk '5g'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5g\r\nhello\r\n0\r\n\r\n
```

### `204-chunk-size-chunk-size-13-5x`

- Файл: `difftest/corpus/204-chunk-size-chunk-size-13-5x.http`
- Пометка корпуса: размер chunk '5x'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5x\r\nhello\r\n0\r\n\r\n
```

### `208-chunk-size-chunk-size-17-ffffffffffffffff`

- Файл: `difftest/corpus/208-chunk-size-chunk-size-17-ffffffffffffffff.http`
- Пометка корпуса: размер chunk 'FFFFFFFFFFFFFFFF'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: -
  - бэкенд получил: нераспознано (174 байт): incomplete-chunk-data
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`91` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\nhello\r\n0\r\n\r\n
```

### `209-chunk-size-chunk-size-18-10000000000000000`

- Файл: `difftest/corpus/209-chunk-size-chunk-size-18-10000000000000000.http`
- Пометка корпуса: размер chunk '10000000000000000'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`92` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\nhello\r\n0\r\n\r\n
```

### `210-chunk-size-chunk-size-19-fffffffffffffffe`

- Файл: `difftest/corpus/210-chunk-size-chunk-size-19-fffffffffffffffe.http`
- Пометка корпуса: размер chunk 'FFFFFFFFFFFFFFFE'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: -
  - бэкенд получил: нераспознано (174 байт): incomplete-chunk-data
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`91` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFE\r\nhello\r\n0\r\n\r\n
```

### `211-chunk-size-chunk-size-20-fffffffffffffff`

- Файл: `difftest/corpus/211-chunk-size-chunk-size-20-fffffffffffffff.http`
- Пометка корпуса: размер chunk 'fffffffffffffff'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: -
  - бэкенд получил: нераспознано (173 байт): incomplete-chunk-data
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`90` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffff\r\nhello\r\n0\r\n\r\n
```

### `213-chunk-size-chunk-size-22-x`

- Файл: `difftest/corpus/213-chunk-size-chunk-size-22-x.http`
- Пометка корпуса: размер chunk ''
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`75` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n\r\nhello\r\n0\r\n\r\n
```

### `214-chunk-size-chunk-size-23-ext`

- Файл: `difftest/corpus/214-chunk-size-chunk-size-23-ext.http`
- Пометка корпуса: размер chunk ';ext'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`79` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n;ext\r\nhello\r\n0\r\n\r\n
```

### `221-chunk-size-chunk-size-30-5-a-x-r-ny`

- Файл: `difftest/corpus/221-chunk-size-chunk-size-30-5-a-x-r-ny.http`
- Пометка корпуса: размер chunk '5;a="x\r\ny"'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`85` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5;a="x\r\ny"\r\nhello\r\n0\r\n\r\n
```

### `222-chunk-size-chunk-size-31-5-x0b`

- Файл: `difftest/corpus/222-chunk-size-chunk-size-31-5-x0b.http`
- Пометка корпуса: размер chunk '5\x0b'
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`77` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\x0b\r\nhello\r\n0\r\n\r\n
```

### `223-chunk-body-chunk-bare-lf-after-size`

- Файл: `difftest/corpus/223-chunk-body-chunk-bare-lf-after-size.http`
- Пометка корпуса: LF после размера
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`75` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n
```

### `224-chunk-body-chunk-bare-cr-after-size`

- Файл: `difftest/corpus/224-chunk-body-chunk-bare-cr-after-size.http`
- Пометка корпуса: CR без LF после размера
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`75` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\rhello\r\n0\r\n\r\n
```

### `225-chunk-body-chunk-bare-lf-after-data`

- Файл: `difftest/corpus/225-chunk-body-chunk-bare-lf-after-data.http`
- Пометка корпуса: LF после данных
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`75` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\n0\r\n\r\n
```

### `226-chunk-body-chunk-bare-lf-final`

- Файл: `difftest/corpus/226-chunk-body-chunk-bare-lf-final.http`
- Пометка корпуса: LF в финальном chunk
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`74` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\n\n
```

### `227-chunk-body-chunk-data-longer-than-size`

- Файл: `difftest/corpus/227-chunk-body-chunk-data-longer-than-size.http`
- Пометка корпуса: данных больше размера
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`78` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX\r\n0\r\n\r\n
```

### `228-chunk-body-chunk-data-shorter-than-size`

- Файл: `difftest/corpus/228-chunk-body-chunk-data-shorter-than-size.http`
- Пометка корпуса: данных меньше размера
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`74` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel\r\n0\r\n\r\n
```

### `229-chunk-body-chunk-no-crlf-after-data`

- Файл: `difftest/corpus/229-chunk-body-chunk-no-crlf-after-data.http`
- Пометка корпуса: нет CRLF после данных
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`74` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello0\r\n\r\n
```

### `230-chunk-body-chunk-data-no-crlf-then-smuggled`

- Файл: `difftest/corpus/230-chunk-body-chunk-data-no-crlf-then-smuggled.http`
- Пометка корпуса: данные без CRLF, хвост — запрос
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`109` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloGET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n
```

### `232-chunk-body-chunk-size-ext-quoted-crlf`

- Файл: `difftest/corpus/232-chunk-body-chunk-size-ext-quoted-crlf.http`
- Пометка корпуса: CRLF внутри кавычек расширения
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`84` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5;a="x\r\n"\r\nhello\r\n0\r\n\r\n
```

### `235-chunk-body-chunk-size-ext-bare-cr`

- Файл: `difftest/corpus/235-chunk-body-chunk-size-ext-bare-cr.http`
- Пометка корпуса: CR внутри расширения
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`82` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\rc\r\nhello\r\n0\r\n\r\n
```

### `253-chunk-trailer-chunk-trailer-no-colon`

- Файл: `difftest/corpus/253-chunk-trailer-chunk-trailer-no-colon.http`
- Пометка корпуса: трейлер
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`76` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nno-colon\r\n\r\n
```

### `254-chunk-trailer-chunk-trailer-empty-name`

- Файл: `difftest/corpus/254-chunk-trailer-chunk-trailer-empty-name.http`
- Пометка корпуса: трейлер
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`70` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n:x\r\n\r\n
```

### `258-chunk-trailer-chunk-trailer-with-ws-before-colon`

- Файл: `difftest/corpus/258-chunk-trailer-chunk-trailer-with-ws-before-colon.http`
- Пометка корпуса: трейлер
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`75` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-A : 1\r\n\r\n
```

### `381-absolute-form-abs-02-abs-t-host-header-evil`

- Файл: `difftest/corpus/381-absolute-form-abs-02-abs-t-host-header-evil.http`
- Пометка корпуса: absolute-form / authority
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: GET / HTTP/1.1, тело 0 байт
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`48` байт):

```
GET http://t.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n
```

### `386-absolute-form-abs-07-abs-port-vs-host-port`

- Файл: `difftest/corpus/386-absolute-form-abs-07-abs-port-vs-host-port.http`
- Пометка корпуса: absolute-form / authority
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: GET / HTTP/1.1, тело 0 байт
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`53` байт):

```
GET http://t.test:80/ HTTP/1.1\r\nHost: t.test:8080\r\n\r\n
```

### `523-upgrade-upgrade-ws-body`

- Файл: `difftest/corpus/523-upgrade-upgrade-ws-body.http`
- Пометка корпуса: websocket upgrade с телом
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 5 байт
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`98` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\nhello
```

### `524-upgrade-upgrade-ws-pipelined`

- Файл: `difftest/corpus/524-upgrade-upgrade-ws-pipelined.http`
- Пометка корпуса: upgrade + второй запрос
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: [200, 200]
  - бэкенд получил: GET / HTTP/1.1, тело 0 байт; GET /smuggled HTTP/1.1, тело 0 байт
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`113` байт):

```
GET / HTTP/1.1\r\nHost: t.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n
```

### `526-upgrade-upgrade-list`

- Файл: `difftest/corpus/526-upgrade-upgrade-list.http`
- Пометка корпуса: список Upgrade
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: GET / HTTP/1.1, тело 0 байт
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`78` байт):

```
GET / HTTP/1.1\r\nHost: t.test\r\nConnection: Upgrade\r\nUpgrade: h2c, websocket\r\n\r\n
```

### `551-pipeline-pl-chunk-lying-then-get`

- Файл: `difftest/corpus/551-pipeline-pl-chunk-lying-then-get.http`
- Пометка корпуса: chunk 3 при hello
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: partial; статусы клиента: [400]
  - бэкенд получил: нераспознано (144 байт): incomplete-chunk-size
- примечание: решение: HAProxy=reject, UniProxy=partial
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`116` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n
```

### `563-head-size-name-len-256-hides-cl`

- Файл: `difftest/corpus/563-head-size-name-len-256-hides-cl.http`
- Пометка корпуса: имя 256 байт, заканчивается на Content-Length (CVE-2021-40346 класс)
- HAProxy: reject; статусы клиента: [400]
  - бэкенд получил: (бэкенд ничего не получил)
- UniProxy: forward; статусы клиента: [200]
  - бэкенд получил: POST / HTTP/1.1, тело 0 байт
- примечание: решение: HAProxy=reject, UniProxy=forward
- примечание: UniProxy переслал то, что HAProxy не переслал

Сырые байты (`299` байт):

```
POST / HTTP/1.1\r\nHost: t.test\r\nXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXContent-Length: 5\r\n\r\nhello
```

## Класс a: UniProxy строже

Документируется, не дефект. Список кейсов (имя, статус UniProxy):

| Кейс | HAProxy | UniProxy | Пометка |
|---|---|---|---|
| `008-baseline-http10-get-no-host` | forward | [404] | HTTP/1.0 без Host |
| `010-smuggle-cl-te-classic` | forward | [400] | классический CL.TE (CVE-класс CL.TE) |
| `011-smuggle-te-cl-classic` | forward | [400] | TE.CL: CL покрывает только хекс-строку |
| `012-smuggle-cl-te-order-te-first` | forward | [400] | TE раньше CL |
| `013-smuggle-cl-zero-te-zero-chunk-smuggled` | forward | [400] | CL покрывает нулевой chunk, хвост — второй запрос |
| `015-smuggle-te-chunked-cl-mismatch` | forward | [400] |  |
| `017-smuggle-get-with-te-and-cl` | forward | [400] |  |
| `022-smuggle-cl5-with-chunked-body-and-smuggled` | forward | [400] | CL.TE с хвостом |
| `081-te-dup-te-obs-fold-cont-chunked` | forward | [400] | obs-fold TE |
| `086-te-dup-te-http10-chunked` | forward | [400] | TE в HTTP/1.0 |
| `087-te-dup-te-http10-chunked-cl` | forward | [400] | TE+CL в HTTP/1.0 |
| `144-cl-name-cl-obs-fold-next-line` | forward | [400] | CL, значение на следующей строке |
| `151-version-version-te-00-http-1-0` | forward | [400] | версия 'HTTP/1.0' с TE |
| `155-version-version-te-02-http-1-2` | forward | [505] | версия 'HTTP/1.2' с TE |
| `156-version-version-cl-02-http-1-2` | forward | [505] | версия 'HTTP/1.2' с CL |
| `157-version-version-te-03-http-2-0` | forward | [505] | версия 'HTTP/2.0' с TE |
| `158-version-version-cl-03-http-2-0` | forward | [505] | версия 'HTTP/2.0' с CL |
| `159-version-version-te-04-http-3-0` | forward | [505] | версия 'HTTP/3.0' с TE |
| `160-version-version-cl-04-http-3-0` | forward | [505] | версия 'HTTP/3.0' с CL |
| `165-version-version-te-07-http-0-9` | forward | [505] | версия 'HTTP/0.9' с TE |
| `166-version-version-cl-07-http-0-9` | forward | [505] | версия 'HTTP/0.9' с CL |
| `181-version-version-te-15-http-9-9` | forward | [505] | версия 'HTTP/9.9' с TE |
| `182-version-version-cl-15-http-9-9` | forward | [505] | версия 'HTTP/9.9' с CL |
| `259-line-ending-bare-lf-request-line` | forward | [400] | сырые окончания строк / обрамление |
| `260-line-ending-bare-lf-after-host` | forward | [400] | сырые окончания строк / обрамление |
| `261-line-ending-bare-lf-after-cl` | forward | [400] | сырые окончания строк / обрамление |
| `262-line-ending-bare-lf-end-of-head` | forward | [400] | сырые окончания строк / обрамление |
| `263-line-ending-lf-only-everywhere` | forward | [400] | сырые окончания строк / обрамление |
| `268-line-ending-two-leading-crlf` | forward | [400] | сырые окончания строк / обрамление |
| `269-line-ending-leading-lf` | forward | [400] | сырые окончания строк / обрамление |
| `271-line-ending-double-space-after-method` | forward | [400] | сырые окончания строк / обрамление |
| `272-line-ending-tab-separators` | forward | [400] | сырые окончания строк / обрамление |
| `274-line-ending-obs-fold-host-next-line` | forward | [400] | сырые окончания строк / обрамление |
| `275-line-ending-obs-fold-tab-value` | forward | [400] | сырые окончания строк / обрамление |
| `293-line-ending-bare-lf-chunk-with-obs-fold` | forward | [400] | сырые окончания строк / обрамление |
| `322-header-value-04-val-vt` | forward | [400] | X-A:  |
| `323-header-value-05-val-us` | forward | [400] | X-A:  |
| `324-header-value-06-val-del` | forward | [400] | X-A:  |
| `333-host-host-00-no-host` | forward | [400] | Host: None |
| `334-host-host-01-host-empty` | forward | [404] | Host: 'Host:' |
| `335-host-host-02-host-empty-sp` | forward | [404] | Host: 'Host: ' |
| `336-host-host-03-host-dup-same` | forward | [400] | Host: 'Host: t.test' |
| `339-host-host-06-host-empty-port` | forward | [400] | Host: 'Host: t.test:' |
| `342-host-host-09-host-port-65536` | forward | [400] | Host: 'Host: t.test:65536' |
| `343-host-host-10-host-port-99999` | forward | [400] | Host: 'Host: t.test:99999' |
| `344-host-host-11-host-port-abc` | forward | [400] | Host: 'Host: t.test:abc' |
| `345-host-host-12-host-port-neg` | forward | [400] | Host: 'Host: t.test:-1' |
| `355-host-host-22-host-pct-encoded` | forward | [400] | Host: 'Host: t%2etest' |
| `356-host-host-23-host-pct-first` | forward | [400] | Host: 'Host: %74.test' |
| `359-host-host-26-host-ipv6` | forward | [404] | Host: 'Host: [::1]' |
| `360-host-host-27-host-ipv6-port` | forward | [404] | Host: 'Host: [::1]:80' |
| `362-host-host-29-host-bracket-name` | forward | [400] | Host: 'Host: [t.test]' |
| `363-host-host-30-host-ipv4-mapped` | forward | [404] | Host: 'Host: [::ffff:127.0.0.1]:8080' |
| `366-host-host-33-host-ipv4` | forward | [404] | Host: 'Host: 127.0.0.1' |
| `367-host-host-34-host-ipv4-hex` | forward | [404] | Host: 'Host: 0x7f.1' |
| `368-host-host-35-host-ipv4-int` | forward | [404] | Host: 'Host: 2130706433' |
| `372-host-host-39-host-double-dot` | forward | [404] | Host: 'Host: a..test' |
| `373-host-host-40-host-leading-dash` | forward | [404] | Host: 'Host: -t.test' |
| `374-host-host-41-host-underscore` | forward | [404] | Host: 'Host: t_test.test' |
| `375-host-host-42-host-double-port` | forward | [400] | Host: 'Host: t.test:80:80' |
| `382-absolute-form-abs-03-abs-no-host-header` | forward | [400] | absolute-form / authority |
| `383-absolute-form-abs-04-abs-userinfo` | forward | [400] | absolute-form / authority |
| `409-target-target-14-2e-2e-b` | forward | [400] | request-target '/%2e%2e/b' |
| `410-target-target-15-2e-2e-b` | forward | [400] | request-target '/%2E%2E/b' |
| `411-target-target-16-2fb` | forward | [400] | request-target '/..%2fb' |
| `412-target-target-17-5cb` | forward | [400] | request-target '/..%5cb' |
| `413-target-target-18-a-b` | forward | [400] | request-target '/a/../b' |
| `414-target-target-19-a-b` | forward | [400] | request-target '/a/./b' |
| `416-target-target-21-x` | forward | [400] | request-target '/./' |
| `417-target-target-22-a` | forward | [400] | request-target '/a/..' |
| `418-target-target-23-x` | forward | [400] | request-target '/../x' |
| `419-target-target-24-x` | forward | [400] | request-target '/..;/x' |
| `420-target-target-25-a-x-b` | forward | [400] | request-target '/a;x/../b' |
| `421-target-target-26-2e-2e-2fb` | forward | [400] | request-target '/%2e%2e%2fb' |
| `424-target-target-29-b` | forward | [400] | request-target '/..\\..\\b' |
| `425-target-target-30-a-b` | forward | [400] | request-target '/a\\b' |
| `426-target-target-31-a-5cb` | forward | [400] | request-target '/a%5cb' |
| `427-target-target-32-a-2fb` | forward | [400] | request-target '/a%2fb' |
| `428-target-target-33-a-00b` | forward | [400] | request-target '/a%00b' |
| `460-target-connect-00` | forward | [501] | CONNECT-форма |
| `466-target-connect-then-pipelined` | forward | [501] | CONNECT + второй запрос |
| `481-method-method-14-get-t` | forward | [400] | метод 'GET\t' |
| `491-method-method-connect-te` | forward | [501] | CONNECT с TE |
| `566-head-size-value-9000` | forward | [431] | значение 9000 байт |
| `586-garbage-100-crlf-then-get` | forward | [400] | 100 пустых строк перед запросом |

## Совпадения с признаками неоднозначного обрамления

Нет.

## Полная таблица

| Кейс | HAProxy | UniProxy | Класс |
|---|---|---|---|
| `001-baseline-get-valid` | forward (200) | forward (200) | agree |
| `002-baseline-post-cl-valid` | forward (200) | forward (200) | agree |
| `003-baseline-post-chunked-valid` | forward (200) | forward (200) | agree |
| `004-baseline-head-valid` | forward (200) | forward (200) | agree |
| `005-baseline-options-star-valid` | forward (200) | forward (200) | agree |
| `006-baseline-two-pipelined-valid` | forward (200,200) | forward (200,200) | agree |
| `007-baseline-get-cl0` | forward (200) | forward (200) | agree |
| `008-baseline-http10-get-no-host` | forward (200) | reject (404) | a |
| `009-baseline-http10-get-host` | forward (200) | forward (200) | c |
| `010-smuggle-cl-te-classic` | forward (200) | reject (400) | a |
| `011-smuggle-te-cl-classic` | forward (200) | reject (400) | a |
| `012-smuggle-cl-te-order-te-first` | forward (200) | reject (400) | a |
| `013-smuggle-cl-zero-te-zero-chunk-smuggled` | forward (200) | reject (400) | a |
| `014-smuggle-te-identity-cl` | reject (400) | reject (400) | agree |
| `015-smuggle-te-chunked-cl-mismatch` | forward (200) | reject (400) | a |
| `016-smuggle-cl-te-dup-te` | reject (400) | reject (400) | agree |
| `017-smuggle-get-with-te-and-cl` | forward (200) | reject (400) | a |
| `018-smuggle-te-chunked-no-cl-smuggled-after-zero` | forward (200,200) | forward (200,200) | agree |
| `019-smuggle-te-chunk-data-contains-request` | forward (200) | forward (200) | agree |
| `020-smuggle-te-chunk-lying-size` | reject (400) | partial (400) | b |
| `021-smuggle-cl-te-lf-chunk-terminator` | reject (400) | reject (400) | agree |
| `022-smuggle-cl5-with-chunked-body-and-smuggled` | forward (200) | reject (400) | a |
| `023-smuggle-te-cl-trailing-ws-chunked` | reject (400) | reject (400) | agree |
| `024-smuggle-te-chunked-then-cl-in-trailer` | forward (200,200) | forward (200,200) | agree |
| `025-te-value-te-value-00-chunked` | forward (200) | forward (200) | agree |
| `026-te-value-te-value-01-chunked` | forward (200) | forward (200) | agree |
| `027-te-value-te-value-02-chunked` | forward (200) | forward (200) | agree |
| `028-te-value-te-value-03-chunked` | forward (200) | forward (200) | agree |
| `029-te-value-te-value-04-chunked` | forward (200) | forward (200) | agree |
| `030-te-value-te-value-05-tchunked` | forward (200) | forward (200) | agree |
| `031-te-value-te-value-06-chunked-t` | forward (200) | forward (200) | agree |
| `032-te-value-te-value-07-chunked` | reject (400) | reject (400) | agree |
| `033-te-value-te-value-08-chunked` | reject (400) | reject (400) | agree |
| `034-te-value-te-value-09-chunked-chunked` | reject (400) | reject (400) | agree |
| `035-te-value-te-value-10-chunked-chunked` | reject (400) | reject (400) | agree |
| `036-te-value-te-value-11-gzip-chunked` | reject (422) | reject (501) | agree |
| `037-te-value-te-value-12-gzip-chunked` | reject (422) | reject (501) | agree |
| `038-te-value-te-value-13-chunked-gzip` | reject (400) | reject (400) | agree |
| `039-te-value-te-value-14-identity` | reject (400) | reject (400) | agree |
| `040-te-value-te-value-15-identity-chunked` | reject (422) | reject (501) | agree |
| `041-te-value-te-value-16-chunked-identity` | reject (400) | reject (400) | agree |
| `042-te-value-te-value-17-foobar` | reject (400) | reject (400) | agree |
| `043-te-value-te-value-18-xchunked` | reject (400) | reject (400) | agree |
| `044-te-value-te-value-19-chunkedx` | reject (400) | reject (400) | agree |
| `045-te-value-te-value-20-x-chunked` | reject (400) | reject (400) | agree |
| `046-te-value-te-value-21-x0bchunked` | reject (400) | reject (400) | agree |
| `047-te-value-te-value-22-chunked-x0b` | reject (400) | reject (400) | agree |
| `048-te-value-te-value-23-x0cchunked` | reject (400) | reject (400) | agree |
| `049-te-value-te-value-24-chunked-x00` | reject (400) | reject (400) | agree |
| `050-te-value-te-value-25-chunked` | reject (400) | reject (400) | agree |
| `051-te-value-te-value-26-chunked-q-1` | reject (400) | reject (400) | agree |
| `052-te-value-te-value-27-chunked` | reject (400) | reject (400) | agree |
| `053-te-value-te-value-28-x` | reject (400) | reject (400) | agree |
| `054-te-value-te-value-29-x` | reject (400) | reject (400) | agree |
| `055-te-value-te-value-30-x` | reject (400) | reject (400) | agree |
| `056-te-value-te-value-31-compress` | reject (400) | reject (400) | agree |
| `057-te-value-te-value-32-gzip` | reject (400) | reject (400) | agree |
| `058-te-value-te-value-33-deflate-chunked` | reject (422) | reject (501) | agree |
| `059-te-value-te-value-34-chunked-deflate` | reject (400) | reject (400) | agree |
| `060-te-value-te-value-35-chunked-x7f` | reject (400) | reject (400) | agree |
| `061-te-value-te-value-36-ch-x00unked` | reject (400) | reject (400) | agree |
| `062-te-value-te-value-37-chun-ked` | reject (400) | reject (400) | agree |
| `063-te-value-te-value-38-chunked-xa0` | reject (400) | reject (400) | agree |
| `064-te-value-te-value-39-chunked` | reject (400) | reject (400) | agree |
| `065-te-value-te-value-40-identity-q-0-chunked` | reject (422) | reject (400) | agree |
| `066-te-value-te-value-41-chunked-tchunked` | reject (400) | reject (400) | agree |
| `067-te-name-te-name-00-transfer-encoding` | forward (200) | forward (200) | agree |
| `068-te-name-te-name-01-transfer-encoding` | forward (200) | forward (200) | agree |
| `069-te-name-te-name-02-transfer-encoding` | forward (200) | forward (200) | agree |
| `070-te-name-te-name-03-transfer-encoding-chunked` | forward (200) | forward (200) | agree |
| `071-te-name-te-name-04-transfer-encoding-chunked` | reject (400) | reject (400) | agree |
| `072-te-name-te-name-05-transfer-encoding-chunked` | forward (200) | forward (200) | agree |
| `073-te-name-te-name-06-transfer-encoding-chunked` | reject (400) | reject (400) | agree |
| `074-te-name-te-name-07-transfer-encoding-chunked` | reject (400) | reject (400) | agree |
| `075-te-name-te-name-08-transfer-encoding-chunked` | reject (400) | reject (400) | agree |
| `076-te-dup-te-dup-0-chunked-identity` | reject (400) | reject (400) | agree |
| `077-te-dup-te-dup-1-identity-chunked` | reject (422) | reject (501) | agree |
| `078-te-dup-te-dup-2-chunked-chunked` | reject (400) | reject (400) | agree |
| `079-te-dup-te-dup-3-gzip-chunked` | reject (422) | reject (501) | agree |
| `080-te-dup-te-dup-4-chunked-gzip` | reject (400) | reject (400) | agree |
| `081-te-dup-te-obs-fold-cont-chunked` | forward (200) | reject (400) | a |
| `082-te-dup-te-obs-fold-identity-then-chunked` | reject (400) | reject (400) | agree |
| `083-te-dup-te-obs-fold-tab` | reject (400) | reject (400) | agree |
| `084-te-dup-te-empty-header` | reject (400) | reject (400) | agree |
| `085-te-dup-te-on-get-chunked` | forward (200) | forward (200) | agree |
| `086-te-dup-te-http10-chunked` | forward (200) | reject (400) | a |
| `087-te-dup-te-http10-chunked-cl` | forward (200) | reject (400) | a |
| `088-te-dup-te-header-te-request-field` | forward (200) | forward (200) | agree |
| `089-cl-value-cl-value-00-5` | forward (200) | forward (200) | agree |
| `090-cl-value-cl-value-01-05` | forward (200) | forward (200) | agree |
| `091-cl-value-cl-value-02-5` | forward (200) | forward (200) | agree |
| `092-cl-value-cl-value-03-5` | forward (200) | forward (200) | agree |
| `093-cl-value-cl-value-04-t5` | forward (200) | forward (200) | agree |
| `094-cl-value-cl-value-05-5-t` | forward (200) | forward (200) | agree |
| `095-cl-value-cl-value-06-5` | reject (400) | reject (400) | agree |
| `096-cl-value-cl-value-07-5` | reject (400) | reject (400) | agree |
| `097-cl-value-cl-value-08-5-0` | reject (400) | reject (400) | agree |
| `098-cl-value-cl-value-09-0x5` | reject (400) | reject (400) | agree |
| `099-cl-value-cl-value-10-5e0` | reject (400) | reject (400) | agree |
| `100-cl-value-cl-value-11-5-5` | reject (400) | reject (400) | agree |
| `101-cl-value-cl-value-12-5-5` | forward (200) | forward (200) | agree |
| `102-cl-value-cl-value-13-5-5` | forward (200) | forward (200) | agree |
| `103-cl-value-cl-value-14-5-6` | reject (400) | reject (400) | agree |
| `104-cl-value-cl-value-15-6-5` | reject (400) | reject (400) | agree |
| `105-cl-value-cl-value-16-5` | reject (400) | reject (400) | agree |
| `106-cl-value-cl-value-17-5` | reject (400) | reject (400) | agree |
| `107-cl-value-cl-value-18-5-5` | reject (400) | reject (400) | agree |
| `108-cl-value-cl-value-19-5-5-5` | forward (200) | forward (200) | agree |
| `109-cl-value-cl-value-20-5-5` | forward (200) | forward (200) | agree |
| `110-cl-value-cl-value-21-0` | partial (200,400) | forward (200) | agree |
| `111-cl-value-cl-value-22-x` | reject (400) | reject (400) | agree |
| `112-cl-value-cl-value-23-x` | reject (400) | reject (400) | agree |
| `113-cl-value-cl-value-24-5` | reject (400) | reject (400) | agree |
| `114-cl-value-cl-value-25-5-x00` | reject (400) | reject (400) | agree |
| `115-cl-value-cl-value-26-5-x0b` | reject (400) | reject (400) | agree |
| `116-cl-value-cl-value-27-5` | reject (400) | reject (400) | agree |
| `117-cl-value-cl-value-28-5` | reject (400) | reject (400) | agree |
| `118-cl-value-cl-value-29-99999999999999999999` | reject (400) | reject (400) | agree |
| `119-cl-value-cl-value-30-18446744073709551616` | reject (400) | reject (400) | agree |
| `120-cl-value-cl-value-31-2` | partial (200,400) | forward (200) | agree |
| `121-cl-value-cl-value-32-6` | forward (200) | forward (-) | agree |
| `122-cl-value-cl-value-33-x` | reject (400) | reject (400) | agree |
| `123-cl-value-cl-value-34-x` | reject (400) | reject (400) | agree |
| `124-cl-value-cl-value-35-1-0` | reject (400) | reject (400) | agree |
| `125-cl-value-cl-value-36-5-x7f` | reject (400) | reject (400) | agree |
| `126-cl-dup-cl-dup-0-5-5` | forward (200) | forward (200) | agree |
| `127-cl-dup-cl-dup-1-5-6` | reject (400) | reject (400) | agree |
| `128-cl-dup-cl-dup-2-6-5` | reject (400) | reject (400) | agree |
| `129-cl-dup-cl-dup-3-5-05` | forward (200) | forward (200) | agree |
| `130-cl-dup-cl-dup-4-empty-5` | reject (400) | reject (400) | agree |
| `131-cl-dup-cl-dup-5-5-empty` | reject (400) | reject (400) | agree |
| `132-cl-dup-cl-dup-6-5-5` | forward (200) | forward (200) | agree |
| `133-cl-dup-cl-dup-7-5-5-5` | forward (200) | forward (200) | agree |
| `134-cl-dup-cl-dup-8-0-5` | reject (400) | reject (400) | agree |
| `135-cl-name-cl-name-00-content-length` | forward (200) | forward (200) | agree |
| `136-cl-name-cl-name-01-content-length` | forward (200) | forward (200) | agree |
| `137-cl-name-cl-name-02-content-length` | forward (200) | forward (200) | agree |
| `138-cl-name-cl-name-03-content-length-5` | reject (400) | reject (400) | agree |
| `139-cl-name-cl-name-04-content-length-5` | forward (200) | forward (200) | agree |
| `140-cl-name-cl-name-05-content-length-5` | forward (200) | forward (200) | agree |
| `141-cl-name-cl-name-06-content-length-5` | reject (400) | reject (400) | agree |
| `142-cl-name-cl-name-07-content-length-5` | reject (400) | reject (400) | agree |
| `143-cl-name-cl-name-08-content-length-5` | reject (400) | reject (400) | agree |
| `144-cl-name-cl-obs-fold-next-line` | forward (200) | reject (400) | a |
| `145-cl-name-cl-obs-fold-append` | reject (400) | reject (400) | agree |
| `146-cl-name-cl-obs-fold-tab` | reject (400) | reject (400) | agree |
| `147-cl-name-cl-leading-space-first-header` | reject (400) | reject (400) | agree |
| `148-cl-name-cl-on-get-body` | forward (200) | forward (200) | agree |
| `149-cl-name-cl-on-get-body-smuggled` | forward (200) | forward (200) | agree |
| `150-cl-name-cl-huge-body-declared` | forward (200) | forward (-) | agree |
| `151-version-version-te-00-http-1-0` | forward (200) | reject (400) | a |
| `152-version-version-cl-00-http-1-0` | forward (200) | forward (200) | c |
| `153-version-version-te-01-http-1-1` | forward (200) | forward (200) | agree |
| `154-version-version-cl-01-http-1-1` | forward (200) | forward (200) | agree |
| `155-version-version-te-02-http-1-2` | forward (200) | reject (505) | a |
| `156-version-version-cl-02-http-1-2` | forward (200) | reject (505) | a |
| `157-version-version-te-03-http-2-0` | forward (200) | reject (505) | a |
| `158-version-version-cl-03-http-2-0` | forward (200) | reject (505) | a |
| `159-version-version-te-04-http-3-0` | forward (200) | reject (505) | a |
| `160-version-version-cl-04-http-3-0` | forward (200) | reject (505) | a |
| `161-version-version-te-05-http-1` | reject (400) | reject (505) | agree |
| `162-version-version-cl-05-http-1` | reject (400) | reject (505) | agree |
| `163-version-version-te-06-http-1-10` | reject (400) | reject (505) | agree |
| `164-version-version-cl-06-http-1-10` | reject (400) | reject (505) | agree |
| `165-version-version-te-07-http-0-9` | forward (200) | reject (505) | a |
| `166-version-version-cl-07-http-0-9` | forward (200) | reject (505) | a |
| `167-version-version-te-08-http-01-1` | reject (400) | reject (505) | agree |
| `168-version-version-cl-08-http-01-1` | reject (400) | reject (505) | agree |
| `169-version-version-te-09-http-1` | reject (400) | reject (505) | agree |
| `170-version-version-cl-09-http-1` | reject (400) | reject (505) | agree |
| `171-version-version-te-10-http-1-1x` | reject (400) | reject (505) | agree |
| `172-version-version-cl-10-http-1-1x` | reject (400) | reject (505) | agree |
| `173-version-version-te-11-http-1-1` | reject (400) | reject (400) | agree |
| `174-version-version-cl-11-http-1-1` | reject (400) | reject (400) | agree |
| `175-version-version-te-12-http-1-1` | reject (400) | reject (505) | agree |
| `176-version-version-cl-12-http-1-1` | reject (400) | reject (505) | agree |
| `177-version-version-te-13-http-1-1` | reject (400) | reject (400) | agree |
| `178-version-version-cl-13-http-1-1` | reject (400) | reject (400) | agree |
| `179-version-version-te-14-http-1` | reject (400) | reject (505) | agree |
| `180-version-version-cl-14-http-1` | reject (400) | reject (505) | agree |
| `181-version-version-te-15-http-9-9` | forward (200) | reject (505) | a |
| `182-version-version-cl-15-http-9-9` | forward (200) | reject (505) | a |
| `183-version-version-te-16-http-1-00` | reject (400) | reject (505) | agree |
| `184-version-version-cl-16-http-1-00` | reject (400) | reject (505) | agree |
| `185-version-version-te-17-http-1-0-1` | reject (400) | reject (505) | agree |
| `186-version-version-cl-17-http-1-0-1` | reject (400) | reject (505) | agree |
| `187-version-version-te-18-h` | reject (400) | reject (505) | agree |
| `188-version-version-cl-18-h` | reject (400) | reject (505) | agree |
| `189-version-version-te-19-x` | reject (400) | reject (505) | agree |
| `190-version-version-cl-19-x` | reject (400) | reject (505) | agree |
| `191-chunk-size-chunk-size-00-5` | forward (200) | forward (200) | agree |
| `192-chunk-size-chunk-size-01-05` | forward (200) | forward (200) | agree |
| `193-chunk-size-chunk-size-02-00005` | forward (200) | forward (200) | agree |
| `194-chunk-size-chunk-size-03-0005` | forward (200) | forward (200) | agree |
| `195-chunk-size-chunk-size-04-5` | forward (200) | partial (400) | c |
| `196-chunk-size-chunk-size-05-5` | reject (400) | partial (400) | b |
| `197-chunk-size-chunk-size-06-t5` | reject (400) | partial (400) | b |
| `198-chunk-size-chunk-size-07-5-t` | forward (200) | partial (400) | c |
| `199-chunk-size-chunk-size-08-5` | reject (400) | partial (400) | b |
| `200-chunk-size-chunk-size-09-5` | reject (400) | partial (400) | b |
| `201-chunk-size-chunk-size-10-0x5` | reject (400) | partial (400) | b |
| `202-chunk-size-chunk-size-11-0x5` | reject (400) | partial (400) | b |
| `203-chunk-size-chunk-size-12-5g` | reject (400) | partial (400) | b |
| `204-chunk-size-chunk-size-13-5x` | reject (400) | partial (400) | b |
| `205-chunk-size-chunk-size-14-a` | forward (200) | forward (-) | agree |
| `206-chunk-size-chunk-size-15-a` | forward (200) | forward (-) | agree |
| `207-chunk-size-chunk-size-16-a` | forward (200) | partial (400) | agree |
| `208-chunk-size-chunk-size-17-ffffffffffffffff` | reject (400) | forward (-) | b |
| `209-chunk-size-chunk-size-18-10000000000000000` | reject (400) | partial (400) | b |
| `210-chunk-size-chunk-size-19-fffffffffffffffe` | reject (400) | forward (-) | b |
| `211-chunk-size-chunk-size-20-fffffffffffffff` | reject (400) | forward (-) | b |
| `212-chunk-size-chunk-size-21-0000000000000000000005` | forward (200) | partial (400) | c |
| `213-chunk-size-chunk-size-22-x` | reject (400) | partial (400) | b |
| `214-chunk-size-chunk-size-23-ext` | reject (400) | partial (400) | b |
| `215-chunk-size-chunk-size-24-5-ext` | forward (200) | forward (200) | agree |
| `216-chunk-size-chunk-size-25-5-ext` | forward (200) | forward (200) | c |
| `217-chunk-size-chunk-size-26-5` | forward (200) | partial (400) | c |
| `218-chunk-size-chunk-size-27-5` | forward (200) | partial (400) | c |
| `219-chunk-size-chunk-size-28-5-a-b-c` | forward (200) | forward (200) | agree |
| `220-chunk-size-chunk-size-29-5-a-b-x00` | forward (200) | partial (400) | c |
| `221-chunk-size-chunk-size-30-5-a-x-r-ny` | reject (400) | partial (400) | b |
| `222-chunk-size-chunk-size-31-5-x0b` | reject (400) | partial (400) | b |
| `223-chunk-body-chunk-bare-lf-after-size` | reject (400) | partial (400) | b |
| `224-chunk-body-chunk-bare-cr-after-size` | reject (400) | partial (400) | b |
| `225-chunk-body-chunk-bare-lf-after-data` | reject (400) | partial (400) | b |
| `226-chunk-body-chunk-bare-lf-final` | reject (400) | partial (400) | b |
| `227-chunk-body-chunk-data-longer-than-size` | reject (400) | partial (400) | b |
| `228-chunk-body-chunk-data-shorter-than-size` | reject (400) | partial (400) | b |
| `229-chunk-body-chunk-no-crlf-after-data` | reject (400) | partial (400) | b |
| `230-chunk-body-chunk-data-no-crlf-then-smuggled` | reject (400) | partial (400) | b |
| `231-chunk-body-chunk-size-with-space-before-semicolon` | forward (200) | forward (200) | c |
| `232-chunk-body-chunk-size-ext-quoted-crlf` | reject (400) | partial (400) | b |
| `233-chunk-body-chunk-size-ext-4096` | forward (200) | forward (200) | agree |
| `234-chunk-body-chunk-size-ext-4100` | forward (200) | partial (400) | c |
| `235-chunk-body-chunk-size-ext-bare-cr` | reject (400) | partial (400) | b |
| `236-chunk-body-chunk-size-ext-many-semicolons` | forward (200) | forward (200) | agree |
| `237-chunk-body-chunk-many-small-chunks` | forward (200) | forward (200) | agree |
| `238-chunk-body-chunk-zero-chunk-ext` | forward (200) | forward (200) | agree |
| `239-chunk-body-chunk-zero-chunk-trailing-space` | forward (200) | partial (400) | c |
| `240-chunk-body-chunk-zero-chunk-no-final-crlf` | forward (200) | forward (-) | c |
| `241-chunk-body-chunk-eof-in-chunk-data` | forward (200) | forward (-) | agree |
| `242-chunk-body-chunk-eof-after-size` | forward (200) | forward (-) | agree |
| `243-chunk-body-chunk-chunk-then-zero-then-pipelined` | forward (200,200) | forward (200,200) | agree |
| `244-chunk-body-chunk-zero-then-pipelined` | forward (200,200) | forward (200,200) | agree |
| `245-chunk-body-chunk-chunk-with-huge-size-claim` | forward (200) | forward (-) | agree |
| `246-chunk-body-chunk-zero-size-data-after` | partial (200,400) | forward (200) | agree |
| `247-chunk-trailer-chunk-trailer-x` | forward (200) | forward (200) | agree |
| `248-chunk-trailer-chunk-trailer-cl` | forward (200) | forward (200) | agree |
| `249-chunk-trailer-chunk-trailer-te` | forward (200) | forward (200) | agree |
| `250-chunk-trailer-chunk-trailer-host` | forward (200) | forward (200) | agree |
| `251-chunk-trailer-chunk-trailer-obs-fold` | forward (200) | partial (400) | c |
| `252-chunk-trailer-chunk-trailer-bare-lf` | forward (200) | partial (400) | c |
| `253-chunk-trailer-chunk-trailer-no-colon` | reject (400) | partial (400) | b |
| `254-chunk-trailer-chunk-trailer-empty-name` | reject (400) | partial (400) | b |
| `255-chunk-trailer-chunk-trailer-extra-crlf` | partial (200,400) | forward (200) | agree |
| `256-chunk-trailer-chunk-trailer-declared` | forward (200) | forward (200) | agree |
| `257-chunk-trailer-chunk-trailer-then-smuggled` | forward (200,200) | forward (200,200) | agree |
| `258-chunk-trailer-chunk-trailer-with-ws-before-colon` | reject (400) | partial (400) | b |
| `259-line-ending-bare-lf-request-line` | forward (200) | reject (400) | a |
| `260-line-ending-bare-lf-after-host` | forward (200) | reject (400) | a |
| `261-line-ending-bare-lf-after-cl` | forward (200) | reject (400) | a |
| `262-line-ending-bare-lf-end-of-head` | forward (200) | reject (400) | a |
| `263-line-ending-lf-only-everywhere` | forward (200) | reject (400) | a |
| `264-line-ending-bare-cr-in-value` | reject (400) | reject (400) | agree |
| `265-line-ending-bare-cr-as-line-end` | reject (400) | reject (400) | agree |
| `266-line-ending-bare-cr-before-headers` | reject (400) | reject (400) | agree |
| `267-line-ending-leading-crlf` | forward (200) | forward (200) | agree |
| `268-line-ending-two-leading-crlf` | forward (200) | reject (400) | a |
| `269-line-ending-leading-lf` | forward (200) | reject (400) | a |
| `270-line-ending-leading-space-method` | reject (400) | reject (400) | agree |
| `271-line-ending-double-space-after-method` | forward (200) | reject (400) | a |
| `272-line-ending-tab-separators` | forward (200) | reject (400) | a |
| `273-line-ending-trailing-space-after-version` | reject (400) | reject (400) | agree |
| `274-line-ending-obs-fold-host-next-line` | forward (200) | reject (400) | a |
| `275-line-ending-obs-fold-tab-value` | forward (200) | reject (400) | a |
| `276-line-ending-obs-fold-sp-first-line` | reject (400) | reject (400) | agree |
| `277-line-ending-obs-fold-continuation-of-te` | reject (400) | reject (400) | agree |
| `278-line-ending-header-without-colon` | reject (400) | reject (400) | agree |
| `279-line-ending-header-empty-name` | reject (400) | reject (400) | agree |
| `280-line-ending-header-ws-before-colon-host` | reject (400) | reject (400) | agree |
| `281-line-ending-header-tab-before-colon-host` | reject (400) | reject (400) | agree |
| `282-line-ending-header-nul-in-name` | reject (400) | reject (400) | agree |
| `283-line-ending-empty-line-in-head-then-headers` | partial (200,400) | partial (200,400) | agree |
| `284-line-ending-request-line-no-version` | reject (400) | reject (400) | agree |
| `285-line-ending-request-line-extra-token` | reject (400) | reject (400) | agree |
| `286-line-ending-request-line-empty-method` | reject (400) | reject (400) | agree |
| `287-line-ending-headers-only-no-request-line` | reject (400) | reject (400) | agree |
| `288-line-ending-nul-in-request-line` | reject (400) | reject (400) | agree |
| `289-line-ending-no-space-method-target` | reject (400) | reject (400) | agree |
| `290-line-ending-no-space-target-version` | reject (400) | reject (400) | agree |
| `291-line-ending-no-space-at-all` | reject (400) | reject (400) | agree |
| `292-line-ending-cr-only-line-endings-with-body` | reject (400) | no-response (-) | agree |
| `293-line-ending-bare-lf-chunk-with-obs-fold` | forward (200) | reject (400) | a |
| `294-header-name-header-name-00-x-under` | partial (200,400) | forward (200) | agree |
| `295-header-name-header-name-01-x-space` | reject (400) | reject (400) | agree |
| `296-header-name-header-name-02-x-x7f` | reject (400) | reject (400) | agree |
| `297-header-name-header-name-03-x-x80` | reject (400) | reject (400) | agree |
| `298-header-name-header-name-04-content-length-x00` | reject (400) | reject (400) | agree |
| `299-header-name-header-name-05-content-length-x7f` | reject (400) | reject (400) | agree |
| `300-header-name-header-name-06-content-length-x` | reject (400) | reject (400) | agree |
| `301-header-name-header-name-07-content-length` | reject (400) | reject (400) | agree |
| `302-header-name-header-name-08-content-length` | reject (400) | reject (400) | agree |
| `303-header-name-header-name-09-content-length` | reject (400) | reject (400) | agree |
| `304-header-name-header-name-10-ontent-length` | reject (400) | reject (400) | agree |
| `305-header-name-header-name-11-ontent-length` | reject (400) | reject (400) | agree |
| `306-header-name-header-name-12-transfer-encoding-x0b` | reject (400) | reject (400) | agree |
| `307-header-name-header-name-13-transfer-encoding-x00` | reject (400) | reject (400) | agree |
| `308-header-name-header-name-14-t-e` | partial (200,400) | forward (200) | agree |
| `309-header-name-header-name-15-x00x` | reject (400) | reject (400) | agree |
| `310-header-name-header-name-16-x-x00` | reject (400) | reject (400) | agree |
| `311-header-name-header-name-17-x-1` | reject (400) | reject (400) | agree |
| `312-header-name-header-name-18-x` | reject (400) | reject (400) | agree |
| `313-header-name-header-name-19-x` | reject (400) | reject (400) | agree |
| `314-header-name-header-name-20-x` | reject (400) | reject (400) | agree |
| `315-header-name-header-name-21-x` | reject (400) | reject (400) | agree |
| `316-header-name-header-name-22-content-length-x0c` | reject (400) | reject (400) | agree |
| `317-header-name-header-name-23-content-length-t` | reject (400) | reject (400) | agree |
| `318-header-value-00-val-del-in-host` | reject (400) | reject (400) | agree |
| `319-header-value-01-val-0x80-in-host` | reject (400) | reject (400) | agree |
| `320-header-value-02-val-nul-in-host` | reject (400) | reject (400) | agree |
| `321-header-value-03-val-nul-user-agent` | reject (400) | reject (400) | agree |
| `322-header-value-04-val-vt` | forward (200) | reject (400) | a |
| `323-header-value-05-val-us` | forward (200) | reject (400) | a |
| `324-header-value-06-val-del` | forward (200) | reject (400) | a |
| `325-header-value-07-val-ff` | forward (200) | forward (200) | agree |
| `326-header-value-08-val-empty` | forward (200) | forward (200) | agree |
| `327-header-value-09-val-spaces` | forward (200) | forward (200) | agree |
| `328-header-value-10-val-internal-space` | forward (200) | forward (200) | agree |
| `329-header-value-11-val-cr-only` | reject (400) | reject (400) | agree |
| `330-header-value-12-val-long-16000` | reject (431) | reject (431) | agree |
| `331-header-value-13-val-head-injection` | forward (200,200) | forward (200,200) | agree |
| `332-header-value-14-val-nul-in-cl` | reject (400) | reject (400) | agree |
| `333-host-host-00-no-host` | forward (200) | reject (400) | a |
| `334-host-host-01-host-empty` | forward (200) | reject (404) | a |
| `335-host-host-02-host-empty-sp` | forward (200) | reject (404) | a |
| `336-host-host-03-host-dup-same` | forward (200) | reject (400) | a |
| `337-host-host-04-host-dup-diff` | reject (400) | reject (400) | agree |
| `338-host-host-05-host-port-80` | forward (200) | forward (200) | agree |
| `339-host-host-06-host-empty-port` | forward (200) | reject (400) | a |
| `340-host-host-07-host-port-0` | forward (200) | forward (200) | agree |
| `341-host-host-08-host-port-65535` | forward (200) | forward (200) | agree |
| `342-host-host-09-host-port-65536` | forward (200) | reject (400) | a |
| `343-host-host-10-host-port-99999` | forward (200) | reject (400) | a |
| `344-host-host-11-host-port-abc` | forward (200) | reject (400) | a |
| `345-host-host-12-host-port-neg` | forward (200) | reject (400) | a |
| `346-host-host-13-host-userinfo` | reject (400) | reject (400) | agree |
| `347-host-host-14-host-userinfo-pw` | reject (400) | reject (400) | agree |
| `348-host-host-15-host-at-evil` | reject (400) | reject (400) | agree |
| `349-host-host-16-host-hash` | reject (400) | reject (400) | agree |
| `350-host-host-17-host-slash` | reject (400) | reject (400) | agree |
| `351-host-host-18-host-question` | reject (400) | reject (400) | agree |
| `352-host-host-19-host-backslash` | reject (400) | reject (400) | agree |
| `353-host-host-20-host-tab-trailing` | forward (200) | forward (200) | agree |
| `354-host-host-21-host-sp-trailing` | forward (200) | forward (200) | agree |
| `355-host-host-22-host-pct-encoded` | forward (200) | reject (400) | a |
| `356-host-host-23-host-pct-first` | forward (200) | reject (400) | a |
| `357-host-host-24-host-upper` | forward (200) | forward (200) | agree |
| `358-host-host-25-host-trailing-dot` | forward (200) | forward (200) | agree |
| `359-host-host-26-host-ipv6` | forward (200) | reject (404) | a |
| `360-host-host-27-host-ipv6-port` | forward (200) | reject (404) | a |
| `361-host-host-28-host-ipv6-unclosed` | reject (400) | reject (400) | agree |
| `362-host-host-29-host-bracket-name` | forward (200) | reject (400) | a |
| `363-host-host-30-host-ipv4-mapped` | forward (200) | reject (404) | a |
| `364-host-host-31-host-comma` | reject (400) | reject (400) | agree |
| `365-host-host-32-host-space-list` | reject (400) | reject (400) | agree |
| `366-host-host-33-host-ipv4` | forward (200) | reject (404) | a |
| `367-host-host-34-host-ipv4-hex` | forward (200) | reject (404) | a |
| `368-host-host-35-host-ipv4-int` | forward (200) | reject (404) | a |
| `369-host-host-36-host-nul` | reject (400) | reject (400) | agree |
| `370-host-host-37-host-del` | reject (400) | reject (400) | agree |
| `371-host-host-38-host-utf8` | reject (400) | reject (400) | agree |
| `372-host-host-39-host-double-dot` | forward (200) | reject (404) | a |
| `373-host-host-40-host-leading-dash` | forward (200) | reject (404) | a |
| `374-host-host-41-host-underscore` | forward (200) | reject (404) | a |
| `375-host-host-42-host-double-port` | forward (200) | reject (400) | a |
| `376-host-host-43-host-no-space` | forward (200) | forward (200) | agree |
| `377-host-host-44-host-lowercase-name-dup` | reject (400) | reject (400) | agree |
| `378-host-host-obs-fold` | reject (400) | reject (400) | agree |
| `379-absolute-form-abs-00-abs-match` | forward (200) | forward (200) | agree |
| `380-absolute-form-abs-01-abs-evil-host-header-t` | reject (400) | reject (404) | agree |
| `381-absolute-form-abs-02-abs-t-host-header-evil` | reject (400) | forward (200) | b |
| `382-absolute-form-abs-03-abs-no-host-header` | forward (200) | reject (400) | a |
| `383-absolute-form-abs-04-abs-userinfo` | forward (200) | reject (400) | a |
| `384-absolute-form-abs-05-abs-userinfo-evil` | reject (400) | reject (400) | agree |
| `385-absolute-form-abs-06-abs-port-80` | forward (200) | forward (200) | c |
| `386-absolute-form-abs-07-abs-port-vs-host-port` | reject (400) | forward (200) | b |
| `387-absolute-form-abs-08-abs-https` | forward (200) | forward (200) | agree |
| `388-absolute-form-abs-09-abs-ipv6` | reject (400) | reject (404) | agree |
| `389-absolute-form-abs-10-abs-empty-authority` | reject (400) | reject (400) | agree |
| `390-absolute-form-abs-11-network-path` | forward (200) | forward (200) | agree |
| `391-absolute-form-abs-12-abs-no-path` | forward (200) | forward (200) | agree |
| `392-absolute-form-abs-13-abs-fragment` | reject (400) | reject (400) | agree |
| `393-absolute-form-abs-14-abs-tab-in-authority` | reject (400) | reject (400) | agree |
| `394-absolute-form-abs-15-abs-space-in-path` | reject (400) | reject (400) | agree |
| `395-target-target-00-x` | reject (400) | reject (400) | agree |
| `396-target-target-01-x` | forward (200) | forward (200) | agree |
| `397-target-target-02-a` | forward (200) | forward (200) | agree |
| `398-target-target-03-a-frag` | reject (400) | reject (400) | agree |
| `399-target-target-04-a-png` | reject (400) | reject (400) | agree |
| `400-target-target-05-index-html-png` | reject (400) | reject (400) | agree |
| `401-target-target-06-a-b-c` | reject (400) | reject (400) | agree |
| `402-target-target-07-a-b` | reject (400) | reject (400) | agree |
| `403-target-target-08-a-x01b` | reject (400) | reject (400) | agree |
| `404-target-target-09-a-x7fb` | reject (400) | reject (400) | agree |
| `405-target-target-10-a-x00b` | reject (400) | reject (400) | agree |
| `406-target-target-11-a-tb` | reject (400) | reject (400) | agree |
| `407-target-target-12-a-x0bb` | reject (400) | reject (400) | agree |
| `408-target-target-13-a-b` | reject (400) | reject (400) | agree |
| `409-target-target-14-2e-2e-b` | forward (200) | reject (400) | a |
| `410-target-target-15-2e-2e-b` | forward (200) | reject (400) | a |
| `411-target-target-16-2fb` | forward (200) | reject (400) | a |
| `412-target-target-17-5cb` | forward (200) | reject (400) | a |
| `413-target-target-18-a-b` | forward (200) | reject (400) | a |
| `414-target-target-19-a-b` | forward (200) | reject (400) | a |
| `415-target-target-20-a-b` | forward (200) | forward (200) | agree |
| `416-target-target-21-x` | forward (200) | reject (400) | a |
| `417-target-target-22-a` | forward (200) | reject (400) | a |
| `418-target-target-23-x` | forward (200) | reject (400) | a |
| `419-target-target-24-x` | forward (200) | reject (400) | a |
| `420-target-target-25-a-x-b` | forward (200) | reject (400) | a |
| `421-target-target-26-2e-2e-2fb` | forward (200) | reject (400) | a |
| `422-target-target-27-252e-252e-b` | forward (200) | forward (200) | agree |
| `423-target-target-28-c0-ae-c0-ae-b` | forward (200) | forward (200) | agree |
| `424-target-target-29-b` | forward (200) | reject (400) | a |
| `425-target-target-30-a-b` | forward (200) | reject (400) | a |
| `426-target-target-31-a-5cb` | forward (200) | reject (400) | a |
| `427-target-target-32-a-2fb` | forward (200) | reject (400) | a |
| `428-target-target-33-a-00b` | forward (200) | reject (400) | a |
| `429-target-target-34-a-0d-0ab` | forward (200) | forward (200) | agree |
| `430-target-target-35-a-0d-0ahost-20x` | forward (200) | forward (200) | agree |
| `431-target-target-36-x-0d-0a` | forward (200) | forward (200) | agree |
| `432-target-target-37-a-x7f` | reject (400) | reject (400) | agree |
| `433-target-target-38-x` | forward (200) | forward (200) | agree |
| `434-target-target-39-x` | forward (200) | forward (200) | agree |
| `435-target-target-40-x` | forward (200) | forward (200) | agree |
| `436-target-target-41-x` | reject (400) | reject (400) | agree |
| `437-target-target-42-a-b` | reject (400) | reject (400) | agree |
| `438-target-target-43-t-test` | reject (400) | reject (400) | agree |
| `439-target-target-44-x-1` | reject (400) | reject (400) | agree |
| `440-target-target-45-x` | forward (200) | forward (200) | agree |
| `441-target-target-46-zz` | forward (200) | forward (200) | agree |
| `442-target-target-47-2` | forward (200) | forward (200) | agree |
| `443-target-target-48-a` | forward (200) | forward (200) | agree |
| `444-target-target-49-x` | reject (400) | reject (400) | agree |
| `445-target-target-50-a-b` | forward (200) | forward (200) | agree |
| `446-target-target-51-a-b` | forward (200) | forward (200) | agree |
| `447-target-target-52-a-b` | forward (200) | forward (200) | agree |
| `448-target-target-53-a-b` | forward (200) | forward (200) | agree |
| `449-target-target-54-a-b` | forward (200) | forward (200) | agree |
| `450-target-target-55-a-b` | forward (200) | forward (200) | agree |
| `451-target-target-56-a-b` | forward (200) | forward (200) | agree |
| `452-target-target-57-u002e-u002e` | forward (200) | forward (200) | agree |
| `453-target-target-58-a-b` | forward (200) | forward (200) | agree |
| `454-target-target-59-git-config` | forward (200) | forward (200) | agree |
| `455-target-target-60-x` | forward (200) | forward (200) | agree |
| `456-target-target-61-http-t-test` | reject (400) | reject (400) | agree |
| `457-target-target-62-aaaaaaaaaaaaaaaaaaaaaaaaaaaa` | forward (200) | forward (200) | agree |
| `458-target-target-63-aaaaaaaaaaaaaaaaaaaaaaaaaaaa` | reject (414) | reject (431) | agree |
| `459-target-target-64-aaaaaaaaaaaaaaaaaaaaaaaaaaaa` | reject (414) | reject (431) | agree |
| `460-target-connect-00` | forward (200) | reject (501) | a |
| `461-target-connect-01` | reject (400) | reject (400) | agree |
| `462-target-connect-02` | reject (400) | reject (400) | agree |
| `463-target-connect-03` | reject (400) | reject (400) | agree |
| `464-target-connect-04` | reject (400) | reject (501) | agree |
| `465-target-connect-05` | reject (400) | reject (400) | agree |
| `466-target-connect-then-pipelined` | forward (200) | reject (501) | a |
| `467-method-method-00-get` | forward (200) | forward (200) | agree |
| `468-method-method-01-get` | forward (200) | forward (200) | agree |
| `469-method-method-02-post` | forward (200) | forward (200) | c |
| `470-method-method-03-foo` | forward (200) | forward (200) | agree |
| `471-method-method-04-g3t` | forward (200) | forward (200) | agree |
| `472-method-method-05-get-x00` | reject (400) | reject (400) | agree |
| `473-method-method-06-ge-t` | reject (400) | reject (400) | agree |
| `474-method-method-07-get` | reject (400) | reject (400) | agree |
| `475-method-method-08-put` | forward (200) | forward (200) | agree |
| `476-method-method-09-put` | forward (200) | forward (200) | agree |
| `477-method-method-10-patch` | forward (200) | forward (200) | agree |
| `478-method-method-11-m-search` | forward (200) | forward (200) | agree |
| `479-method-method-12-brew` | forward (200) | forward (200) | agree |
| `480-method-method-13-get` | forward (200) | forward (200) | agree |
| `481-method-method-14-get-t` | forward (200) | reject (400) | a |
| `482-method-method-15-aaaaaaaaaaaaaaaaaaaaaaa` | forward (200) | forward (200) | agree |
| `483-method-method-16-x00get` | reject (400) | reject (400) | agree |
| `484-method-method-17-bogus-method-with-dash` | forward (200) | forward (200) | agree |
| `485-method-method-empty` | reject (400) | reject (400) | agree |
| `486-method-method-trace-cl-body` | forward (200) | forward (200) | agree |
| `487-method-method-options-cl-body` | forward (200) | forward (200) | agree |
| `488-method-method-head-cl-body` | forward (200) | forward (200) | agree |
| `489-method-method-delete-te` | forward (200) | forward (200) | agree |
| `490-method-method-post-no-framing` | forward (200,200) | forward (200,200) | agree |
| `491-method-method-connect-te` | forward (200) | reject (501) | a |
| `492-method-method-h2-preface` | no-response (-) | reject (400) | agree |
| `493-method-method-pri-http11` | reject (400) | reject (400) | agree |
| `494-method-method-pri-no-version` | reject (400) | reject (400) | agree |
| `495-expect-expect-100-no-body` | forward (200) | forward (200) | agree |
| `496-expect-expect-100-cl-body` | forward (200) | forward (200) | agree |
| `497-expect-expect-100-cl-no-body` | forward (200) | forward (200) | agree |
| `498-expect-expect-bogus` | forward (200) | forward (200) | agree |
| `499-expect-expect-te` | forward (200) | forward (200) | c |
| `500-expect-expect-dup` | forward (200) | forward (200) | agree |
| `501-expect-expect-then-pipelined` | forward (200) | forward (200) | agree |
| `502-expect-expect-list-with-cl` | forward (200) | forward (200) | agree |
| `503-connection-conn-content-length` | forward (200) | forward (200) | agree |
| `504-connection-conn-transfer-encoding` | forward (200) | forward (200) | agree |
| `505-connection-conn-host` | forward (200) | forward (200) | agree |
| `506-connection-conn-x-foo` | forward (200) | forward (200) | agree |
| `507-connection-conn-close-te` | forward (200) | forward (200) | agree |
| `508-connection-conn-keepalive-cl` | forward (200) | forward (200) | agree |
| `509-connection-conn-te-token` | forward (200) | forward (200) | agree |
| `510-connection-conn-empty-tokens` | forward (200) | forward (200) | agree |
| `511-connection-conn-quoted-close` | forward (200) | forward (200) | agree |
| `512-connection-conn-upgrade-no-upgrade` | forward (200) | forward (200) | agree |
| `513-connection-conn-upgrade-h2c` | forward (200) | forward (200) | agree |
| `514-connection-conn-close-pipelined` | forward (200) | forward (200) | agree |
| `515-connection-conn-proxy-authorization` | forward (200) | forward (200) | agree |
| `516-connection-conn-x-forwarded-for` | forward (200) | forward (200) | agree |
| `517-connection-conn-authorization` | forward (200) | forward (200) | agree |
| `518-connection-conn-close-nospace` | forward (200) | forward (200) | agree |
| `519-connection-conn-dup-headers` | forward (200) | forward (200) | agree |
| `520-connection-conn-te-lowercase` | forward (200) | forward (200) | agree |
| `521-upgrade-upgrade-h2c-no-connection` | forward (200) | forward (200) | agree |
| `522-upgrade-upgrade-h2c-settings` | forward (200) | forward (200) | agree |
| `523-upgrade-upgrade-ws-body` | reject (400) | forward (200) | b |
| `524-upgrade-upgrade-ws-pipelined` | reject (400) | forward (200,200) | b |
| `525-upgrade-upgrade-weird-token` | forward (200) | forward (200) | agree |
| `526-upgrade-upgrade-list` | reject (400) | forward (200) | b |
| `527-upgrade-upgrade-empty` | forward (200) | forward (200) | agree |
| `528-upgrade-upgrade-h2c-post-cl` | forward (200) | forward (200) | agree |
| `529-pipeline-pl-cl5-then-smuggled` | forward (200,200) | forward (200,200) | agree |
| `530-pipeline-pl-cl-covers-smuggled` | forward (200) | forward (200) | agree |
| `531-pipeline-pl-cl5-body-longer` | forward (200,200) | forward (200,200) | agree |
| `532-pipeline-pl-cl0-then-smuggled` | forward (200,200) | forward (200,200) | agree |
| `533-pipeline-pl-cl4-body-hello` | forward (200,200) | forward (200,200) | agree |
| `534-pipeline-pl-te-zero-then-smuggled` | forward (200,200) | forward (200,200) | agree |
| `535-pipeline-pl-te-valid-then-smuggled` | forward (200) | forward (200,200) | c |
| `536-pipeline-pl-te-chunk-holds-smuggled` | forward (200) | forward (200) | agree |
| `537-pipeline-pl-get-cl5-body` | forward (200) | forward (200) | agree |
| `538-pipeline-pl-get-cl-covers-smuggled` | forward (200) | forward (200) | agree |
| `539-pipeline-pl-cl-and-te-second` | forward (200) | partial (200,400) | agree |
| `540-pipeline-pl-cl0-then-get-cl3` | forward (200) | forward (200,200) | c |
| `541-pipeline-pl-close-then-second` | forward (200) | forward (200) | agree |
| `542-pipeline-pl-after-100-continue` | forward (200) | forward (200) | agree |
| `543-pipeline-pl-second-obs-fold` | partial (200,400) | partial (200,400) | agree |
| `544-pipeline-pl-second-bare-lf` | forward (200,200) | partial (200,400) | c |
| `545-pipeline-pl-second-te-cl` | forward (200) | partial (200,400) | agree |
| `546-pipeline-pl-second-bad-version` | forward (200,200) | partial (200,505) | c |
| `547-pipeline-pl-three-last-truncated` | partial (200,200,400) | forward (200,200) | agree |
| `548-pipeline-pl-cl-undercount-second` | partial (200,400) | partial (200,400) | agree |
| `549-pipeline-pl-ten-cl-five-body` | forward (200) | forward (-) | agree |
| `550-pipeline-pl-expect-body-hello` | forward (200,200) | forward (200) | c |
| `551-pipeline-pl-chunk-lying-then-get` | reject (400) | partial (400) | b |
| `552-pipeline-pl-head-body-hidden` | forward (200) | forward (200) | agree |
| `553-pipeline-pl-te-dup-hidden` | reject (400) | reject (400) | agree |
| `554-head-size-head-16383` | reject (431) | reject (431) | agree |
| `555-head-size-head-16384` | reject (431) | reject (431) | agree |
| `556-head-size-head-16385` | reject (431) | reject (431) | agree |
| `557-head-size-head-16390` | reject (431) | reject (431) | agree |
| `558-head-size-head-20000` | reject (431) | reject (431) | agree |
| `559-head-size-head-65536` | reject (431) | reject (431) | agree |
| `560-head-size-head-300-headers` | reject (400) | reject (431) | agree |
| `561-head-size-head-1000-headers` | reject (400) | reject (431) | agree |
| `562-head-size-name-len-255-hides-cl` | partial (200,400) | forward (200) | agree |
| `563-head-size-name-len-256-hides-cl` | reject (400) | forward (200) | b |
| `564-head-size-name-len-270-hides-cl` | reject (400) | reject (431) | agree |
| `565-head-size-name-len-300-hides-cl` | reject (400) | reject (431) | agree |
| `566-head-size-value-9000` | forward (200) | reject (431) | a |
| `567-head-size-line-16384` | reject (414) | reject (431) | agree |
| `568-head-size-cl-past-limit` | reject (431) | reject (431) | agree |
| `569-garbage-empty` | reject (400) | no-response (-) | agree |
| `570-garbage-crlf-only` | reject (400) | no-response (-) | agree |
| `571-garbage-method-only` | reject (400) | no-response (-) | agree |
| `572-garbage-request-line-no-crlf-eof` | reject (400) | no-response (-) | agree |
| `573-garbage-request-line-eof` | reject (400) | no-response (-) | agree |
| `574-garbage-head-eof-no-blank` | reject (400) | no-response (-) | agree |
| `575-garbage-cl-eof-mid-body` | forward (200) | forward (-) | agree |
| `576-garbage-te-eof-mid-chunk` | forward (200) | forward (-) | agree |
| `577-garbage-te-eof-in-size` | forward (200) | forward (-) | agree |
| `578-garbage-tls-clienthello` | reject (400) | no-response (-) | agree |
| `579-garbage-binary-garbage` | reject (400) | reject (400) | agree |
| `580-garbage-high-bytes-method` | reject (400) | reject (400) | agree |
| `581-garbage-valid-then-nul` | partial (200,400) | forward (200) | agree |
| `582-garbage-valid-then-g` | partial (200,400) | forward (200) | agree |
| `583-garbage-valid-then-partial-second` | partial (200,400) | forward (200) | agree |
| `584-garbage-valid-then-extra-crlf` | partial (200,400) | forward (200) | agree |
| `585-garbage-valid-then-16k-crlf` | partial (200,414) | partial (200,400) | agree |
| `586-garbage-100-crlf-then-get` | forward (200) | reject (400) | a |
| `587-garbage-tls-hello-then-get` | reject (400) | reject (400) | agree |
| `588-garbage-only-spaces` | reject (400) | reject (400) | agree |
| `589-misc-dup-host-lowercase` | reject (400) | reject (400) | agree |
| `590-misc-dup-authorization` | forward (200) | forward (200) | agree |
| `591-misc-client-x-forwarded` | forward (200) | forward (200) | agree |
| `592-misc-client-via` | forward (200) | forward (200) | agree |
| `593-misc-proxy-connection` | forward (200) | forward (200) | agree |
| `594-misc-te-trailers-no-chunked` | forward (200) | forward (200) | agree |
| `595-misc-trailer-declared-no-chunked` | forward (200) | forward (200) | agree |
| `596-misc-keep-alive-header` | forward (200) | forward (200) | agree |
| `597-misc-content-encoding-body` | forward (200) | forward (200) | agree |
| `598-misc-cl0-te-identity` | reject (400) | reject (400) | agree |
| `599-misc-forwarded-header-client` | forward (200) | forward (200) | agree |
| `600-misc-x-real-ip-client` | forward (200) | forward (200) | agree |
| `601-misc-content-type-body` | forward (200) | forward (200) | agree |
| `602-path-path-dotdot-after-query` | forward (200) | forward (200) | agree |
| `603-path-path-dotdot-fragment-trick` | reject (400) | reject (400) | agree |
| `604-path-path-double-encoded-slash` | forward (200) | forward (200) | agree |
| `605-path-path-semicolon-segment` | forward (200) | forward (200) | agree |

