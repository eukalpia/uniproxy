# Сравнение прокси: haproxy, uniproxy, 2026-11-25, Mac

Запр./с: медиана по повторам, в скобках min–max. p99: медиана, в скобках min–max.
«не реализовано» — функция ещё не есть в прокси; «—» — сценарий не запускался.

| Сценарий | haproxy: запр./с | haproxy: p99 | uniproxy: запр./с | uniproxy: p99 |
|---|---:|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 356 483 (356 483–356 483) | 2.35 мс (2.35–2.35) | 510 253 (510 253–510 253) | 3.09 мс (3.09–3.09) |
| 500 сайтов, HTTP/1.1 | 328 959 (328 959–328 959) | 3.42 мс (3.42–3.42) | 500 869 (500 869–500 869) | 3.31 мс (3.31–3.31) |
| 1 сайт, HTTP/2 (h2c) | 349 450 (349 450–349 450) | — | 444 958 (444 958–444 958) | — |
| 500 сайтов, HTTP/2 (h2c) | 288 843 (288 843–288 843) | — | 383 588 (383 588–383 588) | — |
| 500 сайтов, файл 64 КБ | 106 753 (106 753–106 753) | 4.83 мс (4.83–4.83) | 130 236 (130 236–130 236) | 5.76 мс (5.76–5.76) |
| 500 сайтов, HTTP/1.1, с журналом | 129 473 (129 473–129 473) | 4.48 мс (4.48–4.48) | 432 663 (432 663–432 663) | 11.06 мс (11.06–11.06) |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | 559 482 (559 482–559 482) | 4.07 мс (4.07–4.07) | 559 385 (559 385–559 385) | 3.78 мс (3.78–3.78) |
| Память, 500 сайтов, Pss всех процессов | 82.4 МиБ (82.4–82.4) |  | 85.7 МиБ (85.7–85.7) |  |

## Проверки

Все ячейки с результатами во всех прогонах: ответы есть, non-2xx = 0, ошибок сокетов = 0.


---

# Стенд: haproxy, 2026-11-25, Mac

## Параметры

- повторов прогона: 1
- длительность одного прогона, с (после прогрева 5 с): 15
- соединений (wrk -c / oha -c): 256
- потоков клиента (-t): 4
- cpuset: клиент 0-3 / прокси 4-9 (6 потоков) / бэкенд 10-13
- CPU хоста / Docker VM: macOS 14 CPU; Docker VM 14 CPU, 12599529472 байт
- клиент: wrk debian/4.1.0-3+b2 [epoll] Copyright (C) 2012 Will Glozer; oha 1.17.0
- прокси: HAProxy version 3.2.27-24d5d8c 2026/11/18 - https://haproxy.org/
- бэкенд: nginx version: nginx/1.30.8
- режим: нет (трафик через прокси)

## Результаты

| Сценарий | haproxy: запр./с, медиана (min–max) | p99 мс, медиана (min–max) | ошибки (сумма) |
|---|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 356 483 (356 483–356 483) | 2.35 мс (2.35–2.35) | 0 |
| 500 сайтов, HTTP/1.1 | 328 959 (328 959–328 959) | 3.42 мс (3.42–3.42) | 0 |
| 1 сайт, HTTP/2 (h2c) | 349 450 (349 450–349 450) | — | 0 (не завершено к концу прогона: 1837) |
| 500 сайтов, HTTP/2 (h2c) | 288 843 (288 843–288 843) | — | 0 (не завершено к концу прогона: 2013) |
| 500 сайтов, файл 64 КБ | 106 753 (106 753–106 753) | 4.83 мс (4.83–4.83) | 0 |
| 500 сайтов, HTTP/1.1, с журналом | 129 473 (129 473–129 473) | 4.48 мс (4.48–4.48) | 0 |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | 559 482 (559 482–559 482) | 4.07 мс (4.07–4.07) | 0 |
| Память, 500 сайтов, Pss всех процессов | 82.4 МиБ (82.4–82.4) | | |

docker stats после прогона 500 сайтов (MEM включает page cache): 79.37MiB / 11.73GiB.

## Проверки

Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.

## Загрузка и CPU

### run1: loadavg хоста до прогона: 12:33  up 27 days,  1:41, 1 user, load averages: 6.58 5.34 4.60

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 242.11% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 300.76% MEM 15.75MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 600.69% MEM 29.93MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 250.74% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 257.77% MEM 10.73MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 588.42% MEM 37.41MiB / 11.73GiB
  ```
- 1 сайт, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 263.44% MEM 113.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 343.94% MEM 758.4MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 604.90% MEM 73.04MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 280.54% MEM 115.6MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 334.57% MEM 504.6MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 593.70% MEM 74.73MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 230.05% MEM 115.6MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 327.80% MEM 14.72MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 605.57% MEM 77.97MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 150.50% MEM 115.2MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 144.40% MEM 21.85MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 515.07% MEM 40.95MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 295.87% MEM 114.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 381.41% MEM 7.051MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 590.44% MEM 26.95MiB / 11.73GiB
  ```

## Сырой вывод инструментов

<details><summary>1 сайт, HTTP/1.1, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   713.12us  366.01us  11.10ms   92.33%
    Req/Sec    89.73k     7.87k  127.73k    80.10%
  Latency Distribution
     50%  654.00us
     75%  764.00us
     90%    0.92ms
     99%    2.35ms
  5383108 requests in 15.10s, 703.32MB read
Requests/sec: 356482.84
Transfer/sec:     46.58MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   806.08us  546.69us  17.34ms   92.44%
    Req/Sec    82.69k     7.91k   98.95k    75.17%
  Latency Distribution
     50%  696.00us
     75%    0.86ms
     90%    1.14ms
     99%    3.42ms
  4935589 requests in 15.00s, 644.85MB read
Requests/sec: 328959.31
Transfer/sec:     42.98MB
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run1</summary>

```
Summary:
  Success rate:	100.00%
  Total:	15015.7053 ms
  Slowest:	41.2707 ms
  Fastest:	0.3780 ms
  Average:	7.3172 ms
  Requests/sec:	349449.7181

  Total data:	65.03 MiB
  Size/request:	13 B
  Size/sec:	4.33 MiB

Response time histogram:
   0.378 ms [1]       |
   4.467 ms [81836]   |
   8.557 ms [4476811] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  12.646 ms [609716]  |■■■■
  16.735 ms [55224]   |
  20.824 ms [14245]   |
  24.914 ms [5036]    |
  29.003 ms [1877]    |
  33.092 ms [456]     |
  37.181 ms [153]     |
  41.271 ms [42]      |

Response time distribution:
  10.00% in 5.7096 ms
  25.00% in 6.4318 ms
  50.00% in 7.1191 ms
  75.00% in 7.8538 ms
  90.00% in 8.9105 ms
  95.00% in 10.0460 ms
  99.00% in 13.6887 ms
  99.90% in 22.3425 ms
  99.99% in 29.7246 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.5608 ms, 0.8997 ms, 5.9650 ms
  DNS-lookup:	0.0154 ms, 0.0007 ms, 3.3502 ms
  First byte:	7.3172 ms, 0.3780 ms, 41.2707 ms

Status code distribution:
  [200] 5245397 responses

Error distribution:
  [1837] aborted due to deadline
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run1</summary>

```
Summary:
  Success rate:	100.00%
  Total:	15008.5769 ms
  Slowest:	49.4511 ms
  Fastest:	0.6713 ms
  Average:	8.8560 ms
  Requests/sec:	288842.9079

  Total data:	53.72 MiB
  Size/request:	13 B
  Size/sec:	3.58 MiB

Response time histogram:
   0.671 ms [1]       |
   5.549 ms [159470]  |■
  10.427 ms [3443081] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  15.305 ms [625850]  |■■■■■
  20.183 ms [82328]   |
  25.061 ms [16315]   |
  29.939 ms [3827]    |
  34.817 ms [1324]    |
  39.695 ms [424]     |
  44.573 ms [379]     |
  49.451 ms [109]     |

Response time distribution:
  10.00% in 6.5619 ms
  25.00% in 7.4965 ms
  50.00% in 8.4313 ms
  75.00% in 9.6708 ms
  90.00% in 11.5373 ms
  95.00% in 13.2380 ms
  99.00% in 17.9323 ms
  99.90% in 26.4367 ms
  99.99% in 40.5273 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.0468 ms, 0.6573 ms, 4.5108 ms
  DNS-lookup:	0.0159 ms, 0.0013 ms, 3.2864 ms
  First byte:	8.8559 ms, 0.6713 ms, 49.4510 ms

Status code distribution:
  [200] 4333108 responses

Error distribution:
  [2013] aborted due to deadline
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.35ms  677.42us  26.54ms   91.75%
    Req/Sec    26.96k     1.59k   57.79k    92.68%
  Latency Distribution
     50%    2.32ms
     75%    2.48ms
     90%    2.66ms
     99%    4.83ms
  1611976 requests in 15.10s, 98.74GB read
Requests/sec: 106753.38
Transfer/sec:      6.54GB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.02ms    1.14ms  43.56ms   91.45%
    Req/Sec    32.55k     6.29k   71.56k    92.17%
  Latency Distribution
     50%    2.00ms
     75%    2.35ms
     90%    2.68ms
     99%    4.48ms
  1943543 requests in 15.01s, 253.93MB read
Requests/sec: 129472.67
Transfer/sec:     16.92MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run1</summary>

```
Running 15s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   633.76us    0.96ms  29.89ms   90.44%
    Req/Sec   140.65k    18.36k  189.32k    78.17%
  Latency Distribution
     50%  326.00us
     75%  578.00us
     90%    1.52ms
     99%    4.07ms
  8395524 requests in 15.01s, 1.26GB read
Requests/sec: 559482.21
Transfer/sec:     85.90MB
```
</details>


---

# Стенд: uniproxy, 2026-11-25, Mac

## Параметры

- повторов прогона: 1
- длительность одного прогона, с (после прогрева 5 с): 15
- соединений (wrk -c / oha -c): 256
- потоков клиента (-t): 4
- cpuset: клиент 0-3 / прокси 4-9 (6 потоков) / бэкенд 10-13
- CPU хоста / Docker VM: macOS 14 CPU; Docker VM 14 CPU, 12599529472 байт
- клиент: wrk debian/4.1.0-3+b2 [epoll] Copyright (C) 2012 Will Glozer; oha 1.17.0
- прокси: UniProxy, сборка из коммита 73edefe (archive HEAD)
- бэкенд: nginx version: nginx/1.30.8
- режим: нет (трафик через прокси; HTTP/2 не реализован)

## Результаты

| Сценарий | uniproxy: запр./с, медиана (min–max) | p99 мс, медиана (min–max) | ошибки (сумма) |
|---|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 510 253 (510 253–510 253) | 3.09 мс (3.09–3.09) | 0 |
| 500 сайтов, HTTP/1.1 | 500 869 (500 869–500 869) | 3.31 мс (3.31–3.31) | 0 |
| 1 сайт, HTTP/2 (h2c) | 444 958 (444 958–444 958) | — | 0 (не завершено к концу прогона: 1932) |
| 500 сайтов, HTTP/2 (h2c) | 383 588 (383 588–383 588) | — | 0 (не завершено к концу прогона: 1808) |
| 500 сайтов, файл 64 КБ | 130 236 (130 236–130 236) | 5.76 мс (5.76–5.76) | 0 |
| 500 сайтов, HTTP/1.1, с журналом | 432 663 (432 663–432 663) | 11.06 мс (11.06–11.06) | 0 |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | 559 385 (559 385–559 385) | 3.78 мс (3.78–3.78) | 0 |
| Память, 500 сайтов, Pss всех процессов | 85.7 МиБ (85.7–85.7) | | |

docker stats после прогона 500 сайтов (MEM включает page cache): 85.42MiB / 11.73GiB.

## Проверки

Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.

## Загрузка и CPU

### run1: loadavg хоста до прогона: 12:36  up 27 days,  1:45, 1 user, load averages: 6.26 7.16 5.66

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 284.68% MEM 121.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 354.13% MEM 21.34MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 592.13% MEM 9.016MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 294.38% MEM 114.5MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 378.32% MEM 5.07MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 591.27% MEM 23.52MiB / 11.73GiB
  ```
- 1 сайт, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 289.87% MEM 122.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 337.69% MEM 776.4MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 584.17% MEM 70.02MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 293.26% MEM 114.6MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 351.90% MEM 736.7MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 588.37% MEM 80.14MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 267.29% MEM 115.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 358.58% MEM 7.699MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 590.36% MEM 84.4MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 283.68% MEM 115.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 321.74% MEM 14.5MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 559.06% MEM 31.3MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 286.31% MEM 114MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 327.45% MEM 5.191MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 528.48% MEM 10.41MiB / 11.73GiB
  ```

## Сырой вывод инструментов

<details><summary>1 сайт, HTTP/1.1, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   553.08us  602.63us  26.70ms   92.12%
    Req/Sec   128.25k    11.48k  161.70k    83.67%
  Latency Distribution
     50%  395.00us
     75%  569.00us
     90%    0.98ms
     99%    3.09ms
  7656065 requests in 15.00s, 0.98GB read
Requests/sec: 510252.69
Transfer/sec:     66.67MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   581.00us  760.57us  36.31ms   92.85%
    Req/Sec   126.47k    12.95k  242.45k    84.86%
  Latency Distribution
     50%  399.00us
     75%  563.00us
     90%    1.04ms
     99%    3.31ms
  7562822 requests in 15.10s, 0.96GB read
Requests/sec: 500868.58
Transfer/sec:     65.44MB
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run1</summary>

```
Summary:
  Success rate:	100.00%
  Total:	15014.2017 ms
  Slowest:	37.9239 ms
  Fastest:	0.1432 ms
  Average:	5.7456 ms
  Requests/sec:	444958.3214

  Total data:	82.80 MiB
  Size/request:	13 B
  Size/sec:	5.51 MiB

Response time histogram:
   0.143 ms [1]       |
   3.921 ms [1869300] |■■■■■■■■■■■■■■■■■
   7.699 ms [3390469] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  11.477 ms [1133822] |■■■■■■■■■■
  15.255 ms [252234]  |■■
  19.034 ms [25419]   |
  22.812 ms [5528]    |
  26.590 ms [1628]    |
  30.368 ms [271]     |
  34.146 ms [20]      |
  37.924 ms [70]      |

Response time distribution:
  10.00% in 2.8605 ms
  25.00% in 3.7688 ms
  50.00% in 5.0926 ms
  75.00% in 7.2593 ms
  90.00% in 9.5123 ms
  95.00% in 11.1732 ms
  99.00% in 13.8916 ms
  99.90% in 19.3493 ms
  99.99% in 25.5243 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.4663 ms, 0.8733 ms, 7.8387 ms
  DNS-lookup:	0.0130 ms, 0.0007 ms, 2.8812 ms
  First byte:	5.7455 ms, 0.1431 ms, 37.9238 ms

Status code distribution:
  [200] 6678762 responses

Error distribution:
  [1932] aborted due to deadline
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run1</summary>

```
Summary:
  Success rate:	100.00%
  Total:	15013.5595 ms
  Slowest:	65.9885 ms
  Fastest:	0.2688 ms
  Average:	6.6665 ms
  Requests/sec:	383587.6490

  Total data:	71.38 MiB
  Size/request:	13 B
  Size/sec:	4.75 MiB

Response time histogram:
   0.269 ms [1]       |
   6.841 ms [3465117] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  13.413 ms [2087426] |■■■■■■■■■■■■■■■■■■■
  19.985 ms [176782]  |■
  26.557 ms [19037]   |
  33.129 ms [5406]    |
  39.701 ms [2037]    |
  46.273 ms [337]     |
  52.845 ms [526]     |
  59.417 ms [481]     |
  65.988 ms [58]      |

Response time distribution:
  10.00% in 3.2409 ms
  25.00% in 4.3381 ms
  50.00% in 6.0124 ms
  75.00% in 8.3096 ms
  90.00% in 10.8054 ms
  95.00% in 12.5652 ms
  99.00% in 17.0901 ms
  99.90% in 29.3531 ms
  99.99% in 52.2750 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.7503 ms, 0.7789 ms, 6.4118 ms
  DNS-lookup:	0.0073 ms, 0.0013 ms, 0.9999 ms
  First byte:	6.6664 ms, 0.2687 ms, 65.9885 ms

Status code distribution:
  [200] 5757208 responses

Error distribution:
  [1808] aborted due to deadline
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.91ms    1.25ms  41.25ms   89.39%
    Req/Sec    32.74k     4.30k   40.72k    75.17%
  Latency Distribution
     50%    1.70ms
     75%    2.16ms
     90%    2.90ms
     99%    5.76ms
  1954905 requests in 15.01s, 119.74GB read
Requests/sec: 130235.68
Transfer/sec:      7.98GB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run1</summary>

```
Running 15s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.96ms    1.83ms  30.99ms   93.62%
    Req/Sec   108.78k    14.20k  140.96k    78.00%
  Latency Distribution
     50%  447.00us
     75%  707.00us
     90%    1.90ms
     99%   11.06ms
  6496758 requests in 15.02s, 848.82MB read
Requests/sec: 432662.96
Transfer/sec:     56.53MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run1</summary>

```
Running 15s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   580.65us  724.38us  13.37ms   90.30%
    Req/Sec   141.30k    18.21k  220.70k    74.71%
  Latency Distribution
     50%  337.00us
     75%  554.00us
     90%    1.26ms
     99%    3.78ms
  8447032 requests in 15.10s, 1.27GB read
Requests/sec: 559384.83
Transfer/sec:     85.89MB
```
</details>

