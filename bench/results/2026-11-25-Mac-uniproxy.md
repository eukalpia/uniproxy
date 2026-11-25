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

