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

