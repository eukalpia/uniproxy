# Сравнение прокси: haproxy, uniproxy, nginx-direct, 2026-11-25, MacBook-Pro-eukalpia

Запр./с: медиана по повторам, в скобках min–max. p99: медиана, в скобках min–max.
«не реализовано» — функция ещё не есть в прокси; «—» — сценарий не запускался.

| Сценарий | haproxy: запр./с | haproxy: p99 | uniproxy: запр./с | uniproxy: p99 | nginx-direct: запр./с | nginx-direct: p99 |
|---|---:|---:|---:|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 360 029 (340 484–361 095) | 2.78 мс (2.45–7.03) | 432 256 (407 727–468 241) | 9.65 мс (3.61–10.20) | 635 001 (611 110–644 229) | 4.72 мс (4.68–5.96) |
| 500 сайтов, HTTP/1.1 | 268 189 (263 999–328 900) | 7.26 мс (3.55–24.45) | 437 648 (364 926–441 259) | 5.31 мс (3.58–12.43) | 637 328 (634 207–643 112) | 4.44 мс (4.42–4.52) |
| 1 сайт, HTTP/2 (h2c) | 318 058 (317 318–343 481) | — | не реализовано | не реализовано | — | — |
| 500 сайтов, HTTP/2 (h2c) | 261 467 (174 657–288 085) | — | не реализовано | не реализовано | — | — |
| 500 сайтов, файл 64 КБ | 86 555 (85 307–101 895) | 43.66 мс (10.78–47.78) | 129 553 (122 456–135 193) | 10.15 мс (6.68–25.55) | 210 708 (205 798–211 139) | 4.45 мс (4.20–4.83) |
| 500 сайтов, HTTP/1.1, с журналом | 133 563 (126 628–137 023) | 10.01 мс (5.28–10.53) | 400 292 (343 718–407 072) | 11.97 мс (11.45–14.39) | — | — |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | 390 674 (388 826–555 944) | 5.92 мс (3.51–29.00) | 445 578 (392 440–492 566) | 6.27 мс (3.72–6.89) | — | — |
| Память, 500 сайтов, VmRSS | 6.6 МиБ (6.5–6.7) |  | 26.9 МиБ (26.2–27.5) |  | — |  |

## Проверки

Все ячейки с результатами во всех прогонах: ответы есть, non-2xx = 0, ошибок сокетов = 0.


---

# Стенд: haproxy, 2026-11-25, MacBook-Pro-eukalpia

## Параметры

- повторов прогона: 3
- длительность одного прогона, с (после прогрева 5 с): 30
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
| 1 сайт, HTTP/1.1 | 360 029 (340 484–361 095) | 2.78 мс (2.45–7.03) | 0 |
| 500 сайтов, HTTP/1.1 | 268 189 (263 999–328 900) | 7.26 мс (3.55–24.45) | 0 |
| 1 сайт, HTTP/2 (h2c) | 318 058 (317 318–343 481) | — | 0 (не завершено к концу прогона: 6106) |
| 500 сайтов, HTTP/2 (h2c) | 261 467 (174 657–288 085) | — | 0 (не завершено к концу прогона: 6250) |
| 500 сайтов, файл 64 КБ | 86 555 (85 307–101 895) | 43.66 мс (10.78–47.78) | 0 |
| 500 сайтов, HTTP/1.1, с журналом | 133 563 (126 628–137 023) | 10.01 мс (5.28–10.53) | 0 |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | 390 674 (388 826–555 944) | 5.92 мс (3.51–29.00) | 0 |
| Память, 500 сайтов, VmRSS | 6.6 МиБ (6.5–6.7) | | |

docker stats после прогона 500 сайтов (MEM включает page cache): 80.48MiB / 11.73GiB; 83.19MiB / 11.73GiB; 82.66MiB / 11.73GiB.

## Проверки

Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.

## Загрузка и CPU

### run1: loadavg хоста до прогона: 3:11  up 26 days, 16:20, 1 user, load averages: 8.81 5.58 4.02

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 249.94% MEM 113MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 307.68% MEM 12.59MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 606.06% MEM 29.3MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 243.97% MEM 114.2MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 242.58% MEM 5.027MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 589.08% MEM 37.76MiB / 11.73GiB
  ```
- 1 сайт, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 275.36% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 363.16% MEM 1.117GiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 601.24% MEM 73.91MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 283.93% MEM 116.5MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 363.16% MEM 705.9MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 598.24% MEM 74.45MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 211.01% MEM 117MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 295.69% MEM 14.08MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 601.16% MEM 77.33MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 132.93% MEM 115.2MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 136.22% MEM 19.45MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 530.25% MEM 41.53MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 289.88% MEM 114.4MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 368.06% MEM 13.29MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 581.15% MEM 26.18MiB / 11.73GiB
  ```

### run2: loadavg хоста до прогона: 3:15  up 26 days, 16:24, 1 user, load averages: 15.96 11.37 6.99

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 262.59% MEM 114MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 320.56% MEM 4.367MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 601.81% MEM 29.51MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 238.05% MEM 114.6MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 240.20% MEM 5.645MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 553.24% MEM 38.22MiB / 11.73GiB
  ```
- 1 сайт, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 270.74% MEM 114.2MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 333.19% MEM 1.066GiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 602.17% MEM 76.17MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 232.75% MEM 116.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 174.57% MEM 582.5MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 638.29% MEM 76.17MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 215.28% MEM 116.4MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 258.26% MEM 11.97MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 578.54% MEM 81.43MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 137.88% MEM 115.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 141.86% MEM 5.586MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 539.83% MEM 38.85MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 287.31% MEM 114.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 362.20% MEM 6.246MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 572.77% MEM 26.88MiB / 11.73GiB
  ```

### run3: loadavg хоста до прогона: 3:20  up 26 days, 16:28, 1 user, load averages: 22.66 18.80 11.41

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 266.43% MEM 113.6MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 248.45% MEM 4.879MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 589.78% MEM 29.96MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 189.63% MEM 114.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 246.38% MEM 24.42MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 546.65% MEM 41.27MiB / 11.73GiB
  ```
- 1 сайт, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 267.72% MEM 114.2MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 342.96% MEM 1.081GiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 601.04% MEM 73.25MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/2 (h2c):
  ```
  uniproxy-bench-backend-1 CPU 271.45% MEM 115.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 344.58% MEM 679.5MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 595.33% MEM 74.88MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 224.61% MEM 115.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 352.40% MEM 8.395MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 598.05% MEM 80.55MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 162.76% MEM 115.5MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 167.27% MEM 5.77MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 526.94% MEM 37.19MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 241.77% MEM 113.5MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 302.00% MEM 7.531MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 469.77% MEM 26.09MiB / 11.73GiB
  ```

## Сырой вывод инструментов

<details><summary>1 сайт, HTTP/1.1, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   708.19us  353.33us  13.41ms   93.10%
    Req/Sec    90.76k     5.66k  128.10k    76.67%
  Latency Distribution
     50%  652.00us
     75%  758.00us
     90%    0.89ms
     99%    2.45ms
  10834221 requests in 30.00s, 1.38GB read
Requests/sec: 361094.79
Transfer/sec:     47.18MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   720.47us  458.97us  17.83ms   93.95%
    Req/Sec    90.48k     7.14k  122.59k    81.17%
  Latency Distribution
     50%  643.00us
     75%  762.00us
     90%    0.94ms
     99%    2.78ms
  10802351 requests in 30.00s, 1.38GB read
Requests/sec: 360028.83
Transfer/sec:     47.04MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.97ms    2.34ms  96.86ms   97.47%
    Req/Sec    85.61k    15.01k  107.30k    87.50%
  Latency Distribution
     50%  649.00us
     75%  793.00us
     90%    1.18ms
     99%    7.03ms
  10226039 requests in 30.03s, 1.30GB read
Requests/sec: 340484.17
Transfer/sec:     44.49MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   820.41us  752.47us  43.32ms   94.80%
    Req/Sec    82.84k     9.07k  196.05k    86.18%
  Latency Distribution
     50%  692.00us
     75%    0.87ms
     90%    1.18ms
     99%    3.55ms
  9899852 requests in 30.10s, 1.26GB read
Requests/sec: 328900.13
Transfer/sec:     42.97MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.76ms    5.17ms 143.62ms   96.49%
    Req/Sec    67.53k    22.17k  127.97k    79.92%
  Latency Distribution
     50%  749.00us
     75%    1.15ms
     90%    2.62ms
     99%   24.45ms
  8067025 requests in 30.08s, 1.03GB read
Requests/sec: 268189.34
Transfer/sec:     35.04MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.21ms    1.71ms  71.06ms   92.40%
    Req/Sec    66.38k    15.86k  106.92k    69.92%
  Latency Distribution
     50%  755.00us
     75%    1.16ms
     90%    2.53ms
     99%    7.26ms
  7927185 requests in 30.03s, 1.01GB read
Requests/sec: 263998.94
Transfer/sec:     34.49MB
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run1</summary>

```
Summary:
  Success rate:	100.00%
  Total:	30010.8417 ms
  Slowest:	41.4882 ms
  Fastest:	0.4070 ms
  Average:	7.4493 ms
  Requests/sec:	343480.5359

  Total data:	127.77 MiB
  Size/request:	13 B
  Size/sec:	4.26 MiB

Response time histogram:
   0.407 ms [1]       |
   4.515 ms [205391]  |
   8.623 ms [8314118] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  12.731 ms [1570742] |■■■■■■
  16.839 ms [169044]  |
  20.948 ms [34800]   |
  25.056 ms [8205]    |
  29.164 ms [2465]    |
  33.272 ms [1128]    |
  37.380 ms [263]     |
  41.488 ms [53]      |

Response time distribution:
  10.00% in 5.5932 ms
  25.00% in 6.3558 ms
  50.00% in 7.1496 ms
  75.00% in 8.1146 ms
  90.00% in 9.4974 ms
  95.00% in 10.8112 ms
  99.00% in 14.7657 ms
  99.90% in 21.4862 ms
  99.99% in 29.9686 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.5138 ms, 0.6620 ms, 4.7649 ms
  DNS-lookup:	0.0081 ms, 0.0007 ms, 1.5369 ms
  First byte:	7.4493 ms, 0.4069 ms, 41.4881 ms

Status code distribution:
  [200] 10306210 responses

Error distribution:
  [1930] aborted due to deadline
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run2</summary>

```
Summary:
  Success rate:	100.00%
  Total:	30008.4314 ms
  Slowest:	103.7408 ms
  Fastest:	0.2897 ms
  Average:	8.0462 ms
  Requests/sec:	318058.4436

  Total data:	118.30 MiB
  Size/request:	13 B
  Size/sec:	3.94 MiB

Response time histogram:
    0.290 ms [1]       |
   10.635 ms [8373566] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
   20.980 ms [1053794] |■■■■
   31.325 ms [78207]   |
   41.670 ms [21325]   |
   52.015 ms [10539]   |
   62.360 ms [2959]    |
   72.705 ms [1366]    |
   83.051 ms [301]     |
   93.396 ms [176]     |
  103.741 ms [85]      |

Response time distribution:
  10.00% in 5.2713 ms
  25.00% in 6.2619 ms
  50.00% in 7.3303 ms
  75.00% in 8.8127 ms
  90.00% in 11.1936 ms
  95.00% in 13.2916 ms
  99.00% in 22.3639 ms
  99.90% in 46.3044 ms
  99.99% in 66.6221 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.4355 ms, 0.6673 ms, 4.3619 ms
  DNS-lookup:	0.0022 ms, 0.0008 ms, 0.0349 ms
  First byte:	8.0461 ms, 0.2896 ms, 103.7407 ms

Status code distribution:
  [200] 9542319 responses

Error distribution:
  [2116] aborted due to deadline
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run3</summary>

```
Summary:
  Success rate:	100.00%
  Total:	30010.0918 ms
  Slowest:	106.6388 ms
  Fastest:	0.1020 ms
  Average:	8.0633 ms
  Requests/sec:	317317.9900

  Total data:	118.04 MiB
  Size/request:	13 B
  Size/sec:	3.93 MiB

Response time histogram:
    0.102 ms [1]       |
   10.756 ms [8402879] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
   21.409 ms [1025080] |■■■
   32.063 ms [64420]   |
   42.717 ms [13991]   |
   53.370 ms [6327]    |
   64.024 ms [3171]    |
   74.678 ms [1610]    |
   85.331 ms [2196]    |
   95.985 ms [745]     |
  106.639 ms [262]     |

Response time distribution:
  10.00% in 5.3085 ms
  25.00% in 6.3080 ms
  50.00% in 7.3690 ms
  75.00% in 8.8490 ms
  90.00% in 11.1769 ms
  95.00% in 13.1957 ms
  99.00% in 21.2141 ms
  99.90% in 50.5569 ms
  99.99% in 85.7496 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.3626 ms, 0.5749 ms, 8.5254 ms
  DNS-lookup:	0.0021 ms, 0.0007 ms, 0.0425 ms
  First byte:	8.0633 ms, 0.1020 ms, 106.6388 ms

Status code distribution:
  [200] 9520682 responses

Error distribution:
  [2060] aborted due to deadline
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run1</summary>

```
Summary:
  Success rate:	100.00%
  Total:	30011.5567 ms
  Slowest:	82.5274 ms
  Fastest:	0.4031 ms
  Average:	8.8829 ms
  Requests/sec:	288085.1233

  Total data:	107.16 MiB
  Size/request:	13 B
  Size/sec:	3.57 MiB

Response time histogram:
   0.403 ms [1]       |
   8.616 ms [4708255] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  16.828 ms [3740284] |■■■■■■■■■■■■■■■■■■■■■■■■■
  25.040 ms [175144]  |■
  33.253 ms [14525]   |
  41.465 ms [3248]    |
  49.678 ms [653]     |
  57.890 ms [902]     |
  66.103 ms [680]     |
  74.315 ms [95]      |
  82.527 ms [76]      |

Response time distribution:
  10.00% in 5.5531 ms
  25.00% in 6.8749 ms
  50.00% in 8.3376 ms
  75.00% in 10.3657 ms
  90.00% in 12.6932 ms
  95.00% in 14.4934 ms
  99.00% in 19.1707 ms
  99.90% in 29.9223 ms
  99.99% in 57.6168 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.0032 ms, 0.6542 ms, 3.5835 ms
  DNS-lookup:	0.0032 ms, 0.0014 ms, 0.0393 ms
  First byte:	8.8829 ms, 0.4031 ms, 82.5274 ms

Status code distribution:
  [200] 8643863 responses

Error distribution:
  [2020] aborted due to deadline
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run2</summary>

```
Summary:
  Success rate:	100.00%
  Total:	30015.5509 ms
  Slowest:	611.6104 ms
  Fastest:	0.1027 ms
  Average:	14.6478 ms
  Requests/sec:	174656.9311

  Total data:	64.97 MiB
  Size/request:	13 B
  Size/sec:	2.16 MiB

Response time histogram:
    0.103 ms [1]       |
   61.253 ms [5108325] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  122.404 ms [101887]  |
  183.555 ms [19842]   |
  244.706 ms [4316]    |
  305.857 ms [1044]    |
  367.007 ms [1007]    |
  428.158 ms [1336]    |
  489.309 ms [1860]    |
  550.460 ms [175]     |
  611.610 ms [366]     |

Response time distribution:
  10.00% in 5.6515 ms
  25.00% in 7.4069 ms
  50.00% in 9.9197 ms
  75.00% in 14.3730 ms
  90.00% in 23.6496 ms
  95.00% in 38.1944 ms
  99.00% in 96.3739 ms
  99.90% in 253.8325 ms
  99.99% in 491.9290 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.1363 ms, 0.6027 ms, 2.6344 ms
  DNS-lookup:	0.0037 ms, 0.0012 ms, 0.0472 ms
  First byte:	14.6477 ms, 0.1026 ms, 611.6104 ms

Status code distribution:
  [200] 5240159 responses

Error distribution:
  [2265] aborted due to deadline
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run3</summary>

```
Summary:
  Success rate:	100.00%
  Total:	30010.3508 ms
  Slowest:	87.9559 ms
  Fastest:	0.3023 ms
  Average:	9.7868 ms
  Requests/sec:	261466.9202

  Total data:	97.26 MiB
  Size/request:	13 B
  Size/sec:	3.24 MiB

Response time histogram:
   0.302 ms [1]       |
   9.068 ms [4022282] |■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■■
  17.833 ms [3467174] |■■■■■■■■■■■■■■■■■■■■■■■■■■■
  26.598 ms [300764]  |■■
  35.364 ms [39469]   |
  44.129 ms [9585]    |
  52.894 ms [2586]    |
  61.660 ms [1624]    |
  70.425 ms [793]     |
  79.191 ms [446]     |
  87.956 ms [25]      |

Response time distribution:
  10.00% in 5.5503 ms
  25.00% in 7.0743 ms
  50.00% in 8.9647 ms
  75.00% in 11.5602 ms
  90.00% in 14.8186 ms
  95.00% in 17.4536 ms
  99.00% in 24.5139 ms
  99.90% in 40.2017 ms
  99.99% in 65.8726 ms


Details (average, fastest, slowest):
  DNS+dialup:	1.0854 ms, 0.5449 ms, 5.2979 ms
  DNS-lookup:	0.0033 ms, 0.0012 ms, 0.0313 ms
  First byte:	9.7867 ms, 0.3023 ms, 87.9559 ms

Status code distribution:
  [200] 7844749 responses

Error distribution:
  [1965] aborted due to deadline
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.64ms    2.91ms 124.95ms   96.98%
    Req/Sec    25.66k     3.57k   40.72k    87.25%
  Latency Distribution
     50%    2.29ms
     75%    2.57ms
     90%    3.28ms
     99%   10.78ms
  3064903 requests in 30.08s, 187.73GB read
Requests/sec: 101894.81
Transfer/sec:      6.24GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     4.21ms    8.86ms 178.18ms   95.81%
    Req/Sec    21.85k     6.78k   42.95k    81.19%
  Latency Distribution
     50%    2.36ms
     75%    3.18ms
     90%    6.02ms
     99%   43.66ms
  2603017 requests in 30.07s, 159.44GB read
Requests/sec:  86555.46
Transfer/sec:      5.30GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     4.62ms    8.87ms 219.13ms   93.89%
    Req/Sec    21.55k     7.70k   35.05k    81.51%
  Latency Distribution
     50%    2.32ms
     75%    3.38ms
     90%    7.39ms
     99%   47.78ms
  2566741 requests in 30.09s, 157.22GB read
Requests/sec:  85307.02
Transfer/sec:      5.23GB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.19ms    1.87ms  67.62ms   95.18%
    Req/Sec    31.90k     5.09k   71.61k    81.18%
  Latency Distribution
     50%    1.94ms
     75%    2.37ms
     90%    2.93ms
     99%   10.01ms
  3811638 requests in 30.10s, 498.00MB read
Requests/sec: 126627.67
Transfer/sec:     16.54MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.13ms    2.29ms  72.23ms   96.50%
    Req/Sec    33.57k     6.46k   62.75k    78.17%
  Latency Distribution
     50%    1.80ms
     75%    2.30ms
     90%    2.93ms
     99%   10.53ms
  4009026 requests in 30.02s, 523.79MB read
Requests/sec: 133562.73
Transfer/sec:     17.45MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.90ms    1.01ms  40.77ms   85.43%
    Req/Sec    34.44k     5.91k   68.18k    79.08%
  Latency Distribution
     50%    1.77ms
     75%    2.27ms
     90%    2.80ms
     99%    5.28ms
  4112531 requests in 30.01s, 537.32MB read
Requests/sec: 137022.94
Transfer/sec:     17.90MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run1</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   565.43us  688.16us  17.00ms   90.60%
    Req/Sec   139.75k    11.54k  175.90k    72.17%
  Latency Distribution
     50%  338.00us
     75%  573.00us
     90%    1.18ms
     99%    3.51ms
  16680618 requests in 30.00s, 2.50GB read
Requests/sec: 555944.45
Transfer/sec:     85.36MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run2</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.81ms    5.59ms 127.90ms   95.15%
    Req/Sec    97.96k    35.36k  167.53k    70.81%
  Latency Distribution
     50%  463.00us
     75%    0.98ms
     90%    3.06ms
     99%   29.00ms
  11695643 requests in 30.08s, 1.75GB read
Requests/sec: 388826.32
Transfer/sec:     59.70MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run3</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.85ms    1.43ms  51.06ms   93.41%
    Req/Sec    98.23k    17.63k  152.74k    70.83%
  Latency Distribution
     50%  501.00us
     75%    0.86ms
     90%    1.74ms
     99%    5.92ms
  11734289 requests in 30.04s, 1.76GB read
Requests/sec: 390674.22
Transfer/sec:     59.98MB
```
</details>


---

# Стенд: uniproxy, 2026-11-25, MacBook-Pro-eukalpia

## Параметры

- повторов прогона: 3
- длительность одного прогона, с (после прогрева 5 с): 30
- соединений (wrk -c / oha -c): 256
- потоков клиента (-t): 4
- cpuset: клиент 0-3 / прокси 4-9 (6 потоков) / бэкенд 10-13
- CPU хоста / Docker VM: macOS 14 CPU; Docker VM 14 CPU, 12599529472 байт
- клиент: wrk debian/4.1.0-3+b2 [epoll] Copyright (C) 2012 Will Glozer; oha 1.17.0
- прокси: UniProxy, сборка из коммита b06d6b9 (archive HEAD)
- бэкенд: nginx version: nginx/1.30.8
- режим: нет (трафик через прокси; HTTP/2 не реализован)

## Результаты

| Сценарий | uniproxy: запр./с, медиана (min–max) | p99 мс, медиана (min–max) | ошибки (сумма) |
|---|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 432 256 (407 727–468 241) | 9.65 мс (3.61–10.20) | 0 |
| 500 сайтов, HTTP/1.1 | 437 648 (364 926–441 259) | 5.31 мс (3.58–12.43) | 0 |
| 1 сайт, HTTP/2 (h2c) | не реализовано | не реализовано | — |
| 500 сайтов, HTTP/2 (h2c) | не реализовано | не реализовано | — |
| 500 сайтов, файл 64 КБ | 129 553 (122 456–135 193) | 10.15 мс (6.68–25.55) | 0 |
| 500 сайтов, HTTP/1.1, с журналом | 400 292 (343 718–407 072) | 11.97 мс (11.45–14.39) | 0 |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | 445 578 (392 440–492 566) | 6.27 мс (3.72–6.89) | 0 |
| Память, 500 сайтов, VmRSS | 26.9 МиБ (26.2–27.5) | | |

docker stats после прогона 500 сайтов (MEM включает page cache): 26.8MiB / 11.73GiB; 25.7MiB / 11.73GiB; 26.04MiB / 11.73GiB.

## Проверки

Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.

## Загрузка и CPU

### run1: loadavg хоста до прогона: 3:25  up 26 days, 16:33, 1 user, load averages: 20.72 20.99 14.58

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 249.39% MEM 112.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 272.47% MEM 17.75MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 546.01% MEM 10.72MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 256.94% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 255.23% MEM 7.613MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 530.98% MEM 24.54MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 266.93% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 348.52% MEM 5.078MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 551.05% MEM 26.34MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 242.53% MEM 113.2MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 318.86% MEM 22.57MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 550.68% MEM 27.22MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 272.91% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 319.52% MEM 10.75MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 525.78% MEM 8.242MiB / 11.73GiB
  ```

### run2: loadavg хоста до прогона: 3:28  up 26 days, 16:37, 1 user, load averages: 29.50 25.47 18.04

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 282.69% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 350.76% MEM 14.18MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 570.65% MEM 12.29MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 279.04% MEM 112.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 351.67% MEM 6.742MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 568.38% MEM 20.66MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 222.22% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 291.49% MEM 8.406MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 577.12% MEM 25.97MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 273.32% MEM 113.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 306.34% MEM 12.49MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 541.31% MEM 27.31MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 267.48% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 315.80% MEM 7.906MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 520.02% MEM 8.945MiB / 11.73GiB
  ```

### run3: loadavg хоста до прогона: 3:32  up 26 days, 16:41, 1 user, load averages: 20.52 22.22 18.25

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 286.60% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 365.22% MEM 19.3MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 571.09% MEM 11.22MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 279.06% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 328.58% MEM 14.04MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 574.26% MEM 21.27MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 252.19% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 322.20% MEM 5.18MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 551.56% MEM 25.05MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1, с журналом:
  ```
  uniproxy-bench-backend-1 CPU 254.36% MEM 113MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 302.02% MEM 14.17MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 547.18% MEM 30.16MiB / 11.73GiB
  ```
- 1 сайт, L4 (TCP), HTTP/1.1 keep-alive:
  ```
  uniproxy-bench-backend-1 CPU 286.66% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 356.69% MEM 5.395MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 551.64% MEM 8.797MiB / 11.73GiB
  ```

## Сырой вывод инструментов

<details><summary>1 сайт, HTTP/1.1, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.96ms    2.62ms  84.22ms   96.81%
    Req/Sec   102.57k    21.82k  145.21k    83.42%
  Latency Distribution
     50%  462.00us
     75%  802.00us
     90%    1.63ms
     99%   10.20ms
  12251532 requests in 30.05s, 1.56GB read
Requests/sec: 407726.79
Transfer/sec:     53.27MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.93ms    2.71ms 129.22ms   97.32%
    Req/Sec   108.70k    20.67k  141.77k    87.50%
  Latency Distribution
     50%  430.00us
     75%  737.00us
     90%    1.62ms
     99%    9.65ms
  12980872 requests in 30.03s, 1.66GB read
Requests/sec: 432256.36
Transfer/sec:     56.48MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   648.49us  807.47us  29.36ms   91.07%
    Req/Sec   117.70k    10.13k  145.46k    73.17%
  Latency Distribution
     50%  407.00us
     75%  666.00us
     90%    1.33ms
     99%    3.61ms
  14052068 requests in 30.01s, 1.79GB read
Requests/sec: 468241.08
Transfer/sec:     61.18MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.13ms    3.03ms 102.53ms   96.69%
    Req/Sec    91.85k    23.06k  146.29k    69.25%
  Latency Distribution
     50%  509.00us
     75%    0.92ms
     90%    2.04ms
     99%   12.43ms
  10972520 requests in 30.07s, 1.40GB read
Requests/sec: 364925.95
Transfer/sec:     47.68MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   779.50us    1.70ms  87.43ms   95.68%
    Req/Sec   110.10k    17.47k  132.31k    89.42%
  Latency Distribution
     50%  436.00us
     75%  716.00us
     90%    1.41ms
     99%    5.31ms
  13149802 requests in 30.05s, 1.68GB read
Requests/sec: 437647.97
Transfer/sec:     57.18MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   655.12us    0.86ms  38.65ms   93.25%
    Req/Sec   110.92k    11.22k  142.18k    73.25%
  Latency Distribution
     50%  440.00us
     75%  708.00us
     90%    1.18ms
     99%    3.58ms
  13242431 requests in 30.01s, 1.69GB read
Requests/sec: 441258.81
Transfer/sec:     57.65MB
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run1</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run2</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>1 сайт, HTTP/2 (h2c), run3</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run1</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run2</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, HTTP/2 (h2c), run3</summary>

```
NOT_IMPLEMENTED: HTTP/2 не реализован в UniProxy
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.03ms    2.32ms  80.68ms   94.97%
    Req/Sec    32.59k     5.02k   44.61k    82.58%
  Latency Distribution
     50%    1.58ms
     75%    2.23ms
     90%    3.33ms
     99%   10.15ms
  3893195 requests in 30.05s, 238.47GB read
Requests/sec: 129552.64
Transfer/sec:      7.94GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     2.65ms    5.22ms 126.73ms   96.39%
    Req/Sec    30.84k     7.70k   41.69k    83.22%
  Latency Distribution
     50%    1.59ms
     75%    2.45ms
     90%    4.11ms
     99%   25.55ms
  3679686 requests in 30.05s, 225.39GB read
Requests/sec: 122455.82
Transfer/sec:      7.50GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.85ms    1.38ms  34.87ms   89.24%
    Req/Sec    33.98k     3.66k   42.74k    80.75%
  Latency Distribution
     50%    1.53ms
     75%    2.13ms
     90%    3.14ms
     99%    6.68ms
  4057753 requests in 30.01s, 248.55GB read
Requests/sec: 135193.40
Transfer/sec:      8.28GB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run1</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.29ms    2.84ms  88.77ms   94.53%
    Req/Sec    86.59k    19.36k  172.76k    71.39%
  Latency Distribution
     50%  533.00us
     75%    1.00ms
     90%    2.46ms
     99%   14.39ms
  10343394 requests in 30.09s, 1.32GB read
Requests/sec: 343718.16
Transfer/sec:     44.91MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run2</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.02ms    2.02ms  43.53ms   94.10%
    Req/Sec   100.66k    13.20k  136.80k    72.33%
  Latency Distribution
     50%  471.00us
     75%  805.00us
     90%    1.88ms
     99%   11.97ms
  12028437 requests in 30.05s, 1.53GB read
Requests/sec: 400291.78
Transfer/sec:     52.30MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, с журналом, run3</summary>

```
Running 30s test @ http://proxy:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.00ms    1.96ms  39.46ms   93.99%
    Req/Sec   102.40k    13.06k  145.41k    74.25%
  Latency Distribution
     50%  465.00us
     75%  785.00us
     90%    1.90ms
     99%   11.45ms
  12235982 requests in 30.06s, 1.56GB read
Requests/sec: 407072.40
Transfer/sec:     53.19MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run1</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   808.70us    1.56ms  60.62ms   94.00%
    Req/Sec   112.06k    22.44k  154.96k    80.92%
  Latency Distribution
     50%  427.00us
     75%  749.00us
     90%    1.65ms
     99%    6.27ms
  13383983 requests in 30.04s, 2.01GB read
Requests/sec: 445578.39
Transfer/sec:     68.41MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run2</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     0.94ms    2.04ms  88.49ms   94.70%
    Req/Sec    98.69k    25.86k  158.15k    63.00%
  Latency Distribution
     50%  472.00us
     75%    0.90ms
     90%    2.02ms
     99%    6.89ms
  11785861 requests in 30.03s, 1.77GB read
Requests/sec: 392440.41
Transfer/sec:     60.26MB
```
</details>

<details><summary>1 сайт, L4 (TCP), HTTP/1.1 keep-alive, run3</summary>

```
Running 30s test @ http://proxy:8090/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   631.22us    1.01ms  47.02ms   93.33%
    Req/Sec   124.08k    13.46k  186.98k    72.77%
  Latency Distribution
     50%  395.00us
     75%  648.00us
     90%    1.20ms
     99%    3.72ms
  14827011 requests in 30.10s, 2.22GB read
Requests/sec: 492565.71
Transfer/sec:     75.63MB
```
</details>


---

# Стенд: nginx-direct, 2026-11-25, MacBook-Pro-eukalpia

## Параметры

- повторов прогона: 3
- длительность одного прогона, с (после прогрева 5 с): 30
- соединений (wrk -c / oha -c): 256
- потоков клиента (-t): 4
- cpuset: клиент 0-3 / прокси 4-9 (6 потоков) / бэкенд 10-13
- CPU хоста / Docker VM: macOS 14 CPU; Docker VM 14 CPU, 12599529472 байт
- клиент: wrk debian/4.1.0-3+b2 [epoll] Copyright (C) 2012 Will Glozer; oha 1.17.0
- прокси: не запускался
- бэкенд: nginx version: nginx/1.30.8
- режим: бэкенд nginx напрямую, без прокси (потолок стенда)

## Результаты

| Сценарий | nginx-direct: запр./с, медиана (min–max) | p99 мс, медиана (min–max) | ошибки (сумма) |
|---|---:|---:|---:|
| 1 сайт, HTTP/1.1 | 635 001 (611 110–644 229) | 4.72 мс (4.68–5.96) | 0 |
| 500 сайтов, HTTP/1.1 | 637 328 (634 207–643 112) | 4.44 мс (4.42–4.52) | 0 |
| 1 сайт, HTTP/2 (h2c) | — | — | — |
| 500 сайтов, HTTP/2 (h2c) | — | — | — |
| 500 сайтов, файл 64 КБ | 210 708 (205 798–211 139) | 4.45 мс (4.20–4.83) | 0 |
| 500 сайтов, HTTP/1.1, с журналом | — | — | — |
| 1 сайт, L4 (TCP), HTTP/1.1 keep-alive | — | — | — |
| Память, 500 сайтов, VmRSS | — | | |

docker stats после прогона 500 сайтов (MEM включает page cache): —.

## Проверки

Все ячейки с результатами: ответы есть, non-2xx = 0, ошибок сокетов = 0.

## Загрузка и CPU

### run1: loadavg хоста до прогона: 3:36  up 26 days, 16:45, 1 user, load averages: 15.37 18.64 17.62

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 300.54% MEM 116MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 324.77% MEM 4.965MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 8.465MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 299.95% MEM 112.8MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 325.44% MEM 9.594MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 9.141MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 295.83% MEM 112.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 292.43% MEM 7.816MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 8.02MiB / 11.73GiB
  ```

### run2: loadavg хоста до прогона: 3:38  up 26 days, 16:46, 1 user, load averages: 10.36 15.84 16.64

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 300.75% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 316.52% MEM 6.059MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.04% MEM 9.387MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 299.67% MEM 113.3MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 323.18% MEM 6.676MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.02% MEM 9.387MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 297.73% MEM 113.7MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 281.91% MEM 9.953MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 7.98MiB / 11.73GiB
  ```

### run3: loadavg хоста до прогона: 3:40  up 26 days, 16:48, 1 user, load averages: 8.85 13.71 15.71

- 1 сайт, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 300.80% MEM 113.1MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 336.16% MEM 6.625MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 9.422MiB / 11.73GiB
  ```
- 500 сайтов, HTTP/1.1:
  ```
  uniproxy-bench-backend-1 CPU 301.73% MEM 112.9MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 333.37% MEM 5.543MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 7.852MiB / 11.73GiB
  ```
- 500 сайтов, файл 64 КБ:
  ```
  uniproxy-bench-backend-1 CPU 298.32% MEM 113MiB / 11.73GiB
  uniproxy-bench-client-1 CPU 270.30% MEM 6.465MiB / 11.73GiB
  uniproxy-bench-proxy-1 CPU 0.03% MEM 7.918MiB / 11.73GiB
  ```

## Сырой вывод инструментов

<details><summary>1 сайт, HTTP/1.1, run1</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   729.62us    1.05ms  34.27ms   86.07%
    Req/Sec   159.69k    35.11k  249.57k    64.17%
  Latency Distribution
     50%  288.00us
     75%  501.00us
     90%    2.39ms
     99%    4.68ms
  19078612 requests in 30.05s, 2.86GB read
Requests/sec: 635001.13
Transfer/sec:     97.50MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run2</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   728.87us    1.03ms  11.14ms   85.53%
    Req/Sec   162.06k    40.05k  249.82k    55.25%
  Latency Distribution
     50%  275.00us
     75%  525.00us
     90%    2.40ms
     99%    4.72ms
  19362592 requests in 30.06s, 2.90GB read
Requests/sec: 644228.98
Transfer/sec:     98.92MB
```
</details>

<details><summary>1 сайт, HTTP/1.1, run3</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   832.44us    1.86ms  53.72ms   91.95%
    Req/Sec   153.72k    41.75k  262.35k    72.58%
  Latency Distribution
     50%  295.00us
     75%  519.00us
     90%    2.40ms
     99%    5.96ms
  18364883 requests in 30.05s, 2.75GB read
Requests/sec: 611110.37
Transfer/sec:     93.83MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run1</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   717.02us    1.00ms  13.84ms   85.66%
    Req/Sec   159.46k    35.33k  239.39k    61.83%
  Latency Distribution
     50%  290.00us
     75%  481.00us
     90%    2.35ms
     99%    4.52ms
  19048291 requests in 30.03s, 2.86GB read
Requests/sec: 634207.44
Transfer/sec:     97.38MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run2</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   716.51us    1.00ms  10.28ms   85.18%
    Req/Sec   161.76k    34.56k  242.96k    63.83%
  Latency Distribution
     50%  289.00us
     75%  484.00us
     90%    2.37ms
     99%    4.42ms
  19325547 requests in 30.05s, 2.90GB read
Requests/sec: 643111.83
Transfer/sec:     98.74MB
```
</details>

<details><summary>500 сайтов, HTTP/1.1, run3</summary>

```
Running 30s test @ http://backend:8080/
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency   705.55us    0.99ms  13.42ms   85.74%
    Req/Sec   160.31k    36.35k  249.78k    61.08%
  Latency Distribution
     50%  288.00us
     75%  441.00us
     90%    2.29ms
     99%    4.44ms
  19150959 requests in 30.05s, 2.87GB read
Requests/sec: 637327.94
Transfer/sec:     97.86MB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run1</summary>

```
Running 30s test @ http://backend:8080/64k
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.32ms    1.10ms  30.93ms   83.66%
    Req/Sec    52.96k     5.78k   68.91k    69.75%
  Latency Distribution
     50%    0.93ms
     75%    1.34ms
     90%    2.91ms
     99%    4.45ms
  6325768 requests in 30.02s, 387.61GB read
Requests/sec: 210707.70
Transfer/sec:     12.91GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run2</summary>

```
Running 30s test @ http://backend:8080/64k
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.31ms    0.99ms  10.11ms   80.93%
    Req/Sec    53.07k     5.41k   74.10k    67.75%
  Latency Distribution
     50%    0.94ms
     75%    1.33ms
     90%    2.85ms
     99%    4.20ms
  6338022 requests in 30.02s, 388.36GB read
Requests/sec: 211138.85
Transfer/sec:     12.94GB
```
</details>

<details><summary>500 сайтов, файл 64 КБ, run3</summary>

```
Running 30s test @ http://backend:8080/64k
  4 threads and 256 connections
  Thread Stats   Avg      Stdev     Max   +/- Stdev
    Latency     1.36ms    1.25ms  40.45ms   86.14%
    Req/Sec    51.72k     7.06k   69.54k    73.50%
  Latency Distribution
     50%    0.94ms
     75%    1.37ms
     90%    2.96ms
     99%    4.83ms
  6179570 requests in 30.03s, 378.65GB read
Requests/sec: 205797.81
Transfer/sec:     12.61GB
```
</details>

