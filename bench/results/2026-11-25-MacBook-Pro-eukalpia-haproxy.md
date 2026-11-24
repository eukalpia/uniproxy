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

