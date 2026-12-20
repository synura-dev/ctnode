# Baseline A (reference = podman+CDI, the current infra; no bare because the host has no torch)

GTX 1050 3GB, driver 580, persistence Disabled, 10 runs (multi: 3 runs x 10s). Column = median.

| metric | unit | podman |
|---|---|---|
| init_to_first_kernel_ms | ms | 105 |
| jit_first_launch_ms | ms | 8331 |
| launch_latency_stream_us | us | 7.05 |
| launch_latency_graph_us | us | 1.45 |
| h2d_pageable_gbps | GB/s | 4.86 |
| h2d_pinned_gbps | GB/s | 6.62 |
| d2h_pinned_gbps | GB/s | 6.68 |
| sgemm_gflops | GFLOPS | 2113 |
| resnet50_fp32_ips | img/s | 118 |
| resnet50_fp16_ips | img/s | 108 |
| resnet50_fp32_p95_ms | ms | 68.06 |
| resnet50_fp16_p95_ms | ms | 74.34 |
| wall_cold_start_ms | ms | 533 |
| jit_relaunch_ms | ms | 8328 |
| multi1_agg_gflops | GFLOPS | 2100 |
| multi2_agg_gflops | GFLOPS | 2055 |
| multi4_agg_gflops | GFLOPS | 2027 |
| multi4_p95_iter_ms | ms | 19.40 |
| oom_failures | count | 2.00 |

median of runs; (+) better, (-) worse than first column. Runs: podman=10
