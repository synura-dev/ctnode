// GPU micro-benchmark. One JSON line on stdout. Modes:
//   (default)           all metrics
//   --init-only         init_to_first_kernel_ms only (for cold-start wall timing)
//   --jit-only          jit_cached_launch_ms only (fixed PTX; hits driver cache if it persists)
//   --load SEC --mem MB hold MB of VRAM, loop SGEMM for SEC seconds (multi-tenant)
#include <cuda.h>
#include <cuda_runtime.h>
#include <cublas_v2.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "ptx.h"

using clk = std::chrono::steady_clock;
static double ms_since(clk::time_point t) {
  return std::chrono::duration<double, std::milli>(clk::now() - t).count();
}
#define CK(x) do { cudaError_t e = (x); if (e != cudaSuccess) { \
  fprintf(stderr, "cuda error %s at %s:%d\n", cudaGetErrorString(e), __FILE__, __LINE__); exit(2);} } while (0)
#define CU(x) do { CUresult e = (x); if (e != CUDA_SUCCESS) { \
  fprintf(stderr, "cu error %d at %s:%d\n", (int)e, __FILE__, __LINE__); exit(2);} } while (0)

__global__ void empty_k() {}
__global__ void tiny_k(int *p) { p[0] = 1; }

static double median(std::vector<double> v) { std::sort(v.begin(), v.end()); return v[v.size() / 2]; }
static double pct95(std::vector<double> v) { std::sort(v.begin(), v.end()); return v[(size_t)(v.size() * 0.95 < v.size() ? v.size() * 0.95 : v.size() - 1)]; }

// Load PTX module, launch k0 once, return elapsed ms. nonce!=0 makes the PTX unique so the
// driver JIT cache cannot hit (driver caches by PTX content).
static double jit_launch_ms(unsigned long nonce) {
  std::string src(PTX_SRC);
  if (nonce) src += "\n// nonce " + std::to_string(nonce) + "\n";
  float *d; CK(cudaMalloc(&d, 4096 * sizeof(float))); CK(cudaMemset(d, 0, 4096 * sizeof(float)));
  auto t = clk::now();
  CUmodule m; CU(cuModuleLoadData(&m, src.c_str()));
  CUfunction f; CU(cuModuleGetFunction(&f, m, "k0"));
  void *args[] = {&d};
  CU(cuLaunchKernel(f, 4, 1, 1, 256, 1, 1, 0, 0, args, 0));
  CK(cudaDeviceSynchronize());
  double r = ms_since(t);
  cuModuleUnload(m); cudaFree(d);
  return r;
}

static void sgemm_setup(int n, float **A, float **B, float **C) {
  size_t b = (size_t)n * n * sizeof(float);
  CK(cudaMalloc(A, b)); CK(cudaMalloc(B, b)); CK(cudaMalloc(C, b));
  CK(cudaMemset(*A, 0, b)); CK(cudaMemset(*B, 0, b)); CK(cudaMemset(*C, 0, b));
}

static int run_load(int sec, int mem_mb) {
  void *hold = nullptr;
  float *A, *B, *C;
  cudaError_t e = cudaMalloc(&hold, (size_t)mem_mb << 20);
  const int n = 2048;
  if (e == cudaSuccess) {
    size_t b = (size_t)n * n * sizeof(float);
    if (cudaMalloc(&A, b) != cudaSuccess || cudaMalloc(&B, b) != cudaSuccess || cudaMalloc(&C, b) != cudaSuccess) e = cudaErrorMemoryAllocation;
  }
  if (e != cudaSuccess) { printf("{\"oom\":1,\"iters\":0,\"p95_iter_ms\":0,\"gflops\":0}\n"); return 0; }
  CK(cudaMemset(hold, 0, (size_t)mem_mb << 20));
  CK(cudaMemset(A, 0, (size_t)n * n * 4)); CK(cudaMemset(B, 0, (size_t)n * n * 4));
  cublasHandle_t h; cublasCreate(&h);
  float al = 1.f, be = 0.f;
  cublasSgemm(h, CUBLAS_OP_N, CUBLAS_OP_N, n, n, n, &al, A, n, B, n, &be, C, n);
  CK(cudaDeviceSynchronize());
  std::vector<double> it;
  auto t0 = clk::now();
  while (ms_since(t0) < sec * 1000.0) {
    auto t = clk::now();
    cublasSgemm(h, CUBLAS_OP_N, CUBLAS_OP_N, n, n, n, &al, A, n, B, n, &be, C, n);
    CK(cudaDeviceSynchronize());
    it.push_back(ms_since(t));
  }
  double tot = ms_since(t0) / 1000.0;
  double g = it.size() * 2.0 * n * n * n / tot / 1e9;
  printf("{\"oom\":0,\"iters\":%zu,\"p95_iter_ms\":%.3f,\"gflops\":%.2f}\n", it.size(), pct95(it), g);
  return 0;
}

int main(int argc, char **argv) {
  auto t_start = clk::now();
  bool init_only = false, jit_only = false;
  int load_sec = 0, mem_mb = 0;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--init-only")) init_only = true;
    else if (!strcmp(argv[i], "--jit-only")) jit_only = true;
    else if (!strcmp(argv[i], "--load") && i + 1 < argc) load_sec = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--mem") && i + 1 < argc) mem_mb = atoi(argv[++i]);
  }
  // init -> first kernel (context creation included)
  int *dp; CK(cudaMalloc(&dp, 4));
  tiny_k<<<1, 1>>>(dp); CK(cudaDeviceSynchronize());
  double init_ms = ms_since(t_start);
  if (init_only) { printf("{\"init_to_first_kernel_ms\":%.3f}\n", init_ms); return 0; }
  if (jit_only) { printf("{\"jit_cached_launch_ms\":%.3f}\n", jit_launch_ms(0)); return 0; }
  if (load_sec > 0) return run_load(load_sec, mem_mb);

  double jit_ms = jit_launch_ms((unsigned long)std::chrono::system_clock::now().time_since_epoch().count());

  // launch latency: 10k empty kernels, stream vs one CUDA graph
  const int NK = 10000;
  cudaStream_t s; CK(cudaStreamCreate(&s));
  for (int i = 0; i < 100; i++) empty_k<<<1, 1, 0, s>>>();
  CK(cudaStreamSynchronize(s));
  auto t = clk::now();
  for (int i = 0; i < NK; i++) empty_k<<<1, 1, 0, s>>>();
  CK(cudaStreamSynchronize(s));
  double stream_us = ms_since(t) * 1000.0 / NK;

  cudaGraph_t g; cudaGraphExec_t ge;
  CK(cudaStreamBeginCapture(s, cudaStreamCaptureModeGlobal));
  for (int i = 0; i < NK; i++) empty_k<<<1, 1, 0, s>>>();
  CK(cudaStreamEndCapture(s, &g));
  CK(cudaGraphInstantiate(&ge, g, 0, 0, 0));
  CK(cudaGraphLaunch(ge, s)); CK(cudaStreamSynchronize(s));  // warmup
  std::vector<double> gv;
  for (int r = 0; r < 5; r++) {
    t = clk::now(); CK(cudaGraphLaunch(ge, s)); CK(cudaStreamSynchronize(s));
    gv.push_back(ms_since(t) * 1000.0 / NK);
  }
  double graph_us = median(gv);

  // transfers, 64MB
  const size_t SZ = 64u << 20;
  void *dev; CK(cudaMalloc(&dev, SZ));
  void *pg = malloc(SZ); memset(pg, 1, SZ);
  void *pin; CK(cudaMallocHost(&pin, SZ)); memset(pin, 1, SZ);
  auto bw = [&](void *host, bool h2d) {
    std::vector<double> v;
    for (int r = 0; r < 7; r++) {
      auto t1 = clk::now();
      if (h2d) CK(cudaMemcpy(dev, host, SZ, cudaMemcpyHostToDevice));
      else CK(cudaMemcpy(host, dev, SZ, cudaMemcpyDeviceToHost));
      v.push_back(SZ / (ms_since(t1) / 1000.0) / 1e9);
    }
    return median(v);
  };
  double h2d_pageable = bw(pg, true), h2d_pinned = bw(pin, true), d2h_pinned = bw(pin, false);

  // sgemm
  const int n = 2048;
  float *A, *B, *C; sgemm_setup(n, &A, &B, &C);
  cublasHandle_t h; cublasCreate(&h);
  float al = 1.f, be = 0.f;
  for (int i = 0; i < 3; i++) cublasSgemm(h, CUBLAS_OP_N, CUBLAS_OP_N, n, n, n, &al, A, n, B, n, &be, C, n);
  CK(cudaDeviceSynchronize());
  std::vector<double> gf;
  for (int i = 0; i < 10; i++) {
    t = clk::now();
    cublasSgemm(h, CUBLAS_OP_N, CUBLAS_OP_N, n, n, n, &al, A, n, B, n, &be, C, n);
    CK(cudaDeviceSynchronize());
    gf.push_back(2.0 * n * n * n / (ms_since(t) / 1000.0) / 1e9);
  }
  printf("{\"init_to_first_kernel_ms\":%.3f,\"jit_first_launch_ms\":%.3f,\"launch_latency_stream_us\":%.3f,"
         "\"launch_latency_graph_us\":%.3f,\"h2d_pageable_gbps\":%.3f,\"h2d_pinned_gbps\":%.3f,"
         "\"d2h_pinned_gbps\":%.3f,\"sgemm_gflops\":%.2f}\n",
         init_ms, jit_ms, stream_us, graph_us, h2d_pageable, h2d_pinned, d2h_pinned, median(gf));
  return 0;
}
