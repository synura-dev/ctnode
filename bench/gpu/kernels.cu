// 200 kernels, compiled to PTX compute_52 only (see Containerfile.gpubench) so the
// driver must JIT them for sm_61. Bodies are non-trivial so JIT time is measurable.
#define BODY(n)                                                              \
  int t = threadIdx.x + blockIdx.x * blockDim.x;                             \
  float x = a[t];                                                            \
  for (int i = 0; i < ((n) % 7) + 4; i++) {                                  \
    x = x * 1.0001f + sinf(x + i * 0.5f + (n)) * 0.1f;                       \
    x = fmaf(x, x, 0.3f) / (1.0f + fabsf(x));                                \
  }                                                                          \
  a[t] = x;
#define K(n) extern "C" __global__ void k##n(float *a) { BODY(n) }
#define K10(p) K(p##0) K(p##1) K(p##2) K(p##3) K(p##4) K(p##5) K(p##6) K(p##7) K(p##8) K(p##9)
K(0) K(1) K(2) K(3) K(4) K(5) K(6) K(7) K(8) K(9)
K10(1) K10(2) K10(3) K10(4) K10(5) K10(6) K10(7) K10(8) K10(9)
K10(10) K10(11) K10(12) K10(13) K10(14) K10(15) K10(16) K10(17) K10(18) K10(19)
