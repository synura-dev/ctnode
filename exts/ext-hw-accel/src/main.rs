use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use std::{env, fs, process, thread};

const MAX_FRAME_BYTES: usize = 2 * 1_048_576 + 65_536;
const MAX_PERFECT_LIMIT: u64 = 50_000_000;
const MAX_LL_P: u32 = 10_000;
const MAX_MAZE_CELLS: usize = 4_194_304; // 2048 x 2048
const MAX_VECTOR_ELEMENTS: usize = 64_000_000;
const DEFAULT_MAX_CONCURRENCY: usize = 2;
const BLOCK_SIZE: usize = 8192; // 8192 * 4 bytes (u32) = 32 KiB (fits in L1d cache)

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AppRequest {
    id: String,
    route: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    timeout_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct AppResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

#[derive(Debug, Deserialize)]
struct PerfectRequest {
    limit: u64,
}

#[derive(Debug, Deserialize)]
struct PerfectLlRequest {
    max_p: u32,
}

#[derive(Debug, Deserialize)]
struct MazeRequest {
    width: u32,
    height: u32,
    #[serde(default)]
    seed: u64,
}

fn default_vector_count() -> usize {
    100_000
}
fn default_vector_dim() -> usize {
    384
}
fn default_vector_iters() -> usize {
    5
}
fn default_vector_mode() -> String {
    "avx2".into()
}
fn default_vector_seed() -> u64 {
    42
}

#[derive(Debug, Deserialize)]
struct VectorBenchRequest {
    #[serde(default = "default_vector_count")]
    count: usize,
    #[serde(default = "default_vector_dim")]
    dim: usize,
    #[serde(default = "default_vector_iters")]
    iters: usize,
    #[serde(default = "default_vector_mode")]
    mode: String,
    #[serde(default = "default_vector_seed")]
    seed: u64,
}

struct ConcurrencyLimiter {
    in_flight: AtomicUsize,
    max: usize,
}

struct ConcurrencyGuard<'a>(&'a ConcurrencyLimiter);

impl Drop for ConcurrencyGuard<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ConcurrencyLimiter {
    fn new(max: usize) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            max: max.max(1),
        }
    }

    fn try_acquire(&self) -> Option<ConcurrencyGuard<'_>> {
        let mut cur = self.in_flight.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ConcurrencyGuard(self)),
                Err(next) => cur = next,
            }
        }
    }
}

#[inline]
fn isqrt_u64(n: u64) -> u64 {
    let mut x = (n as f64).sqrt() as u64;
    while (x + 1).saturating_mul(x + 1) <= n {
        x += 1;
    }
    while x.saturating_mul(x) > n {
        x -= 1;
    }
    x
}

/// V4 L1 32 KiB Segmented Divisor-Sum Sieve:
/// - Tracks (next_multiple, next_q) per divisor d to eliminate per-block divisions.
/// - 4x unrolled inner loop for small divisors d <= 64.
/// - Single-hit fast path when d >= seg_len (at most 1 multiple in block).
fn find_perfect(max_n: u64) -> Vec<u64> {
    if max_n < 6 {
        return Vec::new();
    }
    let max_n_u32 = max_n as u32;
    let max_limit = isqrt_u64(max_n) as usize;
    let mut state: Vec<(u32, u32)> = Vec::with_capacity(max_limit + 1);
    state.push((0, 0));
    state.push((0, 0));
    for d in 2..=max_limit {
        let d_u32 = d as u32;
        state.push((d_u32 * d_u32, d_u32));
    }

    let mut res = Vec::new();
    let mut buf = [0u32; BLOCK_SIZE];
    let mut lo: u32 = 2;

    while lo <= max_n_u32 {
        let hi = lo.saturating_add(BLOCK_SIZE as u32 - 1).min(max_n_u32);
        let len = (hi - lo + 1) as usize;

        // Every n >= 2 has 1 as a proper divisor
        buf[..len].fill(1);

        let limit = (isqrt_u64(hi as u64) as usize).min(max_limit);
        for d in 2..=limit {
            let entry = unsafe { state.get_unchecked_mut(d) };
            let next_n = entry.0;
            if next_n > hi {
                continue;
            }
            let mut idx = (next_n - lo) as usize;
            let mut q_u32 = entry.1;
            let d_u32 = d as u32;

            if q_u32 == d_u32 {
                // m == d*d: add d once
                unsafe {
                    *buf.get_unchecked_mut(idx) = buf.get_unchecked(idx).wrapping_add(d_u32);
                }
                idx += d;
                q_u32 += 1;
            }

            if d >= len {
                if idx < len {
                    unsafe {
                        *buf.get_unchecked_mut(idx) =
                            buf.get_unchecked(idx).wrapping_add(d_u32 + q_u32);
                    }
                    idx += d;
                    q_u32 += 1;
                }
            } else if d <= 64 {
                let mut val = d_u32 + q_u32;
                let d2 = d * 2;
                let d3 = d * 3;
                let d4 = d * 4;
                let limit_unroll = len.saturating_sub(d4 - 1);
                while idx < limit_unroll {
                    unsafe {
                        let p = buf.as_mut_ptr().add(idx);
                        *p = (*p).wrapping_add(val);
                        *p.add(d) = (*p.add(d)).wrapping_add(val + 1);
                        *p.add(d2) = (*p.add(d2)).wrapping_add(val + 2);
                        *p.add(d3) = (*p.add(d3)).wrapping_add(val + 3);
                    }
                    idx += d4;
                    val += 4;
                }
                while idx < len {
                    unsafe {
                        let p = buf.as_mut_ptr().add(idx);
                        *p = (*p).wrapping_add(val);
                    }
                    idx += d;
                    val += 1;
                }
                q_u32 = val - d_u32;
            } else {
                let mut val = d_u32 + q_u32;
                while idx < len {
                    unsafe {
                        let p = buf.as_mut_ptr().add(idx);
                        *p = (*p).wrapping_add(val);
                    }
                    idx += d;
                    val += 1;
                }
                q_u32 = val - d_u32;
            }

            entry.0 = lo + idx as u32;
            entry.1 = q_u32;
        }

        for i in 0..len {
            let n = lo + i as u32;
            if unsafe { *buf.get_unchecked(i) } == n {
                res.push(n as u64);
            }
        }

        lo = hi + 1;
    }

    res
}

const WALL_N: u8 = 1 << 0;
const WALL_E: u8 = 1 << 1;
const WALL_S: u8 = 1 << 2;
const WALL_W: u8 = 1 << 3;
const DFS_VISITED: u8 = 1 << 4;
const BFS_FWD: u8 = 1 << 5;
const BFS_BWD: u8 = 1 << 6;

#[inline(always)]
fn xorshift64star(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// V2: Generate a random perfect maze (iterative DFS) and compute shortest path
/// length from (0, 0) to (width-1, height-1) via Bidirectional BFS.
/// - 1-cell sentinel border ((W+2) x (H+2)) pre-marked DFS_VISITED: zero div/mod and zero bounds checks in DFS.
/// - Bidirectional BFS expanding the smaller frontier level-by-level; reuses DFS stack buffer.
fn solve_maze(width: u32, height: u32, seed: u64) -> u32 {
    let w = width as usize;
    let h = height as usize;
    let total = w * h;
    if total <= 1 {
        return 0;
    }

    let stride = w + 2;
    let padded_total = stride * (h + 2);
    let mut grid = vec![0u8; padded_total];

    // Pre-mark 1-cell sentinel border with DFS_VISITED
    grid[..stride].fill(DFS_VISITED);
    grid[(h + 1) * stride..padded_total].fill(DFS_VISITED);
    for r in 1..=h {
        let row_off = r * stride;
        unsafe {
            *grid.get_unchecked_mut(row_off) = DFS_VISITED;
            *grid.get_unchecked_mut(row_off + w + 1) = DFS_VISITED;
        }
    }

    let start = stride + 1;
    let target = h * stride + w;

    let mut buf = Vec::with_capacity(total);
    let mut rng = if seed == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        seed
    };

    // 1. Iterative DFS maze generation (no div/mod, no bounds checks)
    unsafe {
        *grid.get_unchecked_mut(start) = DFS_VISITED;
    }
    buf.push(start as u32);

    while let Some(&cur_u32) = buf.last() {
        let cur = cur_u32 as usize;
        let n_idx = cur - stride;
        let e_idx = cur + 1;
        let s_idx = cur + stride;
        let w_idx = cur - 1;

        let mut dirs = [0u8; 4];
        let mut count = 0usize;

        unsafe {
            if (*grid.get_unchecked(n_idx) & DFS_VISITED) == 0 {
                *dirs.get_unchecked_mut(count) = 0;
                count += 1;
            }
            if (*grid.get_unchecked(e_idx) & DFS_VISITED) == 0 {
                *dirs.get_unchecked_mut(count) = 1;
                count += 1;
            }
            if (*grid.get_unchecked(s_idx) & DFS_VISITED) == 0 {
                *dirs.get_unchecked_mut(count) = 2;
                count += 1;
            }
            if (*grid.get_unchecked(w_idx) & DFS_VISITED) == 0 {
                *dirs.get_unchecked_mut(count) = 3;
                count += 1;
            }
        }

        if count == 0 {
            buf.pop();
            continue;
        }

        let pick = if count == 1 {
            0
        } else {
            (((xorshift64star(&mut rng) >> 32) * (count as u64)) >> 32) as usize
        };
        let next = match unsafe { *dirs.get_unchecked(pick) } {
            0 => {
                unsafe {
                    *grid.get_unchecked_mut(cur) |= WALL_N;
                    *grid.get_unchecked_mut(n_idx) |= WALL_S | DFS_VISITED;
                }
                n_idx
            }
            1 => {
                unsafe {
                    *grid.get_unchecked_mut(cur) |= WALL_E;
                    *grid.get_unchecked_mut(e_idx) |= WALL_W | DFS_VISITED;
                }
                e_idx
            }
            2 => {
                unsafe {
                    *grid.get_unchecked_mut(cur) |= WALL_S;
                    *grid.get_unchecked_mut(s_idx) |= WALL_N | DFS_VISITED;
                }
                s_idx
            }
            _ => {
                unsafe {
                    *grid.get_unchecked_mut(cur) |= WALL_W;
                    *grid.get_unchecked_mut(w_idx) |= WALL_E | DFS_VISITED;
                }
                w_idx
            }
        };
        buf.push(next as u32);
    }

    // 2. Bidirectional BFS shortest path from `start` to `target`
    buf.clear();
    let mut fwd_cur = buf;
    let mut fwd_next: Vec<u32> = Vec::with_capacity(1024);
    let mut bwd_cur: Vec<u32> = Vec::with_capacity(1024);
    let mut bwd_next: Vec<u32> = Vec::with_capacity(1024);

    unsafe {
        *grid.get_unchecked_mut(start) |= BFS_FWD;
        *grid.get_unchecked_mut(target) |= BFS_BWD;
    }
    fwd_cur.push(start as u32);
    bwd_cur.push(target as u32);

    let mut fwd_dist = 0u32;
    let mut bwd_dist = 0u32;

    while !fwd_cur.is_empty() && !bwd_cur.is_empty() {
        let expand_fwd = fwd_cur.len() <= bwd_cur.len();
        let (cur_q, next_q, self_flag, other_flag) = if expand_fwd {
            (&mut fwd_cur, &mut fwd_next, BFS_FWD, BFS_BWD)
        } else {
            (&mut bwd_cur, &mut bwd_next, BFS_BWD, BFS_FWD)
        };

        next_q.clear();
        for &cur_u32 in cur_q.iter() {
            let cur = cur_u32 as usize;
            let cell = unsafe { *grid.get_unchecked(cur) };
            if (cell & WALL_N) != 0 {
                let nb = cur - stride;
                let g = unsafe { grid.get_unchecked_mut(nb) };
                if (*g & other_flag) != 0 {
                    return fwd_dist + bwd_dist + 1;
                }
                if (*g & self_flag) == 0 {
                    *g |= self_flag;
                    next_q.push(nb as u32);
                }
            }
            if (cell & WALL_E) != 0 {
                let nb = cur + 1;
                let g = unsafe { grid.get_unchecked_mut(nb) };
                if (*g & other_flag) != 0 {
                    return fwd_dist + bwd_dist + 1;
                }
                if (*g & self_flag) == 0 {
                    *g |= self_flag;
                    next_q.push(nb as u32);
                }
            }
            if (cell & WALL_S) != 0 {
                let nb = cur + stride;
                let g = unsafe { grid.get_unchecked_mut(nb) };
                if (*g & other_flag) != 0 {
                    return fwd_dist + bwd_dist + 1;
                }
                if (*g & self_flag) == 0 {
                    *g |= self_flag;
                    next_q.push(nb as u32);
                }
            }
            if (cell & WALL_W) != 0 {
                let nb = cur - 1;
                let g = unsafe { grid.get_unchecked_mut(nb) };
                if (*g & other_flag) != 0 {
                    return fwd_dist + bwd_dist + 1;
                }
                if (*g & self_flag) == 0 {
                    *g |= self_flag;
                    next_q.push(nb as u32);
                }
            }
        }

        if expand_fwd {
            fwd_dist += 1;
            std::mem::swap(&mut fwd_cur, &mut fwd_next);
        } else {
            bwd_dist += 1;
            std::mem::swap(&mut bwd_cur, &mut bwd_next);
        }
    }

    0
}

#[inline]
fn fill_unit_f32_vec(dst: &mut [f32], rng: &mut u64) {
    let mut norm_sq = 0.0f32;
    for x in dst.iter_mut() {
        // Uniform in [-1.0, 1.0]
        let bits = (xorshift64star(rng) >> 40) as u32; // 24-bit mantissa precision
        let v = (bits as f32) * (2.0 / 16_777_216.0) - 1.0;
        *x = v;
        norm_sq += v * v;
    }
    let inv_norm = if norm_sq > 0.0 {
        1.0 / norm_sq.sqrt()
    } else {
        1.0
    };
    for x in dst.iter_mut() {
        *x *= inv_norm;
    }
}

#[inline(never)]
fn dot_scalar(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len().min(b.len());
    let mut sum = 0.0f32;
    for i in 0..len {
        let av = std::hint::black_box(unsafe { *a.get_unchecked(i) });
        let bv = unsafe { *b.get_unchecked(i) };
        sum += av * bv;
    }
    sum
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2,fma")]
unsafe fn dot_avx2_fma(a: &[f32], b: &[f32]) -> f32 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let len = a.len().min(b.len());
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut i = 0usize;

    let mut acc0 = _mm256_setzero_ps();
    let mut acc1 = _mm256_setzero_ps();
    let mut acc2 = _mm256_setzero_ps();
    let mut acc3 = _mm256_setzero_ps();

    while i + 32 <= len {
        let a0 = _mm256_loadu_ps(pa.add(i));
        let b0 = _mm256_loadu_ps(pb.add(i));
        acc0 = _mm256_fmadd_ps(a0, b0, acc0);

        let a1 = _mm256_loadu_ps(pa.add(i + 8));
        let b1 = _mm256_loadu_ps(pb.add(i + 8));
        acc1 = _mm256_fmadd_ps(a1, b1, acc1);

        let a2 = _mm256_loadu_ps(pa.add(i + 16));
        let b2 = _mm256_loadu_ps(pb.add(i + 16));
        acc2 = _mm256_fmadd_ps(a2, b2, acc2);

        let a3 = _mm256_loadu_ps(pa.add(i + 24));
        let b3 = _mm256_loadu_ps(pb.add(i + 24));
        acc3 = _mm256_fmadd_ps(a3, b3, acc3);

        i += 32;
    }

    while i + 8 <= len {
        let a0 = _mm256_loadu_ps(pa.add(i));
        let b0 = _mm256_loadu_ps(pb.add(i));
        acc0 = _mm256_fmadd_ps(a0, b0, acc0);
        i += 8;
    }

    let sum01 = _mm256_add_ps(acc0, acc1);
    let sum23 = _mm256_add_ps(acc2, acc3);
    let sum256 = _mm256_add_ps(sum01, sum23);

    let hi = _mm256_extractf128_ps(sum256, 1);
    let lo = _mm256_castps256_ps128(sum256);
    let sum128 = _mm_add_ps(lo, hi);
    let shuf = _mm_movehdup_ps(sum128);
    let sums = _mm_add_ps(sum128, shuf);
    let shuf2 = _mm_movehl_ps(sums, sums);
    let mut total = _mm_cvtss_f32(_mm_add_ss(sums, shuf2));

    while i < len {
        total += *pa.add(i) * *pb.add(i);
        i += 1;
    }
    total
}

#[inline(never)]
fn dot_i8_scalar(a: &[i8], b: &[i8]) -> i32 {
    let len = a.len().min(b.len());
    let mut sum = 0i32;
    for i in 0..len {
        sum += (unsafe { *a.get_unchecked(i) } as i32) * (unsafe { *b.get_unchecked(i) } as i32);
    }
    sum
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn dot_i8_avx2(a: &[i8], b: &[i8]) -> i32 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let len = a.len().min(b.len());
    let pa = a.as_ptr() as *const __m256i;
    let pb = b.as_ptr() as *const __m256i;
    let ones16 = _mm256_set1_epi16(1);

    let mut acc0 = _mm256_setzero_si256();
    let mut acc1 = _mm256_setzero_si256();
    let mut i = 0usize;

    while i + 64 <= len {
        let va0 = _mm256_loadu_si256(pa.add(i / 32));
        let vb0 = _mm256_loadu_si256(pb.add(i / 32));
        let abs_a0 = _mm256_sign_epi8(va0, va0);
        let sgn_b0 = _mm256_sign_epi8(vb0, va0);
        let prod0 = _mm256_maddubs_epi16(abs_a0, sgn_b0);
        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(prod0, ones16));

        let va1 = _mm256_loadu_si256(pa.add(i / 32 + 1));
        let vb1 = _mm256_loadu_si256(pb.add(i / 32 + 1));
        let abs_a1 = _mm256_sign_epi8(va1, va1);
        let sgn_b1 = _mm256_sign_epi8(vb1, va1);
        let prod1 = _mm256_maddubs_epi16(abs_a1, sgn_b1);
        acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(prod1, ones16));

        i += 64;
    }

    while i + 32 <= len {
        let va0 = _mm256_loadu_si256(pa.add(i / 32));
        let vb0 = _mm256_loadu_si256(pb.add(i / 32));
        let abs_a0 = _mm256_sign_epi8(va0, va0);
        let sgn_b0 = _mm256_sign_epi8(vb0, va0);
        let prod0 = _mm256_maddubs_epi16(abs_a0, sgn_b0);
        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(prod0, ones16));
        i += 32;
    }

    let sum256 = _mm256_add_epi32(acc0, acc1);
    let hi = _mm256_extracti128_si256(sum256, 1);
    let lo = _mm256_castsi256_si128(sum256);
    let sum128 = _mm_add_epi32(lo, hi);
    let hi64 = _mm_unpackhi_epi64(sum128, sum128);
    let sum64 = _mm_add_epi32(sum128, hi64);
    let hi32 = _mm_shuffle_epi32(sum64, 1);
    let mut total = _mm_cvtsi128_si32(_mm_add_epi32(sum64, hi32));

    while i < len {
        total += (*a.get_unchecked(i) as i32) * (*b.get_unchecked(i) as i32);
        i += 1;
    }
    total
}

struct VectorBenchResult {
    mode: &'static str,
    used_simd: bool,
    best_idx: usize,
    best_score: f32,
    compute_ms: f64,
    total_compute_ms: f64,
    vectors_per_sec: f64,
    bandwidth_gb_s: f64,
    bytes_per_scan: usize,
}

fn run_vector_bench(
    count: usize,
    dim: usize,
    iters: usize,
    mode: &str,
    seed: u64,
) -> Result<VectorBenchResult, String> {
    let mut rng = if seed == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        seed
    };

    match mode {
        "scalar" | "avx2" => {
            let mut query = vec![0.0f32; dim];
            fill_unit_f32_vec(&mut query, &mut rng);

            let mut data = vec![0.0f32; count * dim];
            for v in data.chunks_exact_mut(dim) {
                fill_unit_f32_vec(v, &mut rng);
            }

            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            let use_avx2 = mode == "avx2"
                && std::is_x86_feature_detected!("avx2")
                && std::is_x86_feature_detected!("fma");
            #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
            let use_avx2 = false;

            let t0 = Instant::now();
            let mut best_idx = 0usize;
            let mut best_score = f32::NEG_INFINITY;

            for _ in 0..iters {
                let mut cur_idx = 0usize;
                let mut cur_best = f32::NEG_INFINITY;
                for (idx, v) in data.chunks_exact(dim).enumerate() {
                    let s = if use_avx2 {
                        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                        unsafe {
                            dot_avx2_fma(v, &query)
                        }
                        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
                        {
                            dot_scalar(v, &query)
                        }
                    } else {
                        dot_scalar(v, &query)
                    };
                    if s > cur_best {
                        cur_best = s;
                        cur_idx = idx;
                    }
                }
                best_idx = std::hint::black_box(cur_idx);
                best_score = std::hint::black_box(cur_best);
            }

            let total_sec = t0.elapsed().as_secs_f64();
            let avg_sec = total_sec / (iters as f64);
            let bytes_per_scan = count * dim * std::mem::size_of::<f32>();

            Ok(VectorBenchResult {
                mode: if mode == "avx2" { "avx2" } else { "scalar" },
                used_simd: use_avx2,
                best_idx,
                best_score,
                compute_ms: avg_sec * 1000.0,
                total_compute_ms: total_sec * 1000.0,
                vectors_per_sec: (count as f64) / (avg_sec * 1e6),
                bandwidth_gb_s: (bytes_per_scan as f64) / (avg_sec * 1e9),
                bytes_per_scan,
            })
        }
        "int8_avx2" => {
            // Quantize unit-norm f32 vectors into i8 in [-127, 127] without holding the full f32 matrix in RAM.
            let q_scale = 127.0f32 * ((dim as f32) / 3.0).sqrt();
            let quantize = |src: &[f32], dst: &mut [i8]| {
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    *d = (s * q_scale).round().clamp(-127.0, 127.0) as i8;
                }
            };

            let mut tmp = vec![0.0f32; dim];
            fill_unit_f32_vec(&mut tmp, &mut rng);
            let mut query_i8 = vec![0i8; dim];
            quantize(&tmp, &mut query_i8);

            let mut data_i8 = vec![0i8; count * dim];
            for v in data_i8.chunks_exact_mut(dim) {
                fill_unit_f32_vec(&mut tmp, &mut rng);
                quantize(&tmp, v);
            }
            drop(tmp);

            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            let use_avx2 = std::is_x86_feature_detected!("avx2");
            #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
            let use_avx2 = false;

            let t0 = Instant::now();
            let mut best_idx = 0usize;
            let mut best_raw = i32::MIN;

            for _ in 0..iters {
                let mut cur_idx = 0usize;
                let mut cur_best = i32::MIN;
                for (idx, v) in data_i8.chunks_exact(dim).enumerate() {
                    let s = if use_avx2 {
                        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                        unsafe {
                            dot_i8_avx2(v, &query_i8)
                        }
                        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
                        {
                            dot_i8_scalar(v, &query_i8)
                        }
                    } else {
                        dot_i8_scalar(v, &query_i8)
                    };
                    if s > cur_best {
                        cur_best = s;
                        cur_idx = idx;
                    }
                }
                best_idx = std::hint::black_box(cur_idx);
                best_raw = std::hint::black_box(cur_best);
            }

            let total_sec = t0.elapsed().as_secs_f64();
            let avg_sec = total_sec / (iters as f64);
            let bytes_per_scan = count * dim * std::mem::size_of::<i8>();
            let best_score = (best_raw as f32) / (q_scale * q_scale);

            Ok(VectorBenchResult {
                mode: "int8_avx2",
                used_simd: use_avx2,
                best_idx,
                best_score,
                compute_ms: avg_sec * 1000.0,
                total_compute_ms: total_sec * 1000.0,
                vectors_per_sec: (count as f64) / (avg_sec * 1e6),
                bandwidth_gb_s: (bytes_per_scan as f64) / (avg_sec * 1e9),
                bytes_per_scan,
            })
        }
        other => Err(format!(
            "unsupported mode '{other}' (expected scalar|avx2|int8_avx2)"
        )),
    }
}

/// Lucas-Lehmer primality test for Mersenne number M_p = 2^p - 1 (fast u64/u128 path, p <= 61).
/// Uses Mersenne bit-shift & mask reduction: (sq & m) + (sq >> p) with zero `div` instructions.
#[inline]
fn lucas_lehmer_u64(p: u32) -> bool {
    if p == 2 {
        return true;
    }
    let m: u64 = (1u64 << p) - 1;
    let m128: u128 = m as u128;
    let mut s: u64 = 4;
    for _ in 0..(p - 2) {
        let sq: u128 = (s as u128) * (s as u128);
        let mut r: u128 = (sq & m128) + (sq >> p);
        if r >= m128 {
            r -= m128;
        }
        let r64 = r as u64;
        s = if r64 >= 2 { r64 - 2 } else { r64 + m - 2 };
    }
    s == 0
}

/// Fast modular exponentiation: (base^exp) % modulus for modulus < 2^32 (no u128 needed).
#[inline]
fn pow_mod_u64(mut base: u64, mut exp: u32, modulus: u64) -> u64 {
    let mut res = 1u64;
    base %= modulus;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = (res * base) % modulus;
        }
        base = (base * base) % modulus;
        exp >>= 1;
    }
    res
}

/// Mersenne trial factoring for prime p > 61.
/// Any prime factor q of 2^p - 1 has the form q = 2*k*p + 1 with q ≡ 1 or 7 (mod 8).
/// If 2^p ≡ 1 (mod q) for any q < 2^p - 1, then 2^p - 1 is definitely composite.
#[inline]
fn has_small_mersenne_factor(p: u32) -> bool {
    let step = 2u64 * (p as u64);
    let mut q = step + 1;
    for _ in 0..250 {
        let mod8 = q & 7;
        if (mod8 == 1 || mod8 == 7)
            && q % 3 != 0
            && q % 5 != 0
            && q % 7 != 0
            && q % 11 != 0
            && q % 13 != 0
        {
            if pow_mod_u64(2, p, q) == 1 {
                return true;
            }
        }
        q += step;
    }
    false
}

const KARATSUBA_THRESHOLD: usize = 24;

/// Symmetric schoolbook squaring: out[..2*n] = a[..n]^2 (bounds-check-free inner loops).
#[inline]
fn square_schoolbook(a: &[u64], out: &mut [u64]) {
    let n = a.len();
    out[..2 * n].fill(0);
    let ap = a.as_ptr();
    let op = out.as_mut_ptr();

    unsafe {
        // Off-diagonal terms (i < j)
        for i in 0..n {
            let ai = *ap.add(i) as u128;
            if ai == 0 {
                continue;
            }
            let mut carry = 0u128;
            for j in (i + 1)..n {
                let p = op.add(i + j);
                let v = (*p as u128) + ai * (*ap.add(j) as u128) + carry;
                *p = v as u64;
                carry = v >> 64;
            }
            let mut k = i + n;
            while carry > 0 {
                let p = op.add(k);
                let v = (*p as u128) + carry;
                *p = v as u64;
                carry = v >> 64;
                k += 1;
            }
        }

        // Double off-diagonal sum
        let mut bit_carry = 0u64;
        for i in 0..(2 * n) {
            let p = op.add(i);
            let x = *p;
            let next_carry = x >> 63;
            *p = (x << 1) | bit_carry;
            bit_carry = next_carry;
        }

        // Add diagonal terms a[i]^2
        let mut carry = 0u128;
        for i in 0..n {
            let ai = *ap.add(i) as u128;
            let sq = ai * ai;
            let p0 = op.add(2 * i);
            let p1 = op.add(2 * i + 1);
            let lo = (*p0 as u128) + (sq as u64 as u128) + carry;
            *p0 = lo as u64;
            let hi = (*p1 as u128) + (sq >> 64) + (lo >> 64);
            *p1 = hi as u64;
            carry = hi >> 64;
        }
    }
}

/// Karatsuba squaring: out[..2*n] = a[..n]^2, falling back to schoolbook when n < KARATSUBA_THRESHOLD.
fn square_karatsuba(a: &[u64], out: &mut [u64], scratch: &mut [u64]) {
    let n = a.len();
    if n < KARATSUBA_THRESHOLD {
        square_schoolbook(a, out);
        return;
    }

    let m = n / 2;
    let h = n - m;
    let lo = &a[..m];
    let hi = &a[m..];

    // z0 = lo^2 in out[..2*m], z2 = hi^2 in out[2*m..2*n]
    {
        let (out_lo, out_hi) = out[..2 * n].split_at_mut(2 * m);
        square_karatsuba(lo, out_lo, scratch);
        square_karatsuba(hi, out_hi, scratch);
    }

    // sum = lo + hi in scratch[..h + 1]
    let (sum_buf, rest) = scratch.split_at_mut(h + 1);
    let mut carry = 0u128;
    for i in 0..m {
        let v = (lo[i] as u128) + (hi[i] as u128) + carry;
        sum_buf[i] = v as u64;
        carry = v >> 64;
    }
    if h > m {
        let v = (hi[m] as u128) + carry;
        sum_buf[m] = v as u64;
        carry = v >> 64;
    }
    sum_buf[h] = carry as u64;
    let s_len = if carry != 0 { h + 1 } else { h };

    // z1 = sum^2 in rest[..2*s_len]
    let (z1, next_scratch) = rest.split_at_mut(2 * s_len);
    square_karatsuba(&sum_buf[..s_len], z1, next_scratch);

    // z1 -= z0 (out[..2*m])
    let mut borrow = false;
    for i in 0..(2 * m) {
        let (v1, b1) = z1[i].overflowing_sub(out[i]);
        let (v2, b2) = v1.overflowing_sub(borrow as u64);
        z1[i] = v2;
        borrow = b1 || b2;
    }
    let mut idx = 2 * m;
    while borrow && idx < z1.len() {
        let (v, b) = z1[idx].overflowing_sub(1);
        z1[idx] = v;
        borrow = b;
        idx += 1;
    }

    // z1 -= z2 (out[2*m..2*n])
    borrow = false;
    for i in 0..(2 * h) {
        let (v1, b1) = z1[i].overflowing_sub(out[2 * m + i]);
        let (v2, b2) = v1.overflowing_sub(borrow as u64);
        z1[i] = v2;
        borrow = b1 || b2;
    }
    idx = 2 * h;
    while borrow && idx < z1.len() {
        let (v, b) = z1[idx].overflowing_sub(1);
        z1[idx] = v;
        borrow = b;
        idx += 1;
    }

    // out[m..2*n] += z1
    let add_len = z1.len().min(2 * n - m);
    let mut c = 0u128;
    for i in 0..add_len {
        let v = (out[m + i] as u128) + (z1[i] as u128) + c;
        out[m + i] = v as u64;
        c = v >> 64;
    }
    let mut k = m + add_len;
    while c > 0 && k < 2 * n {
        let v = (out[k] as u128) + c;
        out[k] = v as u64;
        c = v >> 64;
        k += 1;
    }
}

/// Lucas-Lehmer primality test for M_p = 2^p - 1 (BigUint Vec<u64> path, p > 61).
/// Uses Karatsuba squaring (falling back to symmetric schoolbook for < 24 limbs)
/// + Mersenne bit-shift & mask reduction (zero `div`, zero heap allocations inside the loop).
fn lucas_lehmer_big(p: u32) -> bool {
    let p_usize = p as usize;
    let n = (p_usize + 63) / 64;
    let rem_bits = p_usize % 64;
    let top_mask: u64 = if rem_bits == 0 {
        u64::MAX
    } else {
        (1u64 << rem_bits) - 1
    };

    let mut s = vec![0u64; n];
    let mut prod = vec![0u64; 2 * n];
    let mut scratch = if n >= KARATSUBA_THRESHOLD {
        vec![0u64; 6 * n + 64]
    } else {
        Vec::new()
    };
    s[0] = 4;

    for _ in 0..(p - 2) {
        // 1. Squaring: Karatsuba for n >= 24, symmetric schoolbook for n < 24
        square_karatsuba(&s, &mut prod, &mut scratch);

        // 2. Mersenne reduction: s = (prod & (2^p - 1)) + (prod >> p)
        let mut red_carry = 0u128;
        if rem_bits == 0 {
            for i in 0..n {
                let sum = (prod[i] as u128) + (prod[n + i] as u128) + red_carry;
                s[i] = sum as u64;
                red_carry = sum >> 64;
            }
        } else {
            let inv_shift = 64 - rem_bits;
            for i in 0..n {
                let lo_i = if i == n - 1 {
                    prod[i] & top_mask
                } else {
                    prod[i]
                };
                let idx = (n - 1) + i;
                let a = prod[idx] >> rem_bits;
                let b = if idx + 1 < 2 * n {
                    prod[idx + 1] << inv_shift
                } else {
                    0
                };
                let hi_i = a | b;
                let sum = (lo_i as u128) + (hi_i as u128) + red_carry;
                s[i] = sum as u64;
                red_carry = sum >> 64;
            }
        }

        let overflow = if rem_bits == 0 {
            red_carry as u64
        } else {
            let ov = s[n - 1] >> rem_bits;
            s[n - 1] &= top_mask;
            ov
        };
        if overflow != 0 {
            let mut c = overflow as u128;
            for limb in s.iter_mut() {
                let v = (*limb as u128) + c;
                *limb = v as u64;
                c = v >> 64;
                if c == 0 {
                    break;
                }
            }
        }

        // 3. Subtract 2 mod (2^p - 1)
        if s[0] >= 2 {
            s[0] -= 2;
        } else {
            let mut has_upper = false;
            for limb in &s[1..n] {
                if *limb != 0 {
                    has_upper = true;
                    break;
                }
            }
            if has_upper {
                let (v, mut borrow) = s[0].overflowing_sub(2);
                s[0] = v;
                for limb in &mut s[1..n] {
                    if !borrow {
                        break;
                    }
                    let (nv, nb) = limb.overflowing_sub(1);
                    *limb = nv;
                    borrow = nb;
                }
            } else {
                // s is 0 or 1 -> (2^p - 1) - (2 - s0)
                let s0 = s[0];
                for limb in &mut s[0..(n - 1)] {
                    *limb = u64::MAX;
                }
                s[n - 1] = top_mask;
                s[0] = u64::MAX - (2 - s0);
            }
        }
    }

    let all_zero = s.iter().all(|&x| x == 0);
    if all_zero {
        return true;
    }
    s[0..(n - 1)].iter().all(|&x| x == u64::MAX) && s[n - 1] == top_mask
}

#[derive(Debug, Serialize)]
struct PerfectLlEntry {
    rank: usize,
    p: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    perfect: Option<String>,
    digits: u32,
}

fn find_perfect_ll(max_p: u32) -> Vec<PerfectLlEntry> {
    if max_p < 2 {
        return Vec::new();
    }
    let limit = max_p as usize;
    let mut is_prime = vec![true; limit + 1];
    is_prime[0] = false;
    is_prime[1] = false;
    let mut i = 2usize;
    while i * i <= limit {
        if is_prime[i] {
            let mut j = i * i;
            while j <= limit {
                is_prime[j] = false;
                j += i;
            }
        }
        i += 1;
    }

    let mut out = Vec::new();
    for p in 2..=max_p {
        if !is_prime[p as usize] {
            continue;
        }
        let ok = if p <= 61 {
            lucas_lehmer_u64(p)
        } else if has_small_mersenne_factor(p) {
            false
        } else {
            lucas_lehmer_big(p)
        };
        if ok {
            let rank = out.len() + 1;
            let perfect = if p <= 31 {
                let val: u64 = (1u64 << (p - 1)) * ((1u64 << p) - 1);
                Some(val.to_string())
            } else {
                None
            };
            let digits = (((2 * p - 1) as f64) * std::f64::consts::LOG10_2).floor() as u32 + 1;
            out.push(PerfectLlEntry {
                rank,
                p,
                perfect,
                digits,
            });
        }
    }
    out
}

fn json_resp(status: u16, val: serde_json::Value) -> AppResponse {
    AppResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: B64.encode(val.to_string().as_bytes()),
    }
}

fn dispatch(req: AppRequest, limiter: &ConcurrencyLimiter) -> AppResponse {
    match req.route.as_str() {
        "GET /health" => json_resp(200, serde_json::json!({ "status": "ok", "ext": "hw-accel" })),
        "POST /v1/perfect" => {
            let _guard = match limiter.try_acquire() {
                Some(g) => g,
                None => {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "too many concurrent requests" }),
                    );
                }
            };
            let raw = match B64.decode(req.body.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    return json_resp(400, serde_json::json!({ "error": format!("bad base64: {e}") }));
                }
            };
            let parsed: PerfectRequest = match serde_json::from_slice(&raw) {
                Ok(p) => p,
                Err(e) => {
                    return json_resp(400, serde_json::json!({ "error": format!("invalid json: {e}") }));
                }
            };
            if parsed.limit > MAX_PERFECT_LIMIT {
                return json_resp(
                    400,
                    serde_json::json!({
                        "error": format!("limit {} exceeds max {}", parsed.limit, MAX_PERFECT_LIMIT)
                    }),
                );
            }
            let t0 = Instant::now();
            let perfect = find_perfect(parsed.limit);
            let compute_ms = t0.elapsed().as_secs_f64() * 1000.0;
            json_resp(
                200,
                serde_json::json!({
                    "limit": parsed.limit,
                    "perfect": perfect,
                    "count": perfect.len(),
                    "compute_ms": (compute_ms * 1000.0).round() / 1000.0
                }),
            )
        }
        "POST /v1/perfect_ll" => {
            let _guard = match limiter.try_acquire() {
                Some(g) => g,
                None => {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "too many concurrent requests" }),
                    );
                }
            };
            let raw = match B64.decode(req.body.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    return json_resp(400, serde_json::json!({ "error": format!("bad base64: {e}") }));
                }
            };
            let parsed: PerfectLlRequest = match serde_json::from_slice(&raw) {
                Ok(p) => p,
                Err(e) => {
                    return json_resp(400, serde_json::json!({ "error": format!("invalid json: {e}") }));
                }
            };
            if parsed.max_p > MAX_LL_P {
                return json_resp(
                    400,
                    serde_json::json!({
                        "error": format!("max_p {} exceeds max {}", parsed.max_p, MAX_LL_P)
                    }),
                );
            }
            let t0 = Instant::now();
            let entries = find_perfect_ll(parsed.max_p);
            let compute_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let mersenne_primes: Vec<u32> = entries.iter().map(|e| e.p).collect();
            json_resp(
                200,
                serde_json::json!({
                    "max_p": parsed.max_p,
                    "mersenne_primes": mersenne_primes,
                    "results": entries,
                    "count": entries.len(),
                    "compute_ms": (compute_ms * 1000.0).round() / 1000.0
                }),
            )
        }
        "POST /v1/maze" => {
            let _guard = match limiter.try_acquire() {
                Some(g) => g,
                None => {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "too many concurrent requests" }),
                    );
                }
            };
            let raw = match B64.decode(req.body.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    return json_resp(400, serde_json::json!({ "error": format!("bad base64: {e}") }));
                }
            };
            let parsed: MazeRequest = match serde_json::from_slice(&raw) {
                Ok(p) => p,
                Err(e) => {
                    return json_resp(400, serde_json::json!({ "error": format!("invalid json: {e}") }));
                }
            };
            let cells = (parsed.width as usize).saturating_mul(parsed.height as usize);
            if parsed.width == 0 || parsed.height == 0 || cells > MAX_MAZE_CELLS {
                return json_resp(
                    400,
                    serde_json::json!({
                        "error": format!("invalid maze dimensions {}x{} (max {} cells)", parsed.width, parsed.height, MAX_MAZE_CELLS)
                    }),
                );
            }
            let t0 = Instant::now();
            let shortest_path_len = solve_maze(parsed.width, parsed.height, parsed.seed);
            let compute_ms = t0.elapsed().as_secs_f64() * 1000.0;
            json_resp(
                200,
                serde_json::json!({
                    "width": parsed.width,
                    "height": parsed.height,
                    "seed": parsed.seed,
                    "cells": cells,
                    "shortest_path_len": shortest_path_len,
                    "compute_ms": (compute_ms * 1000.0).round() / 1000.0
                }),
            )
        }
        "POST /v1/vector_bench" => {
            let _guard = match limiter.try_acquire() {
                Some(g) => g,
                None => {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "too many concurrent requests" }),
                    );
                }
            };
            let raw = match B64.decode(req.body.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    return json_resp(
                        400,
                        serde_json::json!({ "error": format!("bad base64: {e}") }),
                    );
                }
            };
            let parsed: VectorBenchRequest = match serde_json::from_slice(&raw) {
                Ok(p) => p,
                Err(e) => {
                    return json_resp(
                        400,
                        serde_json::json!({ "error": format!("invalid json: {e}") }),
                    );
                }
            };
            let elems = parsed.count.saturating_mul(parsed.dim);
            if parsed.count == 0
                || parsed.dim == 0
                || parsed.iters == 0
                || parsed.iters > 100
                || elems > MAX_VECTOR_ELEMENTS
            {
                return json_resp(
                    400,
                    serde_json::json!({
                        "error": format!(
                            "invalid vector_bench params count={} dim={} iters={} (max count*dim={})",
                            parsed.count, parsed.dim, parsed.iters, MAX_VECTOR_ELEMENTS
                        )
                    }),
                );
            }
            match run_vector_bench(
                parsed.count,
                parsed.dim,
                parsed.iters,
                &parsed.mode,
                parsed.seed,
            ) {
                Ok(r) => json_resp(
                    200,
                    serde_json::json!({
                        "mode": r.mode,
                        "used_simd": r.used_simd,
                        "count": parsed.count,
                        "dim": parsed.dim,
                        "iters": parsed.iters,
                        "seed": parsed.seed,
                        "best_idx": r.best_idx,
                        "best_score": (r.best_score as f64 * 1e6).round() / 1e6,
                        "compute_ms": (r.compute_ms * 1000.0).round() / 1000.0,
                        "total_compute_ms": (r.total_compute_ms * 1000.0).round() / 1000.0,
                        "vectors_per_sec": (r.vectors_per_sec * 1000.0).round() / 1000.0,
                        "bandwidth_gb_s": (r.bandwidth_gb_s * 1000.0).round() / 1000.0,
                        "bytes_per_scan": r.bytes_per_scan
                    }),
                ),
                Err(e) => json_resp(400, serde_json::json!({ "error": e })),
            }
        }
        _ => json_resp(
            404,
            serde_json::json!({ "error": format!("unknown route: {}", req.route) }),
        ),
    }
}

fn handle(mut stream: UnixStream, limiter: &ConcurrencyLimiter) -> io::Result<()> {
    let reader = BufReader::new(stream.try_clone()?);
    let mut line = Vec::new();
    let n = reader
        .take((MAX_FRAME_BYTES as u64) + 1)
        .read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(()); // Empty health probe
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    let resp = match std::str::from_utf8(&line)
        .ok()
        .and_then(|s| serde_json::from_str::<AppRequest>(s).ok())
    {
        Some(req) => dispatch(req, limiter),
        None => json_resp(400, serde_json::json!({ "error": "invalid AppRequest" })),
    };
    let mut out = serde_json::to_string(&resp).unwrap();
    out.push('\n');
    stream.write_all(out.as_bytes())
}

fn parse_args() -> (String, usize) {
    let mut sock = env::var("CTNODE_EXT_SOCK").ok();
    let mut max_concurrency = DEFAULT_MAX_CONCURRENCY;
    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" if i + 1 < args.len() => {
                sock = Some(args[i + 1].clone());
                i += 2;
            }
            "--max-concurrency" if i + 1 < args.len() => {
                max_concurrency = args[i + 1].parse().unwrap_or(DEFAULT_MAX_CONCURRENCY);
                i += 2;
            }
            _ => i += 1,
        }
    }
    let sock = sock.unwrap_or_else(|| {
        eprintln!("missing --socket or CTNODE_EXT_SOCK");
        process::exit(2);
    });
    (sock, max_concurrency)
}

fn main() {
    let (sock, max_concurrency) = parse_args();
    let path = Path::new(&sock);
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path).expect("bind UDS");
    let limiter = Arc::new(ConcurrencyLimiter::new(max_concurrency));
    for stream in listener.incoming().flatten() {
        let lim = Arc::clone(&limiter);
        thread::spawn(move || {
            let _ = handle(stream, &lim);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perfect_numbers_small() {
        assert_eq!(find_perfect(0), Vec::<u64>::new());
        assert_eq!(find_perfect(5), Vec::<u64>::new());
        assert_eq!(find_perfect(6), vec![6]);
        assert_eq!(find_perfect(10_000), vec![6, 28, 496, 8128]);
    }

    #[test]
    fn maze_solve_basic_and_deterministic() {
        assert_eq!(solve_maze(1, 1, 42), 0);
        assert_eq!(solve_maze(1, 5, 42), 4);
        assert_eq!(solve_maze(5, 1, 42), 4);
        let d1 = solve_maze(64, 64, 12345);
        let d2 = solve_maze(64, 64, 12345);
        assert_eq!(d1, d2);
        assert!(d1 >= 126); // Manhattan distance (63 + 63)
        assert!(d1 < 64 * 64);
    }

    #[test]
    fn maze_dispatch_and_validation() {
        let limiter = ConcurrencyLimiter::new(2);
        let ok = dispatch(
            AppRequest {
                id: "m1".into(),
                route: "POST /v1/maze".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"width":32,"height":32,"seed":42}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(ok.status, 200);
        let body: serde_json::Value =
            serde_json::from_slice(&B64.decode(ok.body).unwrap()).unwrap();
        assert_eq!(body["width"], 32);
        assert_eq!(body["height"], 32);
        assert_eq!(body["cells"], 1024);
        assert!(body["shortest_path_len"].as_u64().unwrap() >= 62);

        let too_big = dispatch(
            AppRequest {
                id: "m2".into(),
                route: "POST /v1/maze".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"width":2049,"height":2049,"seed":1}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(too_big.status, 400);

        let zero_dim = dispatch(
            AppRequest {
                id: "m3".into(),
                route: "POST /v1/maze".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"width":0,"height":10,"seed":1}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(zero_dim.status, 400);
    }

    #[test]
    fn health_and_perfect_dispatch() {
        let limiter = ConcurrencyLimiter::new(2);
        let h = dispatch(
            AppRequest {
                id: "1".into(),
                route: "GET /health".into(),
                headers: Vec::new(),
                body: String::new(),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(h.status, 200);
        let hbody: serde_json::Value =
            serde_json::from_slice(&B64.decode(h.body).unwrap()).unwrap();
        assert_eq!(hbody["status"], "ok");

        let p = dispatch(
            AppRequest {
                id: "2".into(),
                route: "POST /v1/perfect".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"limit":10000}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(p.status, 200);
        let pbody: serde_json::Value =
            serde_json::from_slice(&B64.decode(p.body).unwrap()).unwrap();
        assert_eq!(pbody["perfect"], serde_json::json!([6, 28, 496, 8128]));
        assert_eq!(pbody["count"], 4);

        let too_big = dispatch(
            AppRequest {
                id: "3".into(),
                route: "POST /v1/perfect".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"limit":50000001}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(too_big.status, 400);

        let not_found = dispatch(
            AppRequest {
                id: "4".into(),
                route: "GET /nope".into(),
                headers: Vec::new(),
                body: String::new(),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(not_found.status, 404);
    }

    #[test]
    fn concurrency_limit_returns_429() {
        let limiter = ConcurrencyLimiter::new(1);
        let _held = limiter.try_acquire().expect("first acquire");
        let resp = dispatch(
            AppRequest {
                id: "5".into(),
                route: "POST /v1/perfect".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"limit":100}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(resp.status, 429);
    }

    #[test]
    fn uds_roundtrip() {
        let sock = format!("/tmp/ctnode-hw-accel-test-{}.sock", process::id());
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let limiter = Arc::new(ConcurrencyLimiter::new(2));

        let lim_bg = Arc::clone(&limiter);
        let server = thread::spawn(move || {
            for stream in listener.incoming().take(3).flatten() {
                let _ = handle(stream, &lim_bg);
            }
        });

        // 1. Empty health probe
        {
            let _s = UnixStream::connect(&sock).unwrap();
        }

        // 2. GET /health
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            let req = AppRequest {
                id: "h1".into(),
                route: "GET /health".into(),
                headers: Vec::new(),
                body: String::new(),
                timeout_ms: 1000,
            };
            let mut line = serde_json::to_string(&req).unwrap();
            line.push('\n');
            s.write_all(line.as_bytes()).unwrap();
            let mut r = BufReader::new(s);
            let mut resp_line = String::new();
            r.read_line(&mut resp_line).unwrap();
            let resp: AppResponse = serde_json::from_str(&resp_line).unwrap();
            assert_eq!(resp.status, 200);
        }

        // 3. POST /v1/perfect
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            let req = AppRequest {
                id: "p1".into(),
                route: "POST /v1/perfect".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"limit":10000}"#),
                timeout_ms: 5000,
            };
            let mut line = serde_json::to_string(&req).unwrap();
            line.push('\n');
            s.write_all(line.as_bytes()).unwrap();
            let mut r = BufReader::new(s);
            let mut resp_line = String::new();
            r.read_line(&mut resp_line).unwrap();
            let resp: AppResponse = serde_json::from_str(&resp_line).unwrap();
            assert_eq!(resp.status, 200);
            let body: serde_json::Value =
                serde_json::from_slice(&B64.decode(resp.body).unwrap()).unwrap();
            assert_eq!(body["perfect"], serde_json::json!([6, 28, 496, 8128]));
        }

        server.join().unwrap();
        let _ = fs::remove_file(&sock);
    }

    #[test]
    fn vector_bench_scalar_avx2_parity_and_int8() {
        let r_scalar = run_vector_bench(1_000, 384, 2, "scalar", 42).unwrap();
        let r_avx2 = run_vector_bench(1_000, 384, 2, "avx2", 42).unwrap();
        let r_i8 = run_vector_bench(1_000, 384, 2, "int8_avx2", 42).unwrap();

        assert_eq!(r_scalar.best_idx, r_avx2.best_idx);
        assert!(
            (r_scalar.best_score - r_avx2.best_score).abs() < 1e-4,
            "scalar={} avx2={}",
            r_scalar.best_score,
            r_avx2.best_score
        );
        // Quantized int8 should agree closely on top-1 score
        assert!(
            (r_scalar.best_score - r_i8.best_score).abs() < 0.05,
            "scalar={} int8={}",
            r_scalar.best_score,
            r_i8.best_score
        );
        assert_eq!(r_scalar.bytes_per_scan, 1_000 * 384 * 4);
        assert_eq!(r_i8.bytes_per_scan, 1_000 * 384);
    }

    #[test]
    fn vector_bench_dispatch_and_validation() {
        let limiter = ConcurrencyLimiter::new(2);
        let ok = dispatch(
            AppRequest {
                id: "vb1".into(),
                route: "POST /v1/vector_bench".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"count":256,"dim":384,"iters":2,"mode":"avx2","seed":7}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(ok.status, 200);
        let body: serde_json::Value =
            serde_json::from_slice(&B64.decode(ok.body).unwrap()).unwrap();
        assert_eq!(body["mode"], "avx2");
        assert_eq!(body["count"], 256);
        assert_eq!(body["dim"], 384);

        let too_big = dispatch(
            AppRequest {
                id: "vb2".into(),
                route: "POST /v1/vector_bench".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"count":200000,"dim":384,"iters":1,"mode":"avx2"}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(too_big.status, 400);

        let bad_mode = dispatch(
            AppRequest {
                id: "vb3".into(),
                route: "POST /v1/vector_bench".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"count":100,"dim":384,"iters":1,"mode":"gpu"}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(bad_mode.status, 400);
    }

    #[test]
    fn perfect_ll_31_and_127() {
        let r31 = find_perfect_ll(31);
        let p31: Vec<u32> = r31.iter().map(|e| e.p).collect();
        assert_eq!(p31, vec![2, 3, 5, 7, 13, 17, 19, 31]);
        assert_eq!(r31[6].perfect.as_deref(), Some("137438691328"));
        assert_eq!(r31[6].digits, 12);
        assert_eq!(r31[7].perfect.as_deref(), Some("2305843008139952128"));
        assert_eq!(r31[7].digits, 19);

        let r127 = find_perfect_ll(127);
        let p127: Vec<u32> = r127.iter().map(|e| e.p).collect();
        assert_eq!(
            p127,
            vec![2, 3, 5, 7, 13, 17, 19, 31, 61, 89, 107, 127]
        );
        assert!(r127[8].perfect.is_none());
        assert_eq!(r127[11].digits, 77);
    }

    #[test]
    fn perfect_ll_4423_matches_known_mersenne_primes() {
        let r = find_perfect_ll(4423);
        let ps: Vec<u32> = r.iter().map(|e| e.p).collect();
        assert_eq!(
            ps,
            vec![
                2, 3, 5, 7, 13, 17, 19, 31, 61, 89, 107, 127, 521, 607, 1279, 2203, 2281, 3217,
                4253, 4423
            ]
        );
    }

    #[test]
    fn perfect_ll_dispatch_and_validation() {
        let limiter = ConcurrencyLimiter::new(2);
        let ok = dispatch(
            AppRequest {
                id: "ll1".into(),
                route: "POST /v1/perfect_ll".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"max_p":31}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(ok.status, 200);
        let body: serde_json::Value =
            serde_json::from_slice(&B64.decode(ok.body).unwrap()).unwrap();
        assert_eq!(body["count"], 8);
        assert_eq!(
            body["mersenne_primes"],
            serde_json::json!([2, 3, 5, 7, 13, 17, 19, 31])
        );
        assert_eq!(body["results"][6]["perfect"], "137438691328");
        assert_eq!(body["results"][7]["perfect"], "2305843008139952128");

        let too_big = dispatch(
            AppRequest {
                id: "ll2".into(),
                route: "POST /v1/perfect_ll".into(),
                headers: Vec::new(),
                body: B64.encode(br#"{"max_p":10001}"#),
                timeout_ms: 5000,
            },
            &limiter,
        );
        assert_eq!(too_big.status, 400);
    }
}
