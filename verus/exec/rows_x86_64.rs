// SPDX-License-Identifier: Apache-2.0
// This file is part of the hekate-math project.
// Copyright (C) 2026 Andrei Kochergin <andrei@oumuamua.dev>
// Copyright (C) 2026 Oumuamua Labs <info@oumuamua.dev>.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(avx512)]
use super::avx512_exec::{
    vpand_zmm_x, vpblendd_ymm_x, vpblendmd_zmm_x, vpclmulqdq_ymm_x, vpclmulqdq_zmm_x, vpermq_ymm_x,
    vpermq_zmm_x, vpshufb_zmm_x, vpshufd_ymm_x, vpshufd_zmm_x, vpsrlw_zmm_x, vpunpckhbw_zmm_x,
    vpunpckhdq_zmm_x, vpunpckhqdq_zmm_x, vpunpckhwd_zmm_x, vpunpcklbw_zmm_x, vpunpckldq_zmm_x,
    vpunpcklqdq_zmm_x, vpunpcklwd_zmm_x, vpxor_ymm_x, vpxor_zmm_x,
};
#[cfg(avx512)]
use super::sse_exec::gf2p8mulb_x;
use super::sse_exec::{
    byte_x, bytes_x, dword_x, dwords_x, hi64_x, lo64_x, movd_r32_x, movd_xmm_x, movq_r64_x,
    movq_xmm_x, packusdw_x, packuswb_x, pand_x, pblendw_x, pclmulqdq_x, pshufb_x, pshufd_x,
    pslld_x, psllw_x, psrld_x, psrldq_x, psrlq_x, psrlw_x, punpckhbw_x, punpckhdq_x, punpckhqdq_x,
    punpckhwd_x, punpcklbw_x, punpckldq_x, punpcklqdq_x, punpcklwd_x, pxor_x, qwords_x, shufps_x,
    word_x, words_x,
};
use core::arch::x86_64::*;
use core::mem::transmute;
use rand::{RngExt, SeedableRng, rngs::StdRng};

const EDGES: [u64; 11] = [
    0,
    1,
    u64::MAX,
    1 << 63,
    1 << 32,
    0x5555_5555_5555_5555,
    0xAAAA_AAAA_AAAA_AAAA,
    0x1b,
    0x2b,
    0x8d,
    0x87,
];

const DWORD_SATURATION_EDGES: [u32; 8] = [
    0,
    1,
    0xfffe,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    u32::MAX,
];

const WORD_SATURATION_EDGES: [u16; 8] = [0, 1, 0xfe, 0xff, 0x100, 0x7fff, 0x8000, u16::MAX];

const RANDOM: usize = 4096;

macro_rules! imm_cases {
    ($intrinsic:ident, $row:ident, $name:literal, $a:expr, $($n:literal)*) => {
        $(
            let got = unsafe { of_xmm($intrinsic::<$n>(xmm($a))) };

            assert_eq!(got, $row($a, $n), "{} #{} {:#x}", $name, $n, $a);
        )*
    };
}

macro_rules! clmul_cases {
    ($t1:expr, $t2:expr, $j1:expr, $j2:expr, $($imm:literal)*) => {
        $(
            let imm: u8 = $imm;

            let a = if imm & 0x01 == 0 { qwords_x($t1, $j1) } else { qwords_x($j1, $t1) };
            let b = if imm & 0x10 == 0 { qwords_x($t2, $j2) } else { qwords_x($j2, $t2) };

            let got = unsafe { of_xmm(_mm_clmulepi64_si128::<$imm>(xmm(a), xmm(b))) };

            assert_eq!(
                got,
                pclmulqdq_x(a, b, imm),
                "PCLMULQDQ #{imm:#04x} {a:#x} {b:#x}"
            );
        )*
    };
}

macro_rules! shufps_cases {
    ($a:expr, $b:expr, $($imm:literal)*) => {
        $(
            let got = unsafe {
                of_xmm(_mm_castps_si128(_mm_shuffle_ps::<$imm>(
                    _mm_castsi128_ps(xmm($a)),
                    _mm_castsi128_ps(xmm($b)),
                )))
            };

            assert_eq!(
                got,
                shufps_x($a, $b, $imm),
                "SHUFPS #{:#04x} {:#x} {:#x}",
                $imm,
                $a,
                $b
            );
        )*
    };
}

macro_rules! pblendw_cases {
    ($a:expr, $b:expr, $($imm:literal)*) => {
        $(
            let got = unsafe { of_xmm(_mm_blend_epi16::<$imm>(xmm($a), xmm($b))) };

            assert_eq!(
                got,
                pblendw_x($a, $b, $imm),
                "PBLENDW #{:#04x} {:#x} {:#x}",
                $imm,
                $a,
                $b
            );
        )*
    };
}

#[cfg(avx512)]
macro_rules! wide_imm_cases {
    ($intrinsic:ident, $into:ident, $from:ident, $row:ident, $name:literal, $a:expr, $($n:literal)*) => {
        $(
            let got = unsafe { $from($intrinsic::<$n>($into($a))) };

            assert_eq!(got, $row($a, $n), "{} #{:#04x} {:x?}", $name, $n, $a);
        )*
    };
}

#[cfg(avx512)]
macro_rules! wide_imm2_cases {
    ($intrinsic:ident, $into:ident, $from:ident, $row:ident, $name:literal, $a:expr, $b:expr, $($n:literal)*) => {
        $(
            let got = unsafe { $from($intrinsic::<$n>($into($a), $into($b))) };

            assert_eq!(
                got,
                $row($a, $b, $n),
                "{} #{:#04x} {:x?} {:x?}",
                $name,
                $n,
                $a,
                $b
            );
        )*
    };
}

fn xmm(x: u128) -> __m128i {
    unsafe { transmute::<u128, __m128i>(x) }
}

fn of_xmm(x: __m128i) -> u128 {
    unsafe { transmute::<__m128i, u128>(x) }
}

#[cfg(avx512)]
fn ymm(x: [u128; 2]) -> __m256i {
    unsafe { transmute::<[u128; 2], __m256i>(x) }
}

#[cfg(avx512)]
fn of_ymm(x: __m256i) -> [u128; 2] {
    unsafe { transmute::<__m256i, [u128; 2]>(x) }
}

#[cfg(avx512)]
fn zmm(x: [u128; 4]) -> __m512i {
    unsafe { transmute::<[u128; 4], __m512i>(x) }
}

#[cfg(avx512)]
fn of_zmm(x: __m512i) -> [u128; 4] {
    unsafe { transmute::<__m512i, [u128; 4]>(x) }
}

fn registers() -> Vec<u128> {
    let mut rng = StdRng::seed_from_u64(0x0078_3836);

    let edges = EDGES.iter().flat_map(|&lo| {
        EDGES
            .iter()
            .map(move |&hi| u128::from(lo) | u128::from(hi) << 64)
    });

    let random = (0..RANDOM).map(|_| rng.random::<u128>());

    edges.chain(random).collect()
}

fn pairs() -> Vec<(u128, u128)> {
    let regs = registers();
    let edge_grid = EDGES.len() * EDGES.len();
    let random = &regs[edge_grid..];

    regs.iter()
        .flat_map(|&a| regs.iter().take(edge_grid).map(move |&b| (a, b)))
        .chain(random.windows(2).map(|w| (w[0], w[1])))
        .collect()
}

#[cfg(avx512)]
fn wide_registers<const N: usize>() -> Vec<[u128; N]> {
    registers().as_chunks::<N>().0.to_vec()
}

fn dword_saturation_registers() -> Vec<u128> {
    let n = DWORD_SATURATION_EDGES.len();

    (0..n.pow(4))
        .map(|i| {
            let lane = |k: u32| DWORD_SATURATION_EDGES[i / n.pow(k) % n];

            dwords_x(lane(0), lane(1), lane(2), lane(3))
        })
        .collect()
}

fn word_saturation_registers() -> Vec<u128> {
    let n = WORD_SATURATION_EDGES.len();

    (0..n.pow(4))
        .map(|i| {
            let lane = |k: u32| WORD_SATURATION_EDGES[i / n.pow(k) % n];

            words_x(
                lane(0),
                lane(1),
                lane(2),
                lane(3),
                lane(3),
                lane(2),
                lane(1),
                lane(0),
            )
        })
        .collect()
}

fn index_registers() -> Vec<u128> {
    (0..=u8::MAX)
        .flat_map(|v| {
            let ramp: [u8; 16] = core::array::from_fn(|k| v.wrapping_add(17 * k as u8));

            [u128::from_le_bytes([v; 16]), u128::from_le_bytes(ramp)]
        })
        .collect()
}

#[test]
fn pclmulqdq_matches_its_row_at_every_selector() {
    let regs = registers();
    let edge_grid = EDGES.len() * EDGES.len();

    let edges = EDGES
        .iter()
        .flat_map(|&t1| EDGES.iter().map(move |&t2| (t1, t2)));
    let random = regs[edge_grid..].iter().map(|&r| (lo64_x(r), hi64_x(r)));

    for (i, (t1, t2)) in edges.chain(random).enumerate() {
        let junk = regs[edge_grid + i % RANDOM];
        let (j1, j2) = (lo64_x(junk), hi64_x(junk));

        clmul_cases!(t1, t2, j1, j2, 0x00 0x01 0x10 0x11 0xee 0xff);
    }
}

#[test]
fn logic_matches_its_rows() {
    for (a, b) in pairs() {
        let (xor, and) = unsafe {
            (
                of_xmm(_mm_xor_si128(xmm(a), xmm(b))),
                of_xmm(_mm_and_si128(xmm(a), xmm(b))),
            )
        };

        assert_eq!(xor, pxor_x(a, b), "PXOR {a:#x} {b:#x}");
        assert_eq!(and, pand_x(a, b), "PAND {a:#x} {b:#x}");
    }
}

#[test]
fn shifts_match_their_rows() {
    for a in registers() {
        imm_cases!(_mm_srli_si128, psrldq_x, "PSRLDQ", a, 0 8 15 16 255);
        imm_cases!(_mm_srli_epi64, psrlq_x, "PSRLQ", a, 0 1 8 12 13 16 27 29 32 63 64 255);
        imm_cases!(_mm_srli_epi32, psrld_x, "PSRLD", a, 0 1 16 25 29 30 31 32 255);
        imm_cases!(_mm_slli_epi32, pslld_x, "PSLLD", a, 0 2 3 7 31 32 255);
        imm_cases!(_mm_srli_epi16, psrlw_x, "PSRLW", a, 0 1 4 8 11 13 15 16 255);
        imm_cases!(_mm_slli_epi16, psllw_x, "PSLLW", a, 0 1 3 5 15 16 255);
    }
}

#[test]
fn moves_match_their_rows() {
    for a in registers() {
        let q = lo64_x(a);
        let d = dword_x(a, 0);

        let (movq_in, movq_out, movd_in, movd_out) = unsafe {
            (
                of_xmm(_mm_cvtsi64_si128(q as i64)),
                _mm_cvtsi128_si64(xmm(a)) as u64,
                of_xmm(_mm_cvtsi32_si128(d as i32)),
                _mm_cvtsi128_si32(xmm(a)) as u32,
            )
        };

        assert_eq!(movq_in, movq_xmm_x(q), "MOVQ xmm, r64 {q:#x}");
        assert_eq!(movq_out, movq_r64_x(a), "MOVQ r64, xmm {a:#x}");
        assert_eq!(movd_in, movd_xmm_x(d), "MOVD xmm, r32 {d:#x}");
        assert_eq!(movd_out, movd_r32_x(a), "MOVD r32, xmm {a:#x}");
    }
}

#[test]
fn unpacks_match_their_rows() {
    for (a, b) in pairs() {
        let (lo8, hi8, lo16, hi16, lo32, hi32, lo64, hi64) = unsafe {
            (
                of_xmm(_mm_unpacklo_epi8(xmm(a), xmm(b))),
                of_xmm(_mm_unpackhi_epi8(xmm(a), xmm(b))),
                of_xmm(_mm_unpacklo_epi16(xmm(a), xmm(b))),
                of_xmm(_mm_unpackhi_epi16(xmm(a), xmm(b))),
                of_xmm(_mm_unpacklo_epi32(xmm(a), xmm(b))),
                of_xmm(_mm_unpackhi_epi32(xmm(a), xmm(b))),
                of_xmm(_mm_unpacklo_epi64(xmm(a), xmm(b))),
                of_xmm(_mm_unpackhi_epi64(xmm(a), xmm(b))),
            )
        };

        assert_eq!(lo8, punpcklbw_x(a, b), "PUNPCKLBW {a:#x} {b:#x}");
        assert_eq!(hi8, punpckhbw_x(a, b), "PUNPCKHBW {a:#x} {b:#x}");
        assert_eq!(lo16, punpcklwd_x(a, b), "PUNPCKLWD {a:#x} {b:#x}");
        assert_eq!(hi16, punpckhwd_x(a, b), "PUNPCKHWD {a:#x} {b:#x}");
        assert_eq!(lo32, punpckldq_x(a, b), "PUNPCKLDQ {a:#x} {b:#x}");
        assert_eq!(hi32, punpckhdq_x(a, b), "PUNPCKHDQ {a:#x} {b:#x}");
        assert_eq!(lo64, punpcklqdq_x(a, b), "PUNPCKLQDQ {a:#x} {b:#x}");
        assert_eq!(hi64, punpckhqdq_x(a, b), "PUNPCKHQDQ {a:#x} {b:#x}");
    }
}

#[test]
fn shufps_matches_its_row() {
    for (a, b) in pairs() {
        shufps_cases!(a, b, 0x00 0x1b 0x4e 0x88 0xdd 0xe4 0xff);
    }
}

#[test]
fn pshufd_matches_its_row() {
    for a in registers() {
        imm_cases!(_mm_shuffle_epi32, pshufd_x, "PSHUFD", a, 0x00 0x1b 0x4e 0xb1 0xe4 0xff);
    }
}

#[test]
fn pblendw_matches_its_row() {
    for (a, b) in pairs() {
        pblendw_cases!(a, b, 0x00 0x01 0x02 0x04 0x08 0x10 0x20 0x24 0x40 0x80 0x8a 0xa5 0xcc 0xff);
    }
}

#[test]
fn packusdw_matches_its_row() {
    let edges = dword_saturation_registers();
    let mirrored = edges.iter().zip(edges.iter().rev()).map(|(&a, &b)| (a, b));

    for (a, b) in mirrored.chain(pairs()) {
        let got = unsafe { of_xmm(_mm_packus_epi32(xmm(a), xmm(b))) };

        assert_eq!(got, packusdw_x(a, b), "PACKUSDW {a:#x} {b:#x}");
    }
}

#[test]
fn packuswb_matches_its_row() {
    let edges = word_saturation_registers();
    let mirrored = edges.iter().zip(edges.iter().rev()).map(|(&a, &b)| (a, b));

    for (a, b) in mirrored.chain(pairs()) {
        let got = unsafe { of_xmm(_mm_packus_epi16(xmm(a), xmm(b))) };

        assert_eq!(got, packuswb_x(a, b), "PACKUSWB {a:#x} {b:#x}");
    }
}

#[test]
fn pshufb_matches_its_row() {
    let tables = registers();
    let indices = index_registers();
    let swept = tables
        .iter()
        .flat_map(|&t| indices.iter().map(move |&s| (t, s)));

    for (t, s) in swept.chain(pairs()) {
        let got = unsafe { of_xmm(_mm_shuffle_epi8(xmm(t), xmm(s))) };

        assert_eq!(got, pshufb_x(t, s), "PSHUFB {t:#x} {s:#x}");
    }
}

#[test]
fn register_views_match_their_rows() {
    for a in registers() {
        let q = unsafe { transmute::<__m128i, [u64; 2]>(xmm(a)) };
        let back = unsafe { of_xmm(transmute::<[u64; 2], __m128i>(q)) };

        assert_eq!(q, [lo64_x(a), hi64_x(a)], "xmm as 2 x u64 {a:#x}");
        assert_eq!(back, qwords_x(q[0], q[1]), "2 x u64 as xmm {a:#x}");

        let d = unsafe { transmute::<__m128i, [u32; 4]>(xmm(a)) };
        let back = unsafe { of_xmm(transmute::<[u32; 4], __m128i>(d)) };
        let lanes = [dword_x(a, 0), dword_x(a, 1), dword_x(a, 2), dword_x(a, 3)];

        assert_eq!(d, lanes, "xmm as 4 x u32 {a:#x}");
        assert_eq!(
            back,
            dwords_x(d[0], d[1], d[2], d[3]),
            "4 x u32 as xmm {a:#x}"
        );

        let w = unsafe { transmute::<__m128i, [u16; 8]>(xmm(a)) };
        let back = unsafe { of_xmm(transmute::<[u16; 8], __m128i>(w)) };
        let lanes: [u16; 8] = core::array::from_fn(|i| word_x(a, i as u8));

        assert_eq!(w, lanes, "xmm as 8 x u16 {a:#x}");
        assert_eq!(
            back,
            words_x(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]),
            "8 x u16 as xmm {a:#x}"
        );

        let b = unsafe { transmute::<__m128i, [u8; 16]>(xmm(a)) };
        let back = unsafe { of_xmm(transmute::<[u8; 16], __m128i>(b)) };
        let lanes: [u8; 16] = core::array::from_fn(|i| byte_x(a, i as u8));

        assert_eq!(b, lanes, "xmm as 16 x u8 {a:#x}");
        assert_eq!(
            back,
            bytes_x(
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15],
            ),
            "16 x u8 as xmm {a:#x}"
        );
    }
}

#[test]
fn unaligned_moves_match_register_views() {
    for a in registers() {
        let mut mem = [0u8; 17];
        mem[1..].copy_from_slice(&a.to_le_bytes());

        let bytes = unsafe { of_xmm(_mm_loadu_si128(mem.as_ptr().add(1).cast())) };

        assert_eq!(bytes, a, "MOVDQU xmm, m128 over 16 x u8 {a:#x}");

        let w: [u16; 8] = core::array::from_fn(|i| word_x(a, i as u8));
        let d: [u32; 4] = core::array::from_fn(|i| dword_x(a, i as u8));
        let q = [lo64_x(a), hi64_x(a)];

        let (words, dwords, qwords) = unsafe {
            (
                of_xmm(_mm_loadu_si128(w.as_ptr().cast())),
                of_xmm(_mm_loadu_si128(d.as_ptr().cast())),
                of_xmm(_mm_loadu_si128(q.as_ptr().cast())),
            )
        };

        assert_eq!(words, a, "MOVDQU xmm, m128 over 8 x u16 {a:#x}");
        assert_eq!(dwords, a, "MOVDQU xmm, m128 over 4 x u32 {a:#x}");
        assert_eq!(qwords, a, "MOVDQU xmm, m128 over 2 x u64 {a:#x}");

        let mut out = [0u128; 1];
        let mut out_bytes = [0u8; 17];

        unsafe {
            _mm_storeu_si128(out.as_mut_ptr().cast(), xmm(a));
            _mm_storeu_si128(out_bytes.as_mut_ptr().add(1).cast(), xmm(a));
        }

        assert_eq!(out[0], a, "MOVDQU m128, xmm over u128 {a:#x}");
        assert_eq!(out_bytes[1..], a.to_le_bytes(), "MOVDQU m128, xmm {a:#x}");
        assert_eq!(out_bytes[0], 0, "MOVDQU m128, xmm wrote below {a:#x}");
    }
}

// ============================================================
// AVX-512 rows
// ============================================================

#[cfg(avx512)]
#[test]
fn gf2p8mulb_matches_its_row_at_every_pair() {
    for x in 0..=u8::MAX {
        for y in 0..=u8::MAX {
            let a = u128::from_le_bytes(core::array::from_fn(|l| x.wrapping_add(l as u8)));
            let b = u128::from_le_bytes(core::array::from_fn(|l| y.wrapping_add(17 * l as u8)));
            let got = unsafe { of_xmm(_mm_gf2p8mul_epi8(xmm(a), xmm(b))) };

            assert_eq!(got, gf2p8mulb_x(a, b), "GF2P8MULB {a:#x} {b:#x}");
        }
    }
}

#[cfg(avx512)]
#[test]
fn vpclmulqdq_ymm_matches_its_row_at_every_selector() {
    for w in wide_registers::<2>().windows(2) {
        wide_imm2_cases!(
            _mm256_clmulepi64_epi128, ymm, of_ymm, vpclmulqdq_ymm_x, "VPCLMULQDQ ymm",
            w[0], w[1], 0x00 0x01 0x10 0x11 0xee 0xff
        );
    }
}

#[cfg(avx512)]
#[test]
fn vpclmulqdq_zmm_matches_its_row_at_every_selector() {
    for w in wide_registers::<4>().windows(2) {
        wide_imm2_cases!(
            _mm512_clmulepi64_epi128, zmm, of_zmm, vpclmulqdq_zmm_x, "VPCLMULQDQ zmm",
            w[0], w[1], 0x00 0x01 0x10 0x11 0xee 0xff
        );
    }
}

#[cfg(avx512)]
#[test]
fn ymm_logic_matches_its_rows() {
    for w in wide_registers::<2>().windows(2) {
        let (a, b) = (w[0], w[1]);
        let xor = unsafe { of_ymm(_mm256_xor_si256(ymm(a), ymm(b))) };

        assert_eq!(xor, vpxor_ymm_x(a, b), "VPXOR ymm {a:x?} {b:x?}");
    }
}

#[cfg(avx512)]
#[test]
fn zmm_logic_matches_its_rows() {
    for w in wide_registers::<4>().windows(2) {
        let (a, b) = (w[0], w[1]);

        let (xor, and) = unsafe {
            (
                of_zmm(_mm512_xor_si512(zmm(a), zmm(b))),
                of_zmm(_mm512_and_si512(zmm(a), zmm(b))),
            )
        };

        assert_eq!(xor, vpxor_zmm_x(a, b), "VPXORQ {a:x?} {b:x?}");
        assert_eq!(and, vpand_zmm_x(a, b), "VPANDQ {a:x?} {b:x?}");
    }
}

#[cfg(avx512)]
#[test]
fn zmm_shifts_match_their_rows() {
    for a in wide_registers::<4>() {
        wide_imm_cases!(
            _mm512_srli_epi16, zmm, of_zmm, vpsrlw_zmm_x, "VPSRLW zmm",
            a, 0 1 4 8 11 13 15 16 255
        );
    }
}

#[cfg(avx512)]
#[test]
fn zmm_unpacks_match_their_rows() {
    for w in wide_registers::<4>().windows(2) {
        let (a, b) = (w[0], w[1]);

        let (lo8, hi8, lo16, hi16, lo32, hi32, lo64, hi64) = unsafe {
            (
                of_zmm(_mm512_unpacklo_epi8(zmm(a), zmm(b))),
                of_zmm(_mm512_unpackhi_epi8(zmm(a), zmm(b))),
                of_zmm(_mm512_unpacklo_epi16(zmm(a), zmm(b))),
                of_zmm(_mm512_unpackhi_epi16(zmm(a), zmm(b))),
                of_zmm(_mm512_unpacklo_epi32(zmm(a), zmm(b))),
                of_zmm(_mm512_unpackhi_epi32(zmm(a), zmm(b))),
                of_zmm(_mm512_unpacklo_epi64(zmm(a), zmm(b))),
                of_zmm(_mm512_unpackhi_epi64(zmm(a), zmm(b))),
            )
        };

        assert_eq!(lo8, vpunpcklbw_zmm_x(a, b), "VPUNPCKLBW zmm {a:x?} {b:x?}");
        assert_eq!(hi8, vpunpckhbw_zmm_x(a, b), "VPUNPCKHBW zmm {a:x?} {b:x?}");
        assert_eq!(lo16, vpunpcklwd_zmm_x(a, b), "VPUNPCKLWD zmm {a:x?} {b:x?}");
        assert_eq!(hi16, vpunpckhwd_zmm_x(a, b), "VPUNPCKHWD zmm {a:x?} {b:x?}");
        assert_eq!(lo32, vpunpckldq_zmm_x(a, b), "VPUNPCKLDQ zmm {a:x?} {b:x?}");
        assert_eq!(hi32, vpunpckhdq_zmm_x(a, b), "VPUNPCKHDQ zmm {a:x?} {b:x?}");
        assert_eq!(
            lo64,
            vpunpcklqdq_zmm_x(a, b),
            "VPUNPCKLQDQ zmm {a:x?} {b:x?}"
        );
        assert_eq!(
            hi64,
            vpunpckhqdq_zmm_x(a, b),
            "VPUNPCKHQDQ zmm {a:x?} {b:x?}"
        );
    }
}

#[cfg(avx512)]
#[test]
fn vpshufd_ymm_matches_its_row() {
    for a in wide_registers::<2>() {
        wide_imm_cases!(
            _mm256_shuffle_epi32, ymm, of_ymm, vpshufd_ymm_x, "VPSHUFD ymm",
            a, 0x00 0x1b 0x4e 0xb1 0xe4 0xff
        );
    }
}

#[cfg(avx512)]
#[test]
fn vpshufd_zmm_matches_its_row() {
    for a in wide_registers::<4>() {
        wide_imm_cases!(
            _mm512_shuffle_epi32, zmm, of_zmm, vpshufd_zmm_x, "VPSHUFD zmm",
            a, 0x00 0x1b 0x4e 0xb1 0xe4 0xff
        );
    }
}

#[cfg(avx512)]
#[test]
fn vpermq_matches_its_rows() {
    for a in wide_registers::<2>() {
        wide_imm_cases!(
            _mm256_permute4x64_epi64, ymm, of_ymm, vpermq_ymm_x, "VPERMQ ymm",
            a, 0x00 0x1b 0x4e 0xb1 0xe4 0xee 0xff
        );
    }

    for a in wide_registers::<4>() {
        wide_imm_cases!(
            _mm512_permutex_epi64, zmm, of_zmm, vpermq_zmm_x, "VPERMQ zmm",
            a, 0x00 0x1b 0x4e 0xb1 0xe4 0xee 0xff
        );
    }
}

#[cfg(avx512)]
#[test]
fn blends_match_their_rows() {
    for w in wide_registers::<2>().windows(2) {
        wide_imm2_cases!(
            _mm256_blend_epi32, ymm, of_ymm, vpblendd_ymm_x, "VPBLENDD ymm",
            w[0], w[1], 0x00 0x01 0x0f 0x5a 0x80 0xa5 0xf0 0xff
        );
    }

    for w in wide_registers::<4>().windows(2) {
        let (a, b) = (w[0], w[1]);

        for k in [
            0x0000, 0x0001, 0x00ff, 0x0f0f, 0x8000, 0xa5c3, 0xf0f0, 0xffff,
        ] {
            let got = unsafe { of_zmm(_mm512_mask_blend_epi32(k, zmm(a), zmm(b))) };

            assert_eq!(
                got,
                vpblendmd_zmm_x(k, a, b),
                "VPBLENDMD {k:#06x} {a:x?} {b:x?}"
            );
        }
    }
}

#[cfg(avx512)]
#[test]
fn vpshufb_zmm_matches_its_row() {
    let lanes = index_registers();

    let indices: Vec<[u128; 4]> = (0..lanes.len())
        .map(|i| core::array::from_fn(|l| lanes[(i + l) % lanes.len()]))
        .collect();

    for t in wide_registers::<4>() {
        for &s in &indices {
            let got = unsafe { of_zmm(_mm512_shuffle_epi8(zmm(t), zmm(s))) };

            assert_eq!(got, vpshufb_zmm_x(t, s), "VPSHUFB zmm {t:x?} {s:x?}");
        }
    }
}

#[cfg(avx512)]
#[test]
fn zmm_register_views_match_their_rows() {
    for a in wide_registers::<4>() {
        let lanes = unsafe { transmute::<__m512i, [__m128i; 4]>(zmm(a)) };

        assert_eq!(lanes.map(of_xmm), a, "zmm as 4 x xmm {a:x?}");

        let b: [[u8; 16]; 4] =
            core::array::from_fn(|l| core::array::from_fn(|i| byte_x(a[l], i as u8)));
        let back = unsafe { of_zmm(transmute::<[[u8; 16]; 4], __m512i>(b)) };

        assert_eq!(back, a, "4 x 16 x u8 as zmm {a:x?}");
    }
}

#[cfg(avx512)]
#[test]
fn zmm_unaligned_load_matches_register_views() {
    for a in wide_registers::<4>() {
        let mut mem = [0u8; 65];

        for (l, lane) in a.iter().enumerate() {
            mem[1 + 16 * l..][..16].copy_from_slice(&lane.to_le_bytes());
        }

        let w: [u16; 32] = core::array::from_fn(|i| word_x(a[i / 8], (i % 8) as u8));
        let d: [u32; 16] = core::array::from_fn(|i| dword_x(a[i / 4], (i % 4) as u8));
        let q: [u64; 8] = core::array::from_fn(|i| {
            if i % 2 == 0 {
                lo64_x(a[i / 2])
            } else {
                hi64_x(a[i / 2])
            }
        });

        let (bytes, words, dwords, qwords) = unsafe {
            (
                of_zmm(_mm512_loadu_si512(mem.as_ptr().add(1).cast())),
                of_zmm(_mm512_loadu_si512(w.as_ptr().cast())),
                of_zmm(_mm512_loadu_si512(d.as_ptr().cast())),
                of_zmm(_mm512_loadu_si512(q.as_ptr().cast())),
            )
        };

        assert_eq!(bytes, a, "VMOVDQU64 zmm, m512 over 64 x u8 {a:x?}");
        assert_eq!(words, a, "VMOVDQU64 zmm, m512 over 32 x u16 {a:x?}");
        assert_eq!(dwords, a, "VMOVDQU64 zmm, m512 over 16 x u32 {a:x?}");
        assert_eq!(qwords, a, "VMOVDQU64 zmm, m512 over 8 x u64 {a:x?}");
    }
}
