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

//! Executable twins of the `sse_t.rs` rows, each
//! proven equal to its row; `verus/exec/rows_x86_64.rs`
//! runs them against the intrinsics.

use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::sse_t::{
    bit64, byte, bytes, dword, dwords, gf2p8_reduce, gf2p8_tword, gf2p8mul_byte, gf2p8mulb_m, hi64,
    lo64, movd_r32_m, movd_xmm_m, movq_r64_m, movq_xmm_m, packusdw_m, packuswb_m, pand_m,
    pblendw_m, pclmul_dest, pclmul_dest_bit, pclmul_tmp, pclmulqdq_m, pshufb_lane, pshufb_m,
    pshufd_m, pslld_m, psllw_m, psrld_m, psrldq_m, psrlq_m, psrlw_m, punpckhbw_m, punpckhdq_m,
    punpckhqdq_m, punpckhwd_m, punpcklbw_m, punpckldq_m, punpcklqdq_m, punpcklwd_m, pxor_m, qwords,
    sat_u8, sat_u16, shufps_m, word, words,
};

verus! {

// ============================================================
// PCLMULQDQ
// ============================================================

pub fn bit64_x(x: u64, i: u64) -> (r: bool)
    requires i < 64
    ensures r == bit64(x, i as int)
{
    (x >> i) & 1 == 1
}

pub fn pclmul_tmp_x(t1: u64, t2: u64, i: u64, lo: u64, hi: u64) -> (r: bool)
    requires
        lo <= hi <= 64,
        hi <= i + 1,
        i < lo + 64,
    ensures r == pclmul_tmp(t1, t2, i as int, lo as int, hi as int)
{
    let mut acc = false;
    let mut j = lo;

    while j < hi
        invariant
            lo <= j <= hi,
            hi <= 64,
            hi <= i + 1,
            i < lo + 64,
            acc == pclmul_tmp(t1, t2, i as int, lo as int, j as int),
        decreases hi - j
    {
        let term = bit64_x(t1, j) && bit64_x(t2, i - j);

        acc = acc != term;
        j += 1;
    }

    acc
}

pub fn pclmul_dest_bit_x(t1: u64, t2: u64, i: u64) -> (r: bool)
    requires i < 128
    ensures r == pclmul_dest_bit(t1, t2, i as int)
{
    if i < 64 {
        pclmul_tmp_x(t1, t2, i, 0, i + 1)
    } else if i < 127 {
        pclmul_tmp_x(t1, t2, i, i - 63, 64)
    } else {
        false
    }
}

pub fn pclmul_dest_x(t1: u64, t2: u64) -> (r: u128)
    ensures r == pclmul_dest(t1, t2, 128)
{
    let mut r = 0u128;
    let mut n: u64 = 0;

    while n < 128
        invariant
            n <= 128,
            r == pclmul_dest(t1, t2, n as int),
        decreases 128 - n
    {
        if pclmul_dest_bit_x(t1, t2, n) {
            r |= 1u128 << (n as u128);
        }

        n += 1;
    }

    r
}

pub fn pclmulqdq_x(a: u128, b: u128, imm: u8) -> (r: u128)
    ensures r == pclmulqdq_m(a, b, imm)
{
    let t1 = if imm & 0x01 == 0 { lo64_x(a) } else { hi64_x(a) };
    let t2 = if imm & 0x10 == 0 { lo64_x(b) } else { hi64_x(b) };

    pclmul_dest_x(t1, t2)
}

// ============================================================
// Logic and shifts
// ============================================================

pub fn pxor_x(a: u128, b: u128) -> (r: u128)
    ensures r == pxor_m(a, b)
{
    a ^ b
}

pub fn pand_x(a: u128, b: u128) -> (r: u128)
    ensures r == pand_m(a, b)
{
    a & b
}

pub fn psrldq_x(a: u128, count: u8) -> (r: u128)
    ensures r == psrldq_m(a, count as nat)
{
    if count > 15 {
        0
    } else {
        a >> ((8 * count) as u128)
    }
}

pub fn psrlq_x(a: u128, count: u8) -> (r: u128)
    ensures r == psrlq_m(a, count as nat)
{
    if count > 63 {
        0
    } else {
        qwords_x(lo64_x(a) >> (count as u64), hi64_x(a) >> (count as u64))
    }
}

pub fn psrld_x(a: u128, count: u8) -> (r: u128)
    ensures r == psrld_m(a, count as nat)
{
    if count > 31 {
        0
    } else {
        dwords_x(
            dword_x(a, 0) >> (count as u32),
            dword_x(a, 1) >> (count as u32),
            dword_x(a, 2) >> (count as u32),
            dword_x(a, 3) >> (count as u32),
        )
    }
}

pub fn pslld_x(a: u128, count: u8) -> (r: u128)
    ensures r == pslld_m(a, count as nat)
{
    if count > 31 {
        0
    } else {
        dwords_x(
            dword_x(a, 0) << (count as u32),
            dword_x(a, 1) << (count as u32),
            dword_x(a, 2) << (count as u32),
            dword_x(a, 3) << (count as u32),
        )
    }
}

pub fn psrlw_x(a: u128, count: u8) -> (r: u128)
    ensures r == psrlw_m(a, count as nat)
{
    if count > 15 {
        0
    } else {
        words_x(
            word_x(a, 0) >> (count as u16),
            word_x(a, 1) >> (count as u16),
            word_x(a, 2) >> (count as u16),
            word_x(a, 3) >> (count as u16),
            word_x(a, 4) >> (count as u16),
            word_x(a, 5) >> (count as u16),
            word_x(a, 6) >> (count as u16),
            word_x(a, 7) >> (count as u16),
        )
    }
}

pub fn psllw_x(a: u128, count: u8) -> (r: u128)
    ensures r == psllw_m(a, count as nat)
{
    if count > 15 {
        0
    } else {
        words_x(
            word_x(a, 0) << (count as u16),
            word_x(a, 1) << (count as u16),
            word_x(a, 2) << (count as u16),
            word_x(a, 3) << (count as u16),
            word_x(a, 4) << (count as u16),
            word_x(a, 5) << (count as u16),
            word_x(a, 6) << (count as u16),
            word_x(a, 7) << (count as u16),
        )
    }
}

// ============================================================
// MOVQ and MOVD by destination
// ============================================================

pub fn movq_xmm_x(x: u64) -> (r: u128)
    ensures r == movq_xmm_m(x)
{
    x as u128
}

pub fn movq_r64_x(a: u128) -> (r: u64)
    ensures r == movq_r64_m(a)
{
    lo64_x(a)
}

pub fn movd_xmm_x(x: u32) -> (r: u128)
    ensures r == movd_xmm_m(x)
{
    x as u128
}

pub fn movd_r32_x(a: u128) -> (r: u32)
    ensures r == movd_r32_m(a)
{
    dword_x(a, 0)
}

// ============================================================
// Lane rearrangement
// ============================================================

pub fn punpcklbw_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpcklbw_m(a, b)
{
    bytes_x(
        byte_x(a, 0),
        byte_x(b, 0),
        byte_x(a, 1),
        byte_x(b, 1),
        byte_x(a, 2),
        byte_x(b, 2),
        byte_x(a, 3),
        byte_x(b, 3),
        byte_x(a, 4),
        byte_x(b, 4),
        byte_x(a, 5),
        byte_x(b, 5),
        byte_x(a, 6),
        byte_x(b, 6),
        byte_x(a, 7),
        byte_x(b, 7),
    )
}

pub fn punpckhbw_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpckhbw_m(a, b)
{
    bytes_x(
        byte_x(a, 8),
        byte_x(b, 8),
        byte_x(a, 9),
        byte_x(b, 9),
        byte_x(a, 10),
        byte_x(b, 10),
        byte_x(a, 11),
        byte_x(b, 11),
        byte_x(a, 12),
        byte_x(b, 12),
        byte_x(a, 13),
        byte_x(b, 13),
        byte_x(a, 14),
        byte_x(b, 14),
        byte_x(a, 15),
        byte_x(b, 15),
    )
}

pub fn punpcklwd_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpcklwd_m(a, b)
{
    words_x(
        word_x(a, 0),
        word_x(b, 0),
        word_x(a, 1),
        word_x(b, 1),
        word_x(a, 2),
        word_x(b, 2),
        word_x(a, 3),
        word_x(b, 3),
    )
}

pub fn punpckhwd_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpckhwd_m(a, b)
{
    words_x(
        word_x(a, 4),
        word_x(b, 4),
        word_x(a, 5),
        word_x(b, 5),
        word_x(a, 6),
        word_x(b, 6),
        word_x(a, 7),
        word_x(b, 7),
    )
}

pub fn punpckldq_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpckldq_m(a, b)
{
    dwords_x(dword_x(a, 0), dword_x(b, 0), dword_x(a, 1), dword_x(b, 1))
}

pub fn punpckhdq_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpckhdq_m(a, b)
{
    dwords_x(dword_x(a, 2), dword_x(b, 2), dword_x(a, 3), dword_x(b, 3))
}

pub fn punpcklqdq_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpcklqdq_m(a, b)
{
    qwords_x(lo64_x(a), lo64_x(b))
}

pub fn punpckhqdq_x(a: u128, b: u128) -> (r: u128)
    ensures r == punpckhqdq_m(a, b)
{
    qwords_x(hi64_x(a), hi64_x(b))
}

pub fn shufps_x(a: u128, b: u128, imm: u8) -> (r: u128)
    ensures r == shufps_m(a, b, imm)
{
    assert(imm & 3 < 4 && (imm >> 2) & 3 < 4 && (imm >> 4) & 3 < 4 && (imm >> 6) & 3 < 4)
        by (bit_vector);

    dwords_x(
        dword_x(a, imm & 3),
        dword_x(a, (imm >> 2) & 3),
        dword_x(b, (imm >> 4) & 3),
        dword_x(b, (imm >> 6) & 3),
    )
}

pub fn pshufd_x(a: u128, imm: u8) -> (r: u128)
    ensures r == pshufd_m(a, imm)
{
    assert(imm & 3 < 4 && (imm >> 2) & 3 < 4 && (imm >> 4) & 3 < 4 && (imm >> 6) & 3 < 4)
        by (bit_vector);

    dwords_x(
        dword_x(a, imm & 3),
        dword_x(a, (imm >> 2) & 3),
        dword_x(a, (imm >> 4) & 3),
        dword_x(a, (imm >> 6) & 3),
    )
}

pub fn pblendw_x(a: u128, b: u128, imm: u8) -> (r: u128)
    ensures r == pblendw_m(a, b, imm)
{
    words_x(
        if imm & 0x01 == 0 { word_x(a, 0) } else { word_x(b, 0) },
        if imm & 0x02 == 0 { word_x(a, 1) } else { word_x(b, 1) },
        if imm & 0x04 == 0 { word_x(a, 2) } else { word_x(b, 2) },
        if imm & 0x08 == 0 { word_x(a, 3) } else { word_x(b, 3) },
        if imm & 0x10 == 0 { word_x(a, 4) } else { word_x(b, 4) },
        if imm & 0x20 == 0 { word_x(a, 5) } else { word_x(b, 5) },
        if imm & 0x40 == 0 { word_x(a, 6) } else { word_x(b, 6) },
        if imm & 0x80 == 0 { word_x(a, 7) } else { word_x(b, 7) },
    )
}

pub fn pshufb_lane_x(a: u128, sel: u8) -> (r: u8)
    ensures r == pshufb_lane(a, sel)
{
    assert(sel & 0x0f < 16) by (bit_vector);

    if sel & 0x80 != 0 {
        0
    } else {
        byte_x(a, sel & 0x0f)
    }
}

pub fn pshufb_x(a: u128, b: u128) -> (r: u128)
    ensures r == pshufb_m(a, b)
{
    bytes_x(
        pshufb_lane_x(a, byte_x(b, 0)),
        pshufb_lane_x(a, byte_x(b, 1)),
        pshufb_lane_x(a, byte_x(b, 2)),
        pshufb_lane_x(a, byte_x(b, 3)),
        pshufb_lane_x(a, byte_x(b, 4)),
        pshufb_lane_x(a, byte_x(b, 5)),
        pshufb_lane_x(a, byte_x(b, 6)),
        pshufb_lane_x(a, byte_x(b, 7)),
        pshufb_lane_x(a, byte_x(b, 8)),
        pshufb_lane_x(a, byte_x(b, 9)),
        pshufb_lane_x(a, byte_x(b, 10)),
        pshufb_lane_x(a, byte_x(b, 11)),
        pshufb_lane_x(a, byte_x(b, 12)),
        pshufb_lane_x(a, byte_x(b, 13)),
        pshufb_lane_x(a, byte_x(b, 14)),
        pshufb_lane_x(a, byte_x(b, 15)),
    )
}

// ============================================================
// GF2P8MULB
// ============================================================

pub fn gf2p8_tword_x(x: u8, y: u8) -> (r: u16)
    ensures r == gf2p8_tword(x, y)
{
    let s = x as u16;

    let t = 0u16;
    let t = if y & 0x01 != 0 { t ^ s } else { t };
    let t = if y & 0x02 != 0 { t ^ (s << 1) } else { t };
    let t = if y & 0x04 != 0 { t ^ (s << 2) } else { t };
    let t = if y & 0x08 != 0 { t ^ (s << 3) } else { t };
    let t = if y & 0x10 != 0 { t ^ (s << 4) } else { t };
    let t = if y & 0x20 != 0 { t ^ (s << 5) } else { t };
    let t = if y & 0x40 != 0 { t ^ (s << 6) } else { t };

    if y & 0x80 != 0 { t ^ (s << 7) } else { t }
}

pub fn gf2p8_reduce_x(t: u16) -> (r: u16)
    ensures r == gf2p8_reduce(t)
{
    let t = if t & 0x4000 != 0 { t ^ (0x11bu16 << 6) } else { t };
    let t = if t & 0x2000 != 0 { t ^ (0x11bu16 << 5) } else { t };
    let t = if t & 0x1000 != 0 { t ^ (0x11bu16 << 4) } else { t };
    let t = if t & 0x0800 != 0 { t ^ (0x11bu16 << 3) } else { t };
    let t = if t & 0x0400 != 0 { t ^ (0x11bu16 << 2) } else { t };
    let t = if t & 0x0200 != 0 { t ^ (0x11bu16 << 1) } else { t };

    if t & 0x0100 != 0 { t ^ 0x11bu16 } else { t }
}

pub fn gf2p8mul_byte_x(x: u8, y: u8) -> (r: u8)
    ensures r == gf2p8mul_byte(x, y)
{
    gf2p8_reduce_x(gf2p8_tword_x(x, y)) as u8
}

pub fn gf2p8mulb_x(a: u128, b: u128) -> (r: u128)
    ensures r == gf2p8mulb_m(a, b)
{
    bytes_x(
        gf2p8mul_byte_x(byte_x(a, 0), byte_x(b, 0)),
        gf2p8mul_byte_x(byte_x(a, 1), byte_x(b, 1)),
        gf2p8mul_byte_x(byte_x(a, 2), byte_x(b, 2)),
        gf2p8mul_byte_x(byte_x(a, 3), byte_x(b, 3)),
        gf2p8mul_byte_x(byte_x(a, 4), byte_x(b, 4)),
        gf2p8mul_byte_x(byte_x(a, 5), byte_x(b, 5)),
        gf2p8mul_byte_x(byte_x(a, 6), byte_x(b, 6)),
        gf2p8mul_byte_x(byte_x(a, 7), byte_x(b, 7)),
        gf2p8mul_byte_x(byte_x(a, 8), byte_x(b, 8)),
        gf2p8mul_byte_x(byte_x(a, 9), byte_x(b, 9)),
        gf2p8mul_byte_x(byte_x(a, 10), byte_x(b, 10)),
        gf2p8mul_byte_x(byte_x(a, 11), byte_x(b, 11)),
        gf2p8mul_byte_x(byte_x(a, 12), byte_x(b, 12)),
        gf2p8mul_byte_x(byte_x(a, 13), byte_x(b, 13)),
        gf2p8mul_byte_x(byte_x(a, 14), byte_x(b, 14)),
        gf2p8mul_byte_x(byte_x(a, 15), byte_x(b, 15)),
    )
}

// ============================================================
// Packs with unsigned saturation
// ============================================================

pub fn sat_u16_x(d: u32) -> (r: u16)
    ensures r == sat_u16(d)
{
    if d >= 0x8000_0000 {
        0
    } else if d > 0xffff {
        0xffff
    } else {
        d as u16
    }
}

pub fn packusdw_x(a: u128, b: u128) -> (r: u128)
    ensures r == packusdw_m(a, b)
{
    words_x(
        sat_u16_x(dword_x(a, 0)),
        sat_u16_x(dword_x(a, 1)),
        sat_u16_x(dword_x(a, 2)),
        sat_u16_x(dword_x(a, 3)),
        sat_u16_x(dword_x(b, 0)),
        sat_u16_x(dword_x(b, 1)),
        sat_u16_x(dword_x(b, 2)),
        sat_u16_x(dword_x(b, 3)),
    )
}

pub fn sat_u8_x(w: u16) -> (r: u8)
    ensures r == sat_u8(w)
{
    if w >= 0x8000 {
        0
    } else if w > 0xff {
        0xff
    } else {
        w as u8
    }
}

pub fn packuswb_x(a: u128, b: u128) -> (r: u128)
    ensures r == packuswb_m(a, b)
{
    bytes_x(
        sat_u8_x(word_x(a, 0)),
        sat_u8_x(word_x(a, 1)),
        sat_u8_x(word_x(a, 2)),
        sat_u8_x(word_x(a, 3)),
        sat_u8_x(word_x(a, 4)),
        sat_u8_x(word_x(a, 5)),
        sat_u8_x(word_x(a, 6)),
        sat_u8_x(word_x(a, 7)),
        sat_u8_x(word_x(b, 0)),
        sat_u8_x(word_x(b, 1)),
        sat_u8_x(word_x(b, 2)),
        sat_u8_x(word_x(b, 3)),
        sat_u8_x(word_x(b, 4)),
        sat_u8_x(word_x(b, 5)),
        sat_u8_x(word_x(b, 6)),
        sat_u8_x(word_x(b, 7)),
    )
}

// ============================================================
// The register view
// ============================================================

pub fn lo64_x(x: u128) -> (r: u64)
    ensures r == lo64(x)
{
    x as u64
}

pub fn hi64_x(x: u128) -> (r: u64)
    ensures r == hi64(x)
{
    (x >> 64) as u64
}

pub fn qwords_x(lo: u64, hi: u64) -> (r: u128)
    ensures r == qwords(lo, hi)
{
    (lo as u128) | ((hi as u128) << 64)
}

pub fn dword_x(a: u128, i: u8) -> (r: u32)
    requires i < 4
    ensures r == dword(a, i as int)
{
    if i == 0 {
        a as u32
    } else if i == 1 {
        (a >> 32) as u32
    } else if i == 2 {
        (a >> 64) as u32
    } else {
        (a >> 96) as u32
    }
}

pub fn dwords_x(d0: u32, d1: u32, d2: u32, d3: u32) -> (r: u128)
    ensures r == dwords(d0, d1, d2, d3)
{
    qwords_x((d0 as u64) | ((d1 as u64) << 32), (d2 as u64) | ((d3 as u64) << 32))
}

pub fn word_x(a: u128, i: u8) -> (r: u16)
    requires i < 8
    ensures r == word(a, i as int)
{
    if i == 0 {
        a as u16
    } else if i == 1 {
        (a >> 16) as u16
    } else if i == 2 {
        (a >> 32) as u16
    } else if i == 3 {
        (a >> 48) as u16
    } else if i == 4 {
        (a >> 64) as u16
    } else if i == 5 {
        (a >> 80) as u16
    } else if i == 6 {
        (a >> 96) as u16
    } else {
        (a >> 112) as u16
    }
}

pub fn words_x(
    w0: u16,
    w1: u16,
    w2: u16,
    w3: u16,
    w4: u16,
    w5: u16,
    w6: u16,
    w7: u16,
) -> (r: u128)
    ensures r == words(w0, w1, w2, w3, w4, w5, w6, w7)
{
    dwords_x(
        (w0 as u32) | ((w1 as u32) << 16),
        (w2 as u32) | ((w3 as u32) << 16),
        (w4 as u32) | ((w5 as u32) << 16),
        (w6 as u32) | ((w7 as u32) << 16),
    )
}

pub fn byte_x(a: u128, i: u8) -> (r: u8)
    requires i < 16
    ensures r == byte(a, i as int)
{
    if i == 0 {
        a as u8
    } else if i == 1 {
        (a >> 8) as u8
    } else if i == 2 {
        (a >> 16) as u8
    } else if i == 3 {
        (a >> 24) as u8
    } else if i == 4 {
        (a >> 32) as u8
    } else if i == 5 {
        (a >> 40) as u8
    } else if i == 6 {
        (a >> 48) as u8
    } else if i == 7 {
        (a >> 56) as u8
    } else if i == 8 {
        (a >> 64) as u8
    } else if i == 9 {
        (a >> 72) as u8
    } else if i == 10 {
        (a >> 80) as u8
    } else if i == 11 {
        (a >> 88) as u8
    } else if i == 12 {
        (a >> 96) as u8
    } else if i == 13 {
        (a >> 104) as u8
    } else if i == 14 {
        (a >> 112) as u8
    } else {
        (a >> 120) as u8
    }
}

pub fn bytes_x(
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    b4: u8,
    b5: u8,
    b6: u8,
    b7: u8,
    b8: u8,
    b9: u8,
    b10: u8,
    b11: u8,
    b12: u8,
    b13: u8,
    b14: u8,
    b15: u8,
) -> (r: u128)
    ensures r == bytes(b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15)
{
    words_x(
        (b0 as u16) | ((b1 as u16) << 8),
        (b2 as u16) | ((b3 as u16) << 8),
        (b4 as u16) | ((b5 as u16) << 8),
        (b6 as u16) | ((b7 as u16) << 8),
        (b8 as u16) | ((b9 as u16) << 8),
        (b10 as u16) | ((b11 as u16) << 8),
        (b12 as u16) | ((b13 as u16) << 8),
        (b14 as u16) | ((b15 as u16) << 8),
    )
}

}
