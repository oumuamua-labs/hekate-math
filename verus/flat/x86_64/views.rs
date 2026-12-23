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

//! Lane views of the `sse_t` register: what each row leaves in
//! the quadwords, doublewords, words and bytes of its result.

use vstd::prelude::*;

use super::sse_t::{
    byte, bytes, dword, dwords, gf2p8mul_byte, gf2p8mulb_m, hi64, lo64, pand_m, pblendw_m,
    pshufb_lane, pshufb_m, pshufd_m, pslld_m, psllw_m, psrld_m, psrlw_m, punpckhbw_m,
    punpckhdq_m, punpckhqdq_m, punpckhwd_m, punpcklbw_m, punpckldq_m, punpcklqdq_m, punpcklwd_m,
    pxor_m, qwords, shufps_m, word, words,
};

verus! {

// ============================================================
// Quadword views
// ============================================================

pub proof fn qwords_lanes(x: u64, y: u64)
    ensures
        lo64(qwords(x, y)) == x,
        hi64(qwords(x, y)) == y,
{
    assert((((x as u128) | ((y as u128) << 64u128)) as u64) == x) by (bit_vector);
    assert(((((x as u128) | ((y as u128) << 64u128)) >> 64u128) as u64) == y) by (bit_vector);
}

pub proof fn qwords_join(a: u128)
    ensures qwords(lo64(a), hi64(a)) == a
{
    assert(((a as u64) as u128) | ((((a >> 64u128) as u64) as u128) << 64u128) == a)
        by (bit_vector);
}

// ============================================================
// Doubleword views
// ============================================================

pub proof fn dword_dwords(d0: u32, d1: u32, d2: u32, d3: u32)
    ensures
        dword(dwords(d0, d1, d2, d3), 0) == d0,
        dword(dwords(d0, d1, d2, d3), 1) == d1,
        dword(dwords(d0, d1, d2, d3), 2) == d2,
        dword(dwords(d0, d1, d2, d3), 3) == d3,
{
    let lo = (d0 as u64) | ((d1 as u64) << 32);
    let hi = (d2 as u64) | ((d3 as u64) << 32);
    let r = (lo as u128) | ((hi as u128) << 64);

    assert(r as u32 == d0 && (r >> 32) as u32 == d1 && (r >> 64) as u32 == d2 && (r >> 96) as u32
        == d3) by (bit_vector)
        requires
            lo == (d0 as u64) | ((d1 as u64) << 32),
            hi == (d2 as u64) | ((d3 as u64) << 32),
            r == (lo as u128) | ((hi as u128) << 64);
}

pub proof fn dwords_join(a: u128)
    ensures dwords(dword(a, 0), dword(a, 1), dword(a, 2), dword(a, 3)) == a
{
    assert(((a as u32) as u64) | ((((a >> 32u128) as u32) as u64) << 32u64) == a as u64)
        by (bit_vector);
    assert((((a >> 64u128) as u32) as u64) | ((((a >> 96u128) as u32) as u64) << 32u64)
        == (a >> 64u128) as u64) by (bit_vector);

    qwords_join(a);
}

pub proof fn dword_qwords(a: u128)
    ensures
        dword(a, 0) == lo64(a) as u32,
        dword(a, 1) == (lo64(a) >> 32) as u32,
        dword(a, 2) == hi64(a) as u32,
        dword(a, 3) == (hi64(a) >> 32) as u32,
{
    assert(a as u32 == (a as u64) as u32) by (bit_vector);
    assert((a >> 32) as u32 == ((a as u64) >> 32) as u32) by (bit_vector);
    assert((a >> 64) as u32 == ((a >> 64) as u64) as u32) by (bit_vector);
    assert((a >> 96) as u32 == (((a >> 64) as u64) >> 32) as u32) by (bit_vector);
}

pub proof fn dword_xor(x: u128, y: u128)
    ensures forall|i: int| 0 <= i < 4 ==> #[trigger] dword(pxor_m(x, y), i)
        == dword(x, i) ^ dword(y, i)
{
    assert((x ^ y) as u32 == (x as u32) ^ (y as u32)) by (bit_vector);
    assert(((x ^ y) >> 32) as u32 == ((x >> 32) as u32) ^ ((y >> 32) as u32)) by (bit_vector);
    assert(((x ^ y) >> 64) as u32 == ((x >> 64) as u32) ^ ((y >> 64) as u32)) by (bit_vector);
    assert(((x ^ y) >> 96) as u32 == ((x >> 96) as u32) ^ ((y >> 96) as u32)) by (bit_vector);
}

pub proof fn psrld_lanes(a: u128, count: nat)
    requires count <= 31
    ensures forall|i: int| 0 <= i < 4 ==> #[trigger] dword(psrld_m(a, count), i)
        == dword(a, i) >> (count as u32)
{
    dword_dwords(
        dword(a, 0) >> (count as u32),
        dword(a, 1) >> (count as u32),
        dword(a, 2) >> (count as u32),
        dword(a, 3) >> (count as u32),
    );
}

pub proof fn pslld_lanes(a: u128, count: nat)
    requires count <= 31
    ensures forall|i: int| 0 <= i < 4 ==> #[trigger] dword(pslld_m(a, count), i)
        == dword(a, i) << (count as u32)
{
    dword_dwords(
        dword(a, 0) << (count as u32),
        dword(a, 1) << (count as u32),
        dword(a, 2) << (count as u32),
        dword(a, 3) << (count as u32),
    );
}

pub proof fn shufps_sel(a: u128, b: u128)
    ensures
        shufps_m(a, b, 0x88) == dwords(dword(a, 0), dword(a, 2), dword(b, 0), dword(b, 2)),
        shufps_m(a, b, 0xdd) == dwords(dword(a, 1), dword(a, 3), dword(b, 1), dword(b, 3)),
{
    assert(0x88u8 & 3 == 0 && (0x88u8 >> 2) & 3 == 2) by (bit_vector);
    assert((0x88u8 >> 4) & 3 == 0 && (0x88u8 >> 6) & 3 == 2) by (bit_vector);
    assert(0xddu8 & 3 == 1 && (0xddu8 >> 2) & 3 == 3) by (bit_vector);
    assert((0xddu8 >> 4) & 3 == 1 && (0xddu8 >> 6) & 3 == 3) by (bit_vector);
}

pub proof fn pshufd_swap(a: u128)
    ensures pshufd_m(a, 0x4e) == qwords(hi64(a), lo64(a))
{
    assert(0x4eu8 & 3 == 2 && (0x4eu8 >> 2) & 3 == 3) by (bit_vector);
    assert((0x4eu8 >> 4) & 3 == 0 && (0x4eu8 >> 6) & 3 == 1) by (bit_vector);

    assert((((a >> 64u128) as u32) as u64) | ((((a >> 96u128) as u32) as u64) << 32u64)
        == (a >> 64u128) as u64) by (bit_vector);
    assert(((a as u32) as u64) | ((((a >> 32u128) as u32) as u64) << 32u64) == a as u64)
        by (bit_vector);
}

// ============================================================
// Word views
// ============================================================

pub proof fn word_words(w0: u16, w1: u16, w2: u16, w3: u16, w4: u16, w5: u16, w6: u16, w7: u16)
    ensures
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 0) == w0,
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 1) == w1,
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 2) == w2,
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 3) == w3,
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 4) == w4,
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 5) == w5,
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 6) == w6,
        word(words(w0, w1, w2, w3, w4, w5, w6, w7), 7) == w7,
{
    let d0 = (w0 as u32) | ((w1 as u32) << 16);
    let d1 = (w2 as u32) | ((w3 as u32) << 16);
    let d2 = (w4 as u32) | ((w5 as u32) << 16);
    let d3 = (w6 as u32) | ((w7 as u32) << 16);
    let lo = (d0 as u64) | ((d1 as u64) << 32);
    let hi = (d2 as u64) | ((d3 as u64) << 32);
    let r = (lo as u128) | ((hi as u128) << 64);

    assert(r as u16 == w0 && (r >> 16) as u16 == w1 && (r >> 32) as u16 == w2
        && (r >> 48) as u16 == w3 && (r >> 64) as u16 == w4 && (r >> 80) as u16 == w5
        && (r >> 96) as u16 == w6 && (r >> 112) as u16 == w7) by (bit_vector)
        requires
            d0 == (w0 as u32) | ((w1 as u32) << 16),
            d1 == (w2 as u32) | ((w3 as u32) << 16),
            d2 == (w4 as u32) | ((w5 as u32) << 16),
            d3 == (w6 as u32) | ((w7 as u32) << 16),
            lo == (d0 as u64) | ((d1 as u64) << 32),
            hi == (d2 as u64) | ((d3 as u64) << 32),
            r == (lo as u128) | ((hi as u128) << 64);
}

pub proof fn word_qwords(a: u128)
    ensures
        word(a, 0) == lo64(a) as u16,
        word(a, 1) == (lo64(a) >> 16) as u16,
        word(a, 2) == (lo64(a) >> 32) as u16,
        word(a, 3) == (lo64(a) >> 48) as u16,
        word(a, 4) == hi64(a) as u16,
        word(a, 5) == (hi64(a) >> 16) as u16,
        word(a, 6) == (hi64(a) >> 32) as u16,
        word(a, 7) == (hi64(a) >> 48) as u16,
{
    assert(a as u16 == (a as u64) as u16) by (bit_vector);
    assert((a >> 16) as u16 == ((a as u64) >> 16) as u16) by (bit_vector);
    assert((a >> 32) as u16 == ((a as u64) >> 32) as u16) by (bit_vector);
    assert((a >> 48) as u16 == ((a as u64) >> 48) as u16) by (bit_vector);
    assert((a >> 64) as u16 == ((a >> 64) as u64) as u16) by (bit_vector);
    assert((a >> 80) as u16 == (((a >> 64) as u64) >> 16) as u16) by (bit_vector);
    assert((a >> 96) as u16 == (((a >> 64) as u64) >> 32) as u16) by (bit_vector);
    assert((a >> 112) as u16 == (((a >> 64) as u64) >> 48) as u16) by (bit_vector);
}

pub proof fn word_xor(x: u128, y: u128)
    ensures forall|i: int| 0 <= i < 8 ==> #[trigger] word(pxor_m(x, y), i)
        == word(x, i) ^ word(y, i)
{
    assert((x ^ y) as u16 == (x as u16) ^ (y as u16)) by (bit_vector);
    assert(((x ^ y) >> 16) as u16 == ((x >> 16) as u16) ^ ((y >> 16) as u16)) by (bit_vector);
    assert(((x ^ y) >> 32) as u16 == ((x >> 32) as u16) ^ ((y >> 32) as u16)) by (bit_vector);
    assert(((x ^ y) >> 48) as u16 == ((x >> 48) as u16) ^ ((y >> 48) as u16)) by (bit_vector);
    assert(((x ^ y) >> 64) as u16 == ((x >> 64) as u16) ^ ((y >> 64) as u16)) by (bit_vector);
    assert(((x ^ y) >> 80) as u16 == ((x >> 80) as u16) ^ ((y >> 80) as u16)) by (bit_vector);
    assert(((x ^ y) >> 96) as u16 == ((x >> 96) as u16) ^ ((y >> 96) as u16)) by (bit_vector);
    assert(((x ^ y) >> 112) as u16 == ((x >> 112) as u16) ^ ((y >> 112) as u16)) by (bit_vector);
}

pub proof fn psrlw_lanes(a: u128, count: nat)
    requires count <= 15
    ensures forall|i: int| 0 <= i < 8 ==> #[trigger] word(psrlw_m(a, count), i)
        == word(a, i) >> (count as u16)
{
    word_words(
        word(a, 0) >> (count as u16),
        word(a, 1) >> (count as u16),
        word(a, 2) >> (count as u16),
        word(a, 3) >> (count as u16),
        word(a, 4) >> (count as u16),
        word(a, 5) >> (count as u16),
        word(a, 6) >> (count as u16),
        word(a, 7) >> (count as u16),
    );
}

pub proof fn psllw_lanes(a: u128, count: nat)
    requires count <= 15
    ensures forall|i: int| 0 <= i < 8 ==> #[trigger] word(psllw_m(a, count), i)
        == word(a, i) << (count as u16)
{
    word_words(
        word(a, 0) << (count as u16),
        word(a, 1) << (count as u16),
        word(a, 2) << (count as u16),
        word(a, 3) << (count as u16),
        word(a, 4) << (count as u16),
        word(a, 5) << (count as u16),
        word(a, 6) << (count as u16),
        word(a, 7) << (count as u16),
    );
}

pub proof fn pblendw_cc(a: u128, b: u128)
    ensures pblendw_m(a, b, 0xcc) == dwords(dword(a, 0), dword(b, 1), dword(a, 2), dword(b, 3))
{
    assert(0xccu8 & 0x01 == 0 && 0xccu8 & 0x02 == 0) by (bit_vector);
    assert(0xccu8 & 0x04 != 0 && 0xccu8 & 0x08 != 0) by (bit_vector);
    assert(0xccu8 & 0x10 == 0 && 0xccu8 & 0x20 == 0) by (bit_vector);
    assert(0xccu8 & 0x40 != 0 && 0xccu8 & 0x80 != 0) by (bit_vector);

    assert(((a as u16) as u32) | ((((a >> 16) as u16) as u32) << 16) == a as u32)
        by (bit_vector);
    assert((((b >> 32) as u16) as u32) | ((((b >> 48) as u16) as u32) << 16) == (b >> 32) as u32)
        by (bit_vector);
    assert((((a >> 64) as u16) as u32) | ((((a >> 80) as u16) as u32) << 16) == (a >> 64) as u32)
        by (bit_vector);
    assert((((b >> 96) as u16) as u32) | ((((b >> 112) as u16) as u32) << 16) == (b >> 96) as u32)
        by (bit_vector);
}

// ============================================================
// Byte views
// ============================================================

pub proof fn byte_word(a: u128)
    ensures
        byte(a, 0) == word(a, 0) as u8,
        byte(a, 1) == (word(a, 0) >> 8) as u8,
        byte(a, 2) == word(a, 1) as u8,
        byte(a, 3) == (word(a, 1) >> 8) as u8,
        byte(a, 4) == word(a, 2) as u8,
        byte(a, 5) == (word(a, 2) >> 8) as u8,
        byte(a, 6) == word(a, 3) as u8,
        byte(a, 7) == (word(a, 3) >> 8) as u8,
        byte(a, 8) == word(a, 4) as u8,
        byte(a, 9) == (word(a, 4) >> 8) as u8,
        byte(a, 10) == word(a, 5) as u8,
        byte(a, 11) == (word(a, 5) >> 8) as u8,
        byte(a, 12) == word(a, 6) as u8,
        byte(a, 13) == (word(a, 6) >> 8) as u8,
        byte(a, 14) == word(a, 7) as u8,
        byte(a, 15) == (word(a, 7) >> 8) as u8,
{
    assert(a as u8 == (a as u16) as u8) by (bit_vector);
    assert((a >> 8) as u8 == ((a as u16) >> 8) as u8) by (bit_vector);
    assert((a >> 16) as u8 == ((a >> 16) as u16) as u8) by (bit_vector);
    assert((a >> 24) as u8 == (((a >> 16) as u16) >> 8) as u8) by (bit_vector);
    assert((a >> 32) as u8 == ((a >> 32) as u16) as u8) by (bit_vector);
    assert((a >> 40) as u8 == (((a >> 32) as u16) >> 8) as u8) by (bit_vector);
    assert((a >> 48) as u8 == ((a >> 48) as u16) as u8) by (bit_vector);
    assert((a >> 56) as u8 == (((a >> 48) as u16) >> 8) as u8) by (bit_vector);
    assert((a >> 64) as u8 == ((a >> 64) as u16) as u8) by (bit_vector);
    assert((a >> 72) as u8 == (((a >> 64) as u16) >> 8) as u8) by (bit_vector);
    assert((a >> 80) as u8 == ((a >> 80) as u16) as u8) by (bit_vector);
    assert((a >> 88) as u8 == (((a >> 80) as u16) >> 8) as u8) by (bit_vector);
    assert((a >> 96) as u8 == ((a >> 96) as u16) as u8) by (bit_vector);
    assert((a >> 104) as u8 == (((a >> 96) as u16) >> 8) as u8) by (bit_vector);
    assert((a >> 112) as u8 == ((a >> 112) as u16) as u8) by (bit_vector);
    assert((a >> 120) as u8 == (((a >> 112) as u16) >> 8) as u8) by (bit_vector);
}

pub proof fn byte_bytes(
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
)
    ensures ({
        let r = bytes(b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15);

        &&& byte(r, 0) == b0
        &&& byte(r, 1) == b1
        &&& byte(r, 2) == b2
        &&& byte(r, 3) == b3
        &&& byte(r, 4) == b4
        &&& byte(r, 5) == b5
        &&& byte(r, 6) == b6
        &&& byte(r, 7) == b7
        &&& byte(r, 8) == b8
        &&& byte(r, 9) == b9
        &&& byte(r, 10) == b10
        &&& byte(r, 11) == b11
        &&& byte(r, 12) == b12
        &&& byte(r, 13) == b13
        &&& byte(r, 14) == b14
        &&& byte(r, 15) == b15
    })
{
    let w0 = (b0 as u16) | ((b1 as u16) << 8);
    let w1 = (b2 as u16) | ((b3 as u16) << 8);
    let w2 = (b4 as u16) | ((b5 as u16) << 8);
    let w3 = (b6 as u16) | ((b7 as u16) << 8);
    let w4 = (b8 as u16) | ((b9 as u16) << 8);
    let w5 = (b10 as u16) | ((b11 as u16) << 8);
    let w6 = (b12 as u16) | ((b13 as u16) << 8);
    let w7 = (b14 as u16) | ((b15 as u16) << 8);

    word_words(w0, w1, w2, w3, w4, w5, w6, w7);
    byte_word(words(w0, w1, w2, w3, w4, w5, w6, w7));

    assert(w0 as u8 == b0 && (w0 >> 8) as u8 == b1) by (bit_vector)
        requires w0 == (b0 as u16) | ((b1 as u16) << 8);
    assert(w1 as u8 == b2 && (w1 >> 8) as u8 == b3) by (bit_vector)
        requires w1 == (b2 as u16) | ((b3 as u16) << 8);
    assert(w2 as u8 == b4 && (w2 >> 8) as u8 == b5) by (bit_vector)
        requires w2 == (b4 as u16) | ((b5 as u16) << 8);
    assert(w3 as u8 == b6 && (w3 >> 8) as u8 == b7) by (bit_vector)
        requires w3 == (b6 as u16) | ((b7 as u16) << 8);
    assert(w4 as u8 == b8 && (w4 >> 8) as u8 == b9) by (bit_vector)
        requires w4 == (b8 as u16) | ((b9 as u16) << 8);
    assert(w5 as u8 == b10 && (w5 >> 8) as u8 == b11) by (bit_vector)
        requires w5 == (b10 as u16) | ((b11 as u16) << 8);
    assert(w6 as u8 == b12 && (w6 >> 8) as u8 == b13) by (bit_vector)
        requires w6 == (b12 as u16) | ((b13 as u16) << 8);
    assert(w7 as u8 == b14 && (w7 >> 8) as u8 == b15) by (bit_vector)
        requires w7 == (b14 as u16) | ((b15 as u16) << 8);
}

pub proof fn byte_qwords(a: u128)
    ensures
        byte(a, 0) == lo64(a) as u8,
        byte(a, 1) == (lo64(a) >> 8) as u8,
        byte(a, 2) == (lo64(a) >> 16) as u8,
        byte(a, 3) == (lo64(a) >> 24) as u8,
        byte(a, 4) == (lo64(a) >> 32) as u8,
        byte(a, 5) == (lo64(a) >> 40) as u8,
        byte(a, 6) == (lo64(a) >> 48) as u8,
        byte(a, 7) == (lo64(a) >> 56) as u8,
        byte(a, 8) == hi64(a) as u8,
        byte(a, 9) == (hi64(a) >> 8) as u8,
        byte(a, 10) == (hi64(a) >> 16) as u8,
        byte(a, 11) == (hi64(a) >> 24) as u8,
        byte(a, 12) == (hi64(a) >> 32) as u8,
        byte(a, 13) == (hi64(a) >> 40) as u8,
        byte(a, 14) == (hi64(a) >> 48) as u8,
        byte(a, 15) == (hi64(a) >> 56) as u8,
{
    assert(a as u8 == (a as u64) as u8) by (bit_vector);
    assert((a >> 8) as u8 == ((a as u64) >> 8) as u8) by (bit_vector);
    assert((a >> 16) as u8 == ((a as u64) >> 16) as u8) by (bit_vector);
    assert((a >> 24) as u8 == ((a as u64) >> 24) as u8) by (bit_vector);
    assert((a >> 32) as u8 == ((a as u64) >> 32) as u8) by (bit_vector);
    assert((a >> 40) as u8 == ((a as u64) >> 40) as u8) by (bit_vector);
    assert((a >> 48) as u8 == ((a as u64) >> 48) as u8) by (bit_vector);
    assert((a >> 56) as u8 == ((a as u64) >> 56) as u8) by (bit_vector);
    assert((a >> 64) as u8 == ((a >> 64) as u64) as u8) by (bit_vector);
    assert((a >> 72) as u8 == (((a >> 64) as u64) >> 8) as u8) by (bit_vector);
    assert((a >> 80) as u8 == (((a >> 64) as u64) >> 16) as u8) by (bit_vector);
    assert((a >> 88) as u8 == (((a >> 64) as u64) >> 24) as u8) by (bit_vector);
    assert((a >> 96) as u8 == (((a >> 64) as u64) >> 32) as u8) by (bit_vector);
    assert((a >> 104) as u8 == (((a >> 64) as u64) >> 40) as u8) by (bit_vector);
    assert((a >> 112) as u8 == (((a >> 64) as u64) >> 48) as u8) by (bit_vector);
    assert((a >> 120) as u8 == (((a >> 64) as u64) >> 56) as u8) by (bit_vector);
}

pub proof fn byte_xor(x: u128, y: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(pxor_m(x, y), i)
        == byte(x, i) ^ byte(y, i)
{
    assert((x ^ y) as u8 == (x as u8) ^ (y as u8)) by (bit_vector);
    assert(((x ^ y) >> 8) as u8 == ((x >> 8) as u8) ^ ((y >> 8) as u8)) by (bit_vector);
    assert(((x ^ y) >> 16) as u8 == ((x >> 16) as u8) ^ ((y >> 16) as u8)) by (bit_vector);
    assert(((x ^ y) >> 24) as u8 == ((x >> 24) as u8) ^ ((y >> 24) as u8)) by (bit_vector);
    assert(((x ^ y) >> 32) as u8 == ((x >> 32) as u8) ^ ((y >> 32) as u8)) by (bit_vector);
    assert(((x ^ y) >> 40) as u8 == ((x >> 40) as u8) ^ ((y >> 40) as u8)) by (bit_vector);
    assert(((x ^ y) >> 48) as u8 == ((x >> 48) as u8) ^ ((y >> 48) as u8)) by (bit_vector);
    assert(((x ^ y) >> 56) as u8 == ((x >> 56) as u8) ^ ((y >> 56) as u8)) by (bit_vector);
    assert(((x ^ y) >> 64) as u8 == ((x >> 64) as u8) ^ ((y >> 64) as u8)) by (bit_vector);
    assert(((x ^ y) >> 72) as u8 == ((x >> 72) as u8) ^ ((y >> 72) as u8)) by (bit_vector);
    assert(((x ^ y) >> 80) as u8 == ((x >> 80) as u8) ^ ((y >> 80) as u8)) by (bit_vector);
    assert(((x ^ y) >> 88) as u8 == ((x >> 88) as u8) ^ ((y >> 88) as u8)) by (bit_vector);
    assert(((x ^ y) >> 96) as u8 == ((x >> 96) as u8) ^ ((y >> 96) as u8)) by (bit_vector);
    assert(((x ^ y) >> 104) as u8 == ((x >> 104) as u8) ^ ((y >> 104) as u8)) by (bit_vector);
    assert(((x ^ y) >> 112) as u8 == ((x >> 112) as u8) ^ ((y >> 112) as u8)) by (bit_vector);
    assert(((x ^ y) >> 120) as u8 == ((x >> 120) as u8) ^ ((y >> 120) as u8)) by (bit_vector);
}

pub proof fn pshufb_lanes(t: u128, s: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(pshufb_m(t, s), i)
        == pshufb_lane(t, byte(s, i))
{
    byte_bytes(
        pshufb_lane(t, byte(s, 0)),
        pshufb_lane(t, byte(s, 1)),
        pshufb_lane(t, byte(s, 2)),
        pshufb_lane(t, byte(s, 3)),
        pshufb_lane(t, byte(s, 4)),
        pshufb_lane(t, byte(s, 5)),
        pshufb_lane(t, byte(s, 6)),
        pshufb_lane(t, byte(s, 7)),
        pshufb_lane(t, byte(s, 8)),
        pshufb_lane(t, byte(s, 9)),
        pshufb_lane(t, byte(s, 10)),
        pshufb_lane(t, byte(s, 11)),
        pshufb_lane(t, byte(s, 12)),
        pshufb_lane(t, byte(s, 13)),
        pshufb_lane(t, byte(s, 14)),
        pshufb_lane(t, byte(s, 15)),
    );
}

pub proof fn gf2p8mulb_lanes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(gf2p8mulb_m(a, b), i)
        == gf2p8mul_byte(byte(a, i), byte(b, i))
{
    byte_bytes(
        gf2p8mul_byte(byte(a, 0), byte(b, 0)),
        gf2p8mul_byte(byte(a, 1), byte(b, 1)),
        gf2p8mul_byte(byte(a, 2), byte(b, 2)),
        gf2p8mul_byte(byte(a, 3), byte(b, 3)),
        gf2p8mul_byte(byte(a, 4), byte(b, 4)),
        gf2p8mul_byte(byte(a, 5), byte(b, 5)),
        gf2p8mul_byte(byte(a, 6), byte(b, 6)),
        gf2p8mul_byte(byte(a, 7), byte(b, 7)),
        gf2p8mul_byte(byte(a, 8), byte(b, 8)),
        gf2p8mul_byte(byte(a, 9), byte(b, 9)),
        gf2p8mul_byte(byte(a, 10), byte(b, 10)),
        gf2p8mul_byte(byte(a, 11), byte(b, 11)),
        gf2p8mul_byte(byte(a, 12), byte(b, 12)),
        gf2p8mul_byte(byte(a, 13), byte(b, 13)),
        gf2p8mul_byte(byte(a, 14), byte(b, 14)),
        gf2p8mul_byte(byte(a, 15), byte(b, 15)),
    );
}

pub proof fn pshufb_picks(t: u128)
    ensures forall|c: u8| c < 16 ==> #[trigger] pshufb_lane(t, c) == byte(t, c as int)
{
    assert forall|c: u8| c < 16 implies #[trigger] pshufb_lane(t, c) == byte(t, c as int) by {
        assert(c & 0x80 == 0 && c & 0x0f == c) by (bit_vector)
            requires c < 16;
    }
}

pub proof fn byte_dword(a: u128)
    ensures
        byte(a, 0) == dword(a, 0) as u8,
        byte(a, 1) == (dword(a, 0) >> 8) as u8,
        byte(a, 2) == (dword(a, 0) >> 16) as u8,
        byte(a, 3) == (dword(a, 0) >> 24) as u8,
        byte(a, 4) == dword(a, 1) as u8,
        byte(a, 5) == (dword(a, 1) >> 8) as u8,
        byte(a, 6) == (dword(a, 1) >> 16) as u8,
        byte(a, 7) == (dword(a, 1) >> 24) as u8,
        byte(a, 8) == dword(a, 2) as u8,
        byte(a, 9) == (dword(a, 2) >> 8) as u8,
        byte(a, 10) == (dword(a, 2) >> 16) as u8,
        byte(a, 11) == (dword(a, 2) >> 24) as u8,
        byte(a, 12) == dword(a, 3) as u8,
        byte(a, 13) == (dword(a, 3) >> 8) as u8,
        byte(a, 14) == (dword(a, 3) >> 16) as u8,
        byte(a, 15) == (dword(a, 3) >> 24) as u8,
{
    assert(a as u8 == (a as u32) as u8) by (bit_vector);
    assert((a >> 8) as u8 == ((a as u32) >> 8) as u8) by (bit_vector);
    assert((a >> 16) as u8 == ((a as u32) >> 16) as u8) by (bit_vector);
    assert((a >> 24) as u8 == ((a as u32) >> 24) as u8) by (bit_vector);
    assert((a >> 32) as u8 == ((a >> 32) as u32) as u8) by (bit_vector);
    assert((a >> 40) as u8 == (((a >> 32) as u32) >> 8) as u8) by (bit_vector);
    assert((a >> 48) as u8 == (((a >> 32) as u32) >> 16) as u8) by (bit_vector);
    assert((a >> 56) as u8 == (((a >> 32) as u32) >> 24) as u8) by (bit_vector);
    assert((a >> 64) as u8 == ((a >> 64) as u32) as u8) by (bit_vector);
    assert((a >> 72) as u8 == (((a >> 64) as u32) >> 8) as u8) by (bit_vector);
    assert((a >> 80) as u8 == (((a >> 64) as u32) >> 16) as u8) by (bit_vector);
    assert((a >> 88) as u8 == (((a >> 64) as u32) >> 24) as u8) by (bit_vector);
    assert((a >> 96) as u8 == ((a >> 96) as u32) as u8) by (bit_vector);
    assert((a >> 104) as u8 == (((a >> 96) as u32) >> 8) as u8) by (bit_vector);
    assert((a >> 112) as u8 == (((a >> 96) as u32) >> 16) as u8) by (bit_vector);
    assert((a >> 120) as u8 == (((a >> 96) as u32) >> 24) as u8) by (bit_vector);
}

pub proof fn bytes_ext(a: u128, b: u128)
    requires forall|i: int| 0 <= i < 16 ==> #[trigger] byte(a, i) == byte(b, i)
    ensures a == b
{
    assert(byte(a, 0) == byte(b, 0) && byte(a, 1) == byte(b, 1) && byte(a, 2) == byte(b, 2)
        && byte(a, 3) == byte(b, 3));
    assert(byte(a, 4) == byte(b, 4) && byte(a, 5) == byte(b, 5) && byte(a, 6) == byte(b, 6)
        && byte(a, 7) == byte(b, 7));
    assert(byte(a, 8) == byte(b, 8) && byte(a, 9) == byte(b, 9) && byte(a, 10) == byte(b, 10)
        && byte(a, 11) == byte(b, 11));
    assert(byte(a, 12) == byte(b, 12) && byte(a, 13) == byte(b, 13) && byte(a, 14) == byte(b, 14)
        && byte(a, 15) == byte(b, 15));

    assert(a == b) by (bit_vector)
        requires
            a as u8 == b as u8,
            (a >> 8) as u8 == (b >> 8) as u8,
            (a >> 16) as u8 == (b >> 16) as u8,
            (a >> 24) as u8 == (b >> 24) as u8,
            (a >> 32) as u8 == (b >> 32) as u8,
            (a >> 40) as u8 == (b >> 40) as u8,
            (a >> 48) as u8 == (b >> 48) as u8,
            (a >> 56) as u8 == (b >> 56) as u8,
            (a >> 64) as u8 == (b >> 64) as u8,
            (a >> 72) as u8 == (b >> 72) as u8,
            (a >> 80) as u8 == (b >> 80) as u8,
            (a >> 88) as u8 == (b >> 88) as u8,
            (a >> 96) as u8 == (b >> 96) as u8,
            (a >> 104) as u8 == (b >> 104) as u8,
            (a >> 112) as u8 == (b >> 112) as u8,
            (a >> 120) as u8 == (b >> 120) as u8,
    ;
}

// ============================================================
// Unpack views: byte i of the result comes from a when its
// lane is even, from b when it is odd
// ============================================================

pub proof fn punpcklbw_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpcklbw_m(a, b), i)
        == byte(if i % 2 == 0 { a } else { b }, i / 2)
{
    byte_bytes(
        byte(a, 0),
        byte(b, 0),
        byte(a, 1),
        byte(b, 1),
        byte(a, 2),
        byte(b, 2),
        byte(a, 3),
        byte(b, 3),
        byte(a, 4),
        byte(b, 4),
        byte(a, 5),
        byte(b, 5),
        byte(a, 6),
        byte(b, 6),
        byte(a, 7),
        byte(b, 7),
    );
}

pub proof fn punpckhbw_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpckhbw_m(a, b), i)
        == byte(if i % 2 == 0 { a } else { b }, 8 + i / 2)
{
    byte_bytes(
        byte(a, 8),
        byte(b, 8),
        byte(a, 9),
        byte(b, 9),
        byte(a, 10),
        byte(b, 10),
        byte(a, 11),
        byte(b, 11),
        byte(a, 12),
        byte(b, 12),
        byte(a, 13),
        byte(b, 13),
        byte(a, 14),
        byte(b, 14),
        byte(a, 15),
        byte(b, 15),
    );
}

pub proof fn punpcklwd_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpcklwd_m(a, b), i)
        == byte(if (i / 2) % 2 == 0 { a } else { b }, (i / 4) * 2 + i % 2)
{
    word_words(
        word(a, 0),
        word(b, 0),
        word(a, 1),
        word(b, 1),
        word(a, 2),
        word(b, 2),
        word(a, 3),
        word(b, 3),
    );
    byte_word(punpcklwd_m(a, b));
    byte_word(a);
    byte_word(b);
}

pub proof fn punpckhwd_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpckhwd_m(a, b), i)
        == byte(if (i / 2) % 2 == 0 { a } else { b }, 8 + (i / 4) * 2 + i % 2)
{
    word_words(
        word(a, 4),
        word(b, 4),
        word(a, 5),
        word(b, 5),
        word(a, 6),
        word(b, 6),
        word(a, 7),
        word(b, 7),
    );
    byte_word(punpckhwd_m(a, b));
    byte_word(a);
    byte_word(b);
}

pub proof fn punpckldq_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpckldq_m(a, b), i)
        == byte(if (i / 4) % 2 == 0 { a } else { b }, (i / 8) * 4 + i % 4)
{
    dword_dwords(dword(a, 0), dword(b, 0), dword(a, 1), dword(b, 1));
    byte_dword(punpckldq_m(a, b));
    byte_dword(a);
    byte_dword(b);
}

pub proof fn punpckhdq_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpckhdq_m(a, b), i)
        == byte(if (i / 4) % 2 == 0 { a } else { b }, 8 + (i / 8) * 4 + i % 4)
{
    dword_dwords(dword(a, 2), dword(b, 2), dword(a, 3), dword(b, 3));
    byte_dword(punpckhdq_m(a, b));
    byte_dword(a);
    byte_dword(b);
}

pub proof fn punpcklqdq_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpcklqdq_m(a, b), i)
        == byte(if i < 8 { a } else { b }, i % 8)
{
    qwords_lanes(lo64(a), lo64(b));
    byte_qwords(punpcklqdq_m(a, b));
    byte_qwords(a);
    byte_qwords(b);
}

pub proof fn punpckhqdq_bytes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(punpckhqdq_m(a, b), i)
        == byte(if i < 8 { a } else { b }, 8 + i % 8)
{
    qwords_lanes(hi64(a), hi64(b));
    byte_qwords(punpckhqdq_m(a, b));
    byte_qwords(a);
    byte_qwords(b);
}

// ============================================================
// Nibble views
// ============================================================

pub proof fn low_nibbles(s: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(
        pand_m(s, 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128),
        i,
    ) == byte(s, i) & 0x0f
{
    let m = s & 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;

    assert(m as u8 == (s as u8) & 0x0f && (m >> 8) as u8 == ((s >> 8) as u8) & 0x0f
        && (m >> 16) as u8 == ((s >> 16) as u8) & 0x0f
        && (m >> 24) as u8 == ((s >> 24) as u8) & 0x0f) by (bit_vector)
        requires m == s & 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;
    assert((m >> 32) as u8 == ((s >> 32) as u8) & 0x0f
        && (m >> 40) as u8 == ((s >> 40) as u8) & 0x0f
        && (m >> 48) as u8 == ((s >> 48) as u8) & 0x0f
        && (m >> 56) as u8 == ((s >> 56) as u8) & 0x0f) by (bit_vector)
        requires m == s & 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;
    assert((m >> 64) as u8 == ((s >> 64) as u8) & 0x0f
        && (m >> 72) as u8 == ((s >> 72) as u8) & 0x0f
        && (m >> 80) as u8 == ((s >> 80) as u8) & 0x0f
        && (m >> 88) as u8 == ((s >> 88) as u8) & 0x0f) by (bit_vector)
        requires m == s & 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;
    assert((m >> 96) as u8 == ((s >> 96) as u8) & 0x0f
        && (m >> 104) as u8 == ((s >> 104) as u8) & 0x0f
        && (m >> 112) as u8 == ((s >> 112) as u8) & 0x0f
        && (m >> 120) as u8 == ((s >> 120) as u8) & 0x0f) by (bit_vector)
        requires m == s & 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;
}

pub proof fn nibble_pair(w: u16)
    ensures
        ((w >> 4) as u8) & 0x0f == (w as u8) >> 4,
        (((w >> 4) >> 8) as u8) & 0x0f == ((w >> 8) as u8) >> 4,
{
    assert(((w >> 4) as u8) & 0x0f == (w as u8) >> 4) by (bit_vector);
    assert((((w >> 4) >> 8) as u8) & 0x0f == ((w >> 8) as u8) >> 4) by (bit_vector);
}

pub proof fn high_nibbles(h: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(
        pand_m(psrlw_m(h, 4), 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128),
        i,
    ) == byte(h, i) >> 4
{
    let s = psrlw_m(h, 4);

    psrlw_lanes(h, 4);
    byte_word(h);
    byte_word(s);
    low_nibbles(s);

    nibble_pair(word(h, 0));
    nibble_pair(word(h, 1));
    nibble_pair(word(h, 2));
    nibble_pair(word(h, 3));
    nibble_pair(word(h, 4));
    nibble_pair(word(h, 5));
    nibble_pair(word(h, 6));
    nibble_pair(word(h, 7));
}

}
