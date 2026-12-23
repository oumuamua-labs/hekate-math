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

//! Twins of the packed x86_64 flat multiplies (`mod x86` in
//! src/towers/), each lane proven equal to `gf_model::gf_mul`.

use vstd::prelude::*;

use super::mul::{mul_flat_128_correct, mul_flat_128_twin, pclmulqdq_sel};
use super::sse_t::{
    byte, bytes, dword, hi64, lo64, movq_xmm_m, packusdw_m, packuswb_m, pand_m, pblendw_m,
    pclmulqdq_m, pshufb_m, pslld_m, psllw_m, psrld_m, psrlw_m, punpcklqdq_m, pxor_m, sat_u8,
    sat_u16, shufps_m, word, words,
};
use super::views::{
    byte_bytes, byte_qwords, byte_xor, dword_dwords, dword_qwords, dword_xor, high_nibbles,
    pblendw_cc, pshufb_lanes, pslld_lanes, psllw_lanes, psrld_lanes, psrlw_lanes, qwords_lanes,
    shufps_sel, word_qwords, word_words, word_xor,
};

use crate::bridge::gf_model::{gf_mul, pow2};
use crate::bridge::{clmul64, clmul64_bound, clmul64_lanes, clmul64_xor_l, clmul64_xor_r};
use crate::lanes::{
    mul_flat_8_lanes, mul_flat_8_lanes_correct, mul_flat_16_lanes, mul_flat_16_lanes_correct,
    mul_flat_32_lanes, mul_flat_32_lanes_correct, mul_flat_64_lanes, mul_flat_64_lanes_correct,
    shift_fold_16, shift_fold_16_is_lanes, shift_fold_32, shift_fold_32_is_lanes, table_fold_8,
    table_fold_8_is_lanes, tbl_hi_8, tbl_lo_8,
};

verus! {

// ============================================================
// mul_flat_packed_8, block8.rs: bytes {0, 4, 6}, {1, 3, 7} and
// {2, 5} of a quadword multiply together, each diagonal product
// lands in its own word and PBLENDW drops the cross terms; the
// fold reads the two nibble tables through PSHUFB
// ============================================================

pub open spec fn tbl_lo_8_m() -> u128 {
    bytes(
        tbl_lo_8(0),
        tbl_lo_8(1),
        tbl_lo_8(2),
        tbl_lo_8(3),
        tbl_lo_8(4),
        tbl_lo_8(5),
        tbl_lo_8(6),
        tbl_lo_8(7),
        tbl_lo_8(8),
        tbl_lo_8(9),
        tbl_lo_8(10),
        tbl_lo_8(11),
        tbl_lo_8(12),
        tbl_lo_8(13),
        tbl_lo_8(14),
        tbl_lo_8(15),
    )
}

pub open spec fn tbl_hi_8_m() -> u128 {
    bytes(
        tbl_hi_8(0),
        tbl_hi_8(1),
        tbl_hi_8(2),
        tbl_hi_8(3),
        tbl_hi_8(4),
        tbl_hi_8(5),
        tbl_hi_8(6),
        tbl_hi_8(7),
        tbl_hi_8(8),
        tbl_hi_8(9),
        tbl_hi_8(10),
        tbl_hi_8(11),
        tbl_hi_8(12),
        tbl_hi_8(13),
        tbl_hi_8(14),
        tbl_hi_8(15),
    )
}

pub open spec fn mul_flat_packed_8_twin(a: u128, b: u128) -> u128 {
    let m046 = 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128;
    let m137 = 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128;
    let m25 = 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128;
    let m_lo = 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    let m_nib = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;

    let a046 = pand_m(a, m046);
    let b046 = pand_m(b, m046);
    let a137 = pand_m(a, m137);
    let b137 = pand_m(b, m137);
    let a25 = pand_m(a, m25);
    let b25 = pand_m(b, m25);

    let z_lo = pblendw_m(
        pblendw_m(pclmulqdq_m(a046, b046, 0x00), pclmulqdq_m(a137, b137, 0x00), 0x8a),
        pclmulqdq_m(a25, b25, 0x00),
        0x24,
    );
    let z_hi = pblendw_m(
        pblendw_m(pclmulqdq_m(a046, b046, 0x11), pclmulqdq_m(a137, b137, 0x11), 0x8a),
        pclmulqdq_m(a25, b25, 0x11),
        0x24,
    );

    let l = packuswb_m(pand_m(z_lo, m_lo), pand_m(z_hi, m_lo));
    let h = packuswb_m(psrlw_m(z_lo, 8), psrlw_m(z_hi, 8));

    let h_hi = pand_m(psrlw_m(h, 4), m_nib);
    let r = pxor_m(pshufb_m(tbl_lo_8_m(), h), pshufb_m(tbl_hi_8_m(), h_hi));

    pxor_m(l, r)
}

proof fn tbl_rows_8(n: u8)
    requires n < 16
    ensures
        byte(tbl_lo_8_m(), n as int) == tbl_lo_8(n),
        byte(tbl_hi_8_m(), n as int) == tbl_hi_8(n),
{
    byte_bytes(
        tbl_lo_8(0),
        tbl_lo_8(1),
        tbl_lo_8(2),
        tbl_lo_8(3),
        tbl_lo_8(4),
        tbl_lo_8(5),
        tbl_lo_8(6),
        tbl_lo_8(7),
        tbl_lo_8(8),
        tbl_lo_8(9),
        tbl_lo_8(10),
        tbl_lo_8(11),
        tbl_lo_8(12),
        tbl_lo_8(13),
        tbl_lo_8(14),
        tbl_lo_8(15),
    );
    byte_bytes(
        tbl_hi_8(0),
        tbl_hi_8(1),
        tbl_hi_8(2),
        tbl_hi_8(3),
        tbl_hi_8(4),
        tbl_hi_8(5),
        tbl_hi_8(6),
        tbl_hi_8(7),
        tbl_hi_8(8),
        tbl_hi_8(9),
        tbl_hi_8(10),
        tbl_hi_8(11),
        tbl_hi_8(12),
        tbl_hi_8(13),
        tbl_hi_8(14),
        tbl_hi_8(15),
    );
}

spec fn fold_packed_8(l: u128, h: u128) -> u128 {
    let m_nib = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;

    let h_hi = pand_m(psrlw_m(h, 4), m_nib);
    let r = pxor_m(pshufb_m(tbl_lo_8_m(), h), pshufb_m(tbl_hi_8_m(), h_hi));

    pxor_m(l, r)
}

proof fn fold_packed_8_lanes(l: u128, h: u128)
    requires forall|i: int| 0 <= i < 16 ==> #[trigger] byte(h, i) < 0x80
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(fold_packed_8(l, h), i)
        == table_fold_8(byte(l, i), byte(h, i))
{
    let m_nib = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128;

    let h_hi = pand_m(psrlw_m(h, 4), m_nib);
    let t_lo = pshufb_m(tbl_lo_8_m(), h);
    let t_hi = pshufb_m(tbl_hi_8_m(), h_hi);

    high_nibbles(h);
    pshufb_lanes(tbl_lo_8_m(), h);
    pshufb_lanes(tbl_hi_8_m(), h_hi);
    byte_xor(t_lo, t_hi);
    byte_xor(l, pxor_m(t_lo, t_hi));

    assert forall|i: int| 0 <= i < 16 implies #[trigger] byte(fold_packed_8(l, h), i)
        == table_fold_8(byte(l, i), byte(h, i)) by {
        let c = byte(h, i);

        assert(c & 0x80 == 0 && c & 0x0f < 16) by (bit_vector)
            requires c < 0x80u8;
        assert((c >> 4) & 0x80 == 0 && (c >> 4) & 0x0f == c >> 4 && c >> 4 < 16) by (bit_vector);

        tbl_rows_8(c & 0x0f);
        tbl_rows_8(c >> 4);
    }
}

proof fn clmul64_xor3(x0: u64, x1: u64, x2: u64, y0: u64, y1: u64, y2: u64)
    ensures clmul64((x0 ^ x1) ^ x2, (y0 ^ y1) ^ y2)
        == (((clmul64(x0, y0) ^ clmul64(x0, y1)) ^ clmul64(x0, y2))
            ^ ((clmul64(x1, y0) ^ clmul64(x1, y1)) ^ clmul64(x1, y2)))
            ^ ((clmul64(x2, y0) ^ clmul64(x2, y1)) ^ clmul64(x2, y2))
{
    let y = (y0 ^ y1) ^ y2;

    clmul64_xor_l(x0 ^ x1, x2, y);
    clmul64_xor_l(x0, x1, y);

    clmul64_xor_r(x0, y0 ^ y1, y2);
    clmul64_xor_r(x0, y0, y1);
    clmul64_xor_r(x1, y0 ^ y1, y2);
    clmul64_xor_r(x1, y0, y1);
    clmul64_xor_r(x2, y0 ^ y1, y2);
    clmul64_xor_r(x2, y0, y1);
}

proof fn lane_set_046(qa: u64, qb: u64)
    ensures ({
        let m = 0x00ff_00ff_0000_00ffu64;
        let x = clmul64(qa & m, qb & m);

        &&& word(x, 0) == clmul64((qa as u8) as u64, (qb as u8) as u64) as u16
        &&& word(x, 4)
            == clmul64(((qa >> 32) as u8) as u64, ((qb >> 32) as u8) as u64) as u16
        &&& word(x, 6)
            == clmul64(((qa >> 48) as u8) as u64, ((qb >> 48) as u8) as u64) as u16
    })
{
    let m = 0x00ff_00ff_0000_00ffu64;

    let a0 = (qa as u8) as u64;
    let a4 = ((qa >> 32) as u8) as u64;
    let a6 = ((qa >> 48) as u8) as u64;
    let b0 = (qb as u8) as u64;
    let b4 = ((qb >> 32) as u8) as u64;
    let b6 = ((qb >> 48) as u8) as u64;

    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);

    assert(qa & m == ((a0 << 0) ^ (a4 << 32)) ^ (a6 << 48)) by (bit_vector)
        requires
            m == 0x00ff_00ff_0000_00ffu64,
            a0 == (qa as u8) as u64,
            a4 == ((qa >> 32) as u8) as u64,
            a6 == ((qa >> 48) as u8) as u64;
    assert(qb & m == ((b0 << 0) ^ (b4 << 32)) ^ (b6 << 48)) by (bit_vector)
        requires
            m == 0x00ff_00ff_0000_00ffu64,
            b0 == (qb as u8) as u64,
            b4 == ((qb >> 32) as u8) as u64,
            b6 == ((qb >> 48) as u8) as u64;

    clmul64_xor3(a0 << 0, a4 << 32, a6 << 48, b0 << 0, b4 << 32, b6 << 48);

    clmul64_lanes(a0, b0, 0, 0, 8);
    clmul64_lanes(a0, b4, 0, 32, 8);
    clmul64_lanes(a0, b6, 0, 48, 8);
    clmul64_lanes(a4, b0, 32, 0, 8);
    clmul64_lanes(a4, b4, 32, 32, 8);
    clmul64_lanes(a4, b6, 32, 48, 8);
    clmul64_lanes(a6, b0, 48, 0, 8);
    clmul64_lanes(a6, b4, 48, 32, 8);
    clmul64_lanes(a6, b6, 48, 48, 8);

    let p00 = clmul64(a0, b0);
    let p04 = clmul64(a0, b4);
    let p06 = clmul64(a0, b6);
    let p40 = clmul64(a4, b0);
    let p44 = clmul64(a4, b4);
    let p46 = clmul64(a4, b6);
    let p60 = clmul64(a6, b0);
    let p64 = clmul64(a6, b4);
    let p66 = clmul64(a6, b6);
    let x = clmul64(qa & m, qb & m);

    assert(x == ((((p00 << 0) ^ (p04 << 32)) ^ (p06 << 48))
        ^ (((p40 << 32) ^ (p44 << 64)) ^ (p46 << 80)))
        ^ (((p60 << 48) ^ (p64 << 80)) ^ (p66 << 96)));
    assert(x as u16 == p00 as u16 && (x >> 64) as u16 == p44 as u16
        && (x >> 96) as u16 == p66 as u16) by (bit_vector)
        requires
            x == ((((p00 << 0) ^ (p04 << 32)) ^ (p06 << 48))
                ^ (((p40 << 32) ^ (p44 << 64)) ^ (p46 << 80)))
                ^ (((p60 << 48) ^ (p64 << 80)) ^ (p66 << 96)),
            p00 < 0x8000u128,
            p04 < 0x8000u128,
            p06 < 0x8000u128,
            p40 < 0x8000u128,
            p44 < 0x8000u128,
            p46 < 0x8000u128,
            p60 < 0x8000u128,
            p64 < 0x8000u128;
}

proof fn lane_set_137(qa: u64, qb: u64)
    ensures ({
        let m = 0xff00_0000_ff00_ff00u64;
        let x = clmul64(qa & m, qb & m);

        &&& word(x, 1)
            == clmul64(((qa >> 8) as u8) as u64, ((qb >> 8) as u8) as u64) as u16
        &&& word(x, 3)
            == clmul64(((qa >> 24) as u8) as u64, ((qb >> 24) as u8) as u64) as u16
        &&& word(x, 7)
            == clmul64(((qa >> 56) as u8) as u64, ((qb >> 56) as u8) as u64) as u16
    })
{
    let m = 0xff00_0000_ff00_ff00u64;

    let a1 = ((qa >> 8) as u8) as u64;
    let a3 = ((qa >> 24) as u8) as u64;
    let a7 = ((qa >> 56) as u8) as u64;
    let b1 = ((qb >> 8) as u8) as u64;
    let b3 = ((qb >> 24) as u8) as u64;
    let b7 = ((qb >> 56) as u8) as u64;

    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);

    assert(qa & m == ((a1 << 8) ^ (a3 << 24)) ^ (a7 << 56)) by (bit_vector)
        requires
            m == 0xff00_0000_ff00_ff00u64,
            a1 == ((qa >> 8) as u8) as u64,
            a3 == ((qa >> 24) as u8) as u64,
            a7 == ((qa >> 56) as u8) as u64;
    assert(qb & m == ((b1 << 8) ^ (b3 << 24)) ^ (b7 << 56)) by (bit_vector)
        requires
            m == 0xff00_0000_ff00_ff00u64,
            b1 == ((qb >> 8) as u8) as u64,
            b3 == ((qb >> 24) as u8) as u64,
            b7 == ((qb >> 56) as u8) as u64;

    clmul64_xor3(a1 << 8, a3 << 24, a7 << 56, b1 << 8, b3 << 24, b7 << 56);

    clmul64_lanes(a1, b1, 8, 8, 8);
    clmul64_lanes(a1, b3, 8, 24, 8);
    clmul64_lanes(a1, b7, 8, 56, 8);
    clmul64_lanes(a3, b1, 24, 8, 8);
    clmul64_lanes(a3, b3, 24, 24, 8);
    clmul64_lanes(a3, b7, 24, 56, 8);
    clmul64_lanes(a7, b1, 56, 8, 8);
    clmul64_lanes(a7, b3, 56, 24, 8);
    clmul64_lanes(a7, b7, 56, 56, 8);

    let p11 = clmul64(a1, b1);
    let p13 = clmul64(a1, b3);
    let p17 = clmul64(a1, b7);
    let p31 = clmul64(a3, b1);
    let p33 = clmul64(a3, b3);
    let p37 = clmul64(a3, b7);
    let p71 = clmul64(a7, b1);
    let p73 = clmul64(a7, b3);
    let p77 = clmul64(a7, b7);
    let x = clmul64(qa & m, qb & m);

    assert(x == ((((p11 << 16) ^ (p13 << 32)) ^ (p17 << 64))
        ^ (((p31 << 32) ^ (p33 << 48)) ^ (p37 << 80)))
        ^ (((p71 << 64) ^ (p73 << 80)) ^ (p77 << 112)));
    assert((x >> 16) as u16 == p11 as u16 && (x >> 48) as u16 == p33 as u16
        && (x >> 112) as u16 == p77 as u16) by (bit_vector)
        requires
            x == ((((p11 << 16) ^ (p13 << 32)) ^ (p17 << 64))
                ^ (((p31 << 32) ^ (p33 << 48)) ^ (p37 << 80)))
                ^ (((p71 << 64) ^ (p73 << 80)) ^ (p77 << 112)),
            p11 < 0x8000u128,
            p13 < 0x8000u128,
            p17 < 0x8000u128,
            p31 < 0x8000u128,
            p33 < 0x8000u128,
            p37 < 0x8000u128,
            p71 < 0x8000u128,
            p73 < 0x8000u128;
}

proof fn lane_set_25(qa: u64, qb: u64)
    ensures ({
        let m = 0x0000_ff00_00ff_0000u64;
        let x = clmul64(qa & m, qb & m);

        &&& word(x, 2)
            == clmul64(((qa >> 16) as u8) as u64, ((qb >> 16) as u8) as u64) as u16
        &&& word(x, 5)
            == clmul64(((qa >> 40) as u8) as u64, ((qb >> 40) as u8) as u64) as u16
    })
{
    let m = 0x0000_ff00_00ff_0000u64;

    let a2 = ((qa >> 16) as u8) as u64;
    let a5 = ((qa >> 40) as u8) as u64;
    let b2 = ((qb >> 16) as u8) as u64;
    let b5 = ((qb >> 40) as u8) as u64;

    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);

    assert(qa & m == (a2 << 16) ^ (a5 << 40)) by (bit_vector)
        requires
            m == 0x0000_ff00_00ff_0000u64,
            a2 == ((qa >> 16) as u8) as u64,
            a5 == ((qa >> 40) as u8) as u64;
    assert(qb & m == (b2 << 16) ^ (b5 << 40)) by (bit_vector)
        requires
            m == 0x0000_ff00_00ff_0000u64,
            b2 == ((qb >> 16) as u8) as u64,
            b5 == ((qb >> 40) as u8) as u64;

    clmul64_xor_l(a2 << 16, a5 << 40, qb & m);
    clmul64_xor_r(a2 << 16, b2 << 16, b5 << 40);
    clmul64_xor_r(a5 << 40, b2 << 16, b5 << 40);

    clmul64_lanes(a2, b2, 16, 16, 8);
    clmul64_lanes(a2, b5, 16, 40, 8);
    clmul64_lanes(a5, b2, 40, 16, 8);
    clmul64_lanes(a5, b5, 40, 40, 8);

    let p22 = clmul64(a2, b2);
    let p25 = clmul64(a2, b5);
    let p52 = clmul64(a5, b2);
    let p55 = clmul64(a5, b5);
    let x = clmul64(qa & m, qb & m);

    assert(x == ((p22 << 32) ^ (p25 << 56)) ^ ((p52 << 56) ^ (p55 << 80)));
    assert((x >> 32) as u16 == p22 as u16 && (x >> 80) as u16 == p55 as u16) by (bit_vector)
        requires
            x == ((p22 << 32) ^ (p25 << 56)) ^ ((p52 << 56) ^ (p55 << 80)),
            p22 < 0x8000u128,
            p25 < 0x8000u128,
            p52 < 0x8000u128;
}

proof fn mask_sets_8(a: u128)
    ensures
        lo64(pand_m(a, 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128))
            == lo64(a) & 0x00ff_00ff_0000_00ff,
        hi64(pand_m(a, 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128))
            == hi64(a) & 0x00ff_00ff_0000_00ff,
        lo64(pand_m(a, 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128))
            == lo64(a) & 0xff00_0000_ff00_ff00,
        hi64(pand_m(a, 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128))
            == hi64(a) & 0xff00_0000_ff00_ff00,
        lo64(pand_m(a, 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128))
            == lo64(a) & 0x0000_ff00_00ff_0000,
        hi64(pand_m(a, 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128))
            == hi64(a) & 0x0000_ff00_00ff_0000,
{
    assert((a & 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128) as u64
        == (a as u64) & 0x00ff_00ff_0000_00ff
        && ((a & 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128) >> 64) as u64
            == ((a >> 64) as u64) & 0x00ff_00ff_0000_00ff) by (bit_vector);
    assert((a & 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128) as u64
        == (a as u64) & 0xff00_0000_ff00_ff00
        && ((a & 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128) >> 64) as u64
            == ((a >> 64) as u64) & 0xff00_0000_ff00_ff00) by (bit_vector);
    assert((a & 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128) as u64
        == (a as u64) & 0x0000_ff00_00ff_0000
        && ((a & 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128) >> 64) as u64
            == ((a >> 64) as u64) & 0x0000_ff00_00ff_0000) by (bit_vector);
}

proof fn pblendw_sets(xa: u128, xb: u128, xc: u128)
    ensures ({
        let z = pblendw_m(pblendw_m(xa, xb, 0x8a), xc, 0x24);

        &&& word(z, 0) == word(xa, 0)
        &&& word(z, 1) == word(xb, 1)
        &&& word(z, 2) == word(xc, 2)
        &&& word(z, 3) == word(xb, 3)
        &&& word(z, 4) == word(xa, 4)
        &&& word(z, 5) == word(xc, 5)
        &&& word(z, 6) == word(xa, 6)
        &&& word(z, 7) == word(xb, 7)
    })
{
    let y = pblendw_m(xa, xb, 0x8a);

    assert(0x8au8 & 0x01 == 0 && 0x8au8 & 0x02 != 0) by (bit_vector);
    assert(0x8au8 & 0x04 == 0 && 0x8au8 & 0x08 != 0) by (bit_vector);
    assert(0x8au8 & 0x10 == 0 && 0x8au8 & 0x20 == 0) by (bit_vector);
    assert(0x8au8 & 0x40 == 0 && 0x8au8 & 0x80 != 0) by (bit_vector);
    assert(0x24u8 & 0x01 == 0 && 0x24u8 & 0x02 == 0) by (bit_vector);
    assert(0x24u8 & 0x04 != 0 && 0x24u8 & 0x08 == 0) by (bit_vector);
    assert(0x24u8 & 0x10 == 0 && 0x24u8 & 0x20 != 0) by (bit_vector);
    assert(0x24u8 & 0x40 == 0 && 0x24u8 & 0x80 == 0) by (bit_vector);

    word_words(
        word(xa, 0),
        word(xb, 1),
        word(xa, 2),
        word(xb, 3),
        word(xa, 4),
        word(xa, 5),
        word(xa, 6),
        word(xb, 7),
    );
    word_words(
        word(y, 0),
        word(y, 1),
        word(xc, 2),
        word(y, 3),
        word(y, 4),
        word(xc, 5),
        word(y, 6),
        word(y, 7),
    );
}

spec fn lane_prod_8(a: u128, b: u128, i: int) -> u128 {
    clmul64(byte(a, i) as u64, byte(b, i) as u64)
}

proof fn products_packed_8(a: u128, b: u128)
    ensures ({
        let m046 = 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128;
        let m137 = 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128;
        let m25 = 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128;
        let a046 = pand_m(a, m046);
        let b046 = pand_m(b, m046);
        let a137 = pand_m(a, m137);
        let b137 = pand_m(b, m137);
        let a25 = pand_m(a, m25);
        let b25 = pand_m(b, m25);
        let z_lo = pblendw_m(
            pblendw_m(pclmulqdq_m(a046, b046, 0x00), pclmulqdq_m(a137, b137, 0x00), 0x8a),
            pclmulqdq_m(a25, b25, 0x00),
            0x24,
        );
        let z_hi = pblendw_m(
            pblendw_m(pclmulqdq_m(a046, b046, 0x11), pclmulqdq_m(a137, b137, 0x11), 0x8a),
            pclmulqdq_m(a25, b25, 0x11),
            0x24,
        );

        &&& forall|i: int| 0 <= i < 8 ==> #[trigger] word(z_lo, i) == lane_prod_8(a, b, i) as u16
        &&& forall|i: int| 0 <= i < 8 ==> #[trigger] word(z_hi, i)
            == lane_prod_8(a, b, i + 8) as u16
    })
{
    let m046 = 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128;
    let m137 = 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128;
    let m25 = 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128;
    let a046 = pand_m(a, m046);
    let b046 = pand_m(b, m046);
    let a137 = pand_m(a, m137);
    let b137 = pand_m(b, m137);
    let a25 = pand_m(a, m25);
    let b25 = pand_m(b, m25);

    mask_sets_8(a);
    mask_sets_8(b);
    pclmulqdq_sel(a046, b046);
    pclmulqdq_sel(a137, b137);
    pclmulqdq_sel(a25, b25);
    lane_set_046(lo64(a), lo64(b));
    lane_set_046(hi64(a), hi64(b));
    lane_set_137(lo64(a), lo64(b));
    lane_set_137(hi64(a), hi64(b));
    lane_set_25(lo64(a), lo64(b));
    lane_set_25(hi64(a), hi64(b));
    byte_qwords(a);
    byte_qwords(b);

    pblendw_sets(
        pclmulqdq_m(a046, b046, 0x00),
        pclmulqdq_m(a137, b137, 0x00),
        pclmulqdq_m(a25, b25, 0x00),
    );
    pblendw_sets(
        pclmulqdq_m(a046, b046, 0x11),
        pclmulqdq_m(a137, b137, 0x11),
        pclmulqdq_m(a25, b25, 0x11),
    );
}

proof fn low_bytes(z: u128)
    ensures forall|i: int| 0 <= i < 8 ==> sat_u8(
        #[trigger] word(pand_m(z, 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128), i),
    ) == word(z, i) as u8
{
    let w = z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;

    assert(w as u16 <= 0xff && (w as u16) as u8 == (z as u16) as u8) by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    assert((w >> 16) as u16 <= 0xff && ((w >> 16) as u16) as u8 == ((z >> 16) as u16) as u8)
        by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    assert((w >> 32) as u16 <= 0xff && ((w >> 32) as u16) as u8 == ((z >> 32) as u16) as u8)
        by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    assert((w >> 48) as u16 <= 0xff && ((w >> 48) as u16) as u8 == ((z >> 48) as u16) as u8)
        by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    assert((w >> 64) as u16 <= 0xff && ((w >> 64) as u16) as u8 == ((z >> 64) as u16) as u8)
        by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    assert((w >> 80) as u16 <= 0xff && ((w >> 80) as u16) as u8 == ((z >> 80) as u16) as u8)
        by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    assert((w >> 96) as u16 <= 0xff && ((w >> 96) as u16) as u8 == ((z >> 96) as u16) as u8)
        by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    assert((w >> 112) as u16 <= 0xff && ((w >> 112) as u16) as u8 == ((z >> 112) as u16) as u8)
        by (bit_vector)
        requires w == z & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
}

proof fn split_packed_8(z_lo: u128, z_hi: u128)
    ensures ({
        let m_lo = 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
        let l = packuswb_m(pand_m(z_lo, m_lo), pand_m(z_hi, m_lo));
        let h = packuswb_m(psrlw_m(z_lo, 8), psrlw_m(z_hi, 8));

        &&& forall|i: int| 0 <= i < 8 ==> #[trigger] byte(l, i) == word(z_lo, i) as u8
        &&& forall|i: int| 8 <= i < 16 ==> #[trigger] byte(l, i) == word(z_hi, i - 8) as u8
        &&& forall|i: int| 0 <= i < 8 ==> #[trigger] byte(h, i) == (word(z_lo, i) >> 8) as u8
        &&& forall|i: int| 8 <= i < 16 ==> #[trigger] byte(h, i)
            == (word(z_hi, i - 8) >> 8) as u8
    })
{
    let m_lo = 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;
    let (ml, mh) = (pand_m(z_lo, m_lo), pand_m(z_hi, m_lo));
    let (sl, sh) = (psrlw_m(z_lo, 8), psrlw_m(z_hi, 8));

    assert forall|z: u128, i: int| 0 <= i < 8 implies sat_u8(
        #[trigger] word(pand_m(z, m_lo), i),
    ) == word(z, i) as u8 by {
        low_bytes(z);
    }

    assert forall|z: u128, i: int| 0 <= i < 8 implies sat_u8(
        #[trigger] word(psrlw_m(z, 8), i),
    ) == (word(z, i) >> 8) as u8 by {
        let w = word(z, i);

        psrlw_lanes(z, 8);
        assert(w >> 8 <= 0xff) by (bit_vector);
    }

    byte_bytes(
        sat_u8(word(ml, 0)),
        sat_u8(word(ml, 1)),
        sat_u8(word(ml, 2)),
        sat_u8(word(ml, 3)),
        sat_u8(word(ml, 4)),
        sat_u8(word(ml, 5)),
        sat_u8(word(ml, 6)),
        sat_u8(word(ml, 7)),
        sat_u8(word(mh, 0)),
        sat_u8(word(mh, 1)),
        sat_u8(word(mh, 2)),
        sat_u8(word(mh, 3)),
        sat_u8(word(mh, 4)),
        sat_u8(word(mh, 5)),
        sat_u8(word(mh, 6)),
        sat_u8(word(mh, 7)),
    );
    byte_bytes(
        sat_u8(word(sl, 0)),
        sat_u8(word(sl, 1)),
        sat_u8(word(sl, 2)),
        sat_u8(word(sl, 3)),
        sat_u8(word(sl, 4)),
        sat_u8(word(sl, 5)),
        sat_u8(word(sl, 6)),
        sat_u8(word(sl, 7)),
        sat_u8(word(sh, 0)),
        sat_u8(word(sh, 1)),
        sat_u8(word(sh, 2)),
        sat_u8(word(sh, 3)),
        sat_u8(word(sh, 4)),
        sat_u8(word(sh, 5)),
        sat_u8(word(sh, 6)),
        sat_u8(word(sh, 7)),
    );
}

pub proof fn mul_flat_packed_8_twin_is_lanes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(mul_flat_packed_8_twin(a, b), i)
        == mul_flat_8_lanes(byte(a, i), byte(b, i))
{
    let m046 = 0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ffu128;
    let m137 = 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128;
    let m25 = 0x0000_ff00_00ff_0000_0000_ff00_00ff_0000u128;
    let m_lo = 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ffu128;

    let a046 = pand_m(a, m046);
    let b046 = pand_m(b, m046);
    let a137 = pand_m(a, m137);
    let b137 = pand_m(b, m137);
    let a25 = pand_m(a, m25);
    let b25 = pand_m(b, m25);

    let z_lo = pblendw_m(
        pblendw_m(pclmulqdq_m(a046, b046, 0x00), pclmulqdq_m(a137, b137, 0x00), 0x8a),
        pclmulqdq_m(a25, b25, 0x00),
        0x24,
    );
    let z_hi = pblendw_m(
        pblendw_m(pclmulqdq_m(a046, b046, 0x11), pclmulqdq_m(a137, b137, 0x11), 0x8a),
        pclmulqdq_m(a25, b25, 0x11),
        0x24,
    );

    let l = packuswb_m(pand_m(z_lo, m_lo), pand_m(z_hi, m_lo));
    let h = packuswb_m(psrlw_m(z_lo, 8), psrlw_m(z_hi, 8));

    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);

    products_packed_8(a, b);
    split_packed_8(z_lo, z_hi);

    assert forall|i: int| 0 <= i < 16 implies ({
        let pr = lane_prod_8(a, b, i);

        &&& byte(l, i) == (pr as u16) as u8
        &&& #[trigger] byte(h, i) == ((pr as u16) >> 8) as u8
        &&& byte(h, i) < 0x80
    }) by {
        let pr = lane_prod_8(a, b, i);

        if i < 8 {
            assert(word(z_lo, i) == pr as u16);
        } else {
            assert(word(z_hi, i - 8) == lane_prod_8(a, b, (i - 8) + 8) as u16);
        }

        clmul64_bound(byte(a, i) as u64, byte(b, i) as u64, 8, 8);

        assert((((pr as u16) >> 8) as u8) < 0x80) by (bit_vector)
            requires pr < 0x8000u128;
    }

    fold_packed_8_lanes(l, h);

    assert(mul_flat_packed_8_twin(a, b) == fold_packed_8(l, h));

    assert forall|i: int| 0 <= i < 16 implies #[trigger] byte(mul_flat_packed_8_twin(a, b), i)
        == mul_flat_8_lanes(byte(a, i), byte(b, i)) by {
        let pr = lane_prod_8(a, b, i);

        assert(byte(l, i) == (pr as u16) as u8 && byte(h, i) == ((pr as u16) >> 8) as u8);
        assert((pr as u16) as u8 == ((pr as u64) & 0xFF) as u8) by (bit_vector);
        assert(((pr as u16) >> 8) as u8 == ((pr as u64) >> 8) as u8) by (bit_vector);

        table_fold_8_is_lanes(byte(a, i), byte(b, i));
    }
}

pub proof fn mul_flat_packed_8_correct(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(mul_flat_packed_8_twin(a, b), i) as nat
        == gf_mul(byte(a, i) as nat, byte(b, i) as nat, 8)
{
    mul_flat_packed_8_twin_is_lanes(a, b);

    assert forall|i: int| 0 <= i < 16 implies #[trigger] byte(mul_flat_packed_8_twin(a, b), i) as nat
        == gf_mul(byte(a, i) as nat, byte(b, i) as nat, 8) by {
        mul_flat_8_lanes_correct(byte(a, i), byte(b, i));
    }
}

// ============================================================
// mul_flat_packed_16, block16.rs: words {0, 2} and {1, 3} of
// a quadword multiply together, the diagonal products land a
// doubleword apart and PBLENDW drops the cross terms
// ============================================================

pub open spec fn mul_flat_packed_16_twin(a: u128, b: u128) -> u128 {
    let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;

    let a02 = pand_m(a, m02);
    let b02 = pand_m(b, m02);
    let a13 = pxor_m(a, a02);
    let b13 = pxor_m(b, b02);

    let z_lo = pblendw_m(pclmulqdq_m(a02, b02, 0x00), pclmulqdq_m(a13, b13, 0x00), 0xcc);
    let z_hi = pblendw_m(pclmulqdq_m(a02, b02, 0x11), pclmulqdq_m(a13, b13, 0x11), 0xcc);

    let l = packusdw_m(pand_m(z_lo, m02), pand_m(z_hi, m02));
    let h = packusdw_m(psrld_m(z_lo, 16), psrld_m(z_hi, 16));

    let c = pxor_m(psrlw_m(h, 11), psrlw_m(h, 13));
    let t = pxor_m(h, c);
    let r = pxor_m(pxor_m(t, psllw_m(t, 1)), pxor_m(psllw_m(t, 3), psllw_m(t, 5)));

    pxor_m(l, r)
}

spec fn fold_packed_16(l: u128, h: u128) -> u128 {
    let c = pxor_m(psrlw_m(h, 11), psrlw_m(h, 13));
    let t = pxor_m(h, c);
    let r = pxor_m(pxor_m(t, psllw_m(t, 1)), pxor_m(psllw_m(t, 3), psllw_m(t, 5)));

    pxor_m(l, r)
}

proof fn fold_packed_16_lanes(l: u128, h: u128)
    ensures forall|i: int| 0 <= i < 8 ==> #[trigger] word(fold_packed_16(l, h), i)
        == shift_fold_16(word(l, i), word(h, i))
{
    let s11 = psrlw_m(h, 11);
    let s13 = psrlw_m(h, 13);
    let c = pxor_m(s11, s13);
    let t = pxor_m(h, c);

    psrlw_lanes(h, 11);
    psrlw_lanes(h, 13);
    word_xor(s11, s13);
    word_xor(h, c);

    let t1 = psllw_m(t, 1);
    let t3 = psllw_m(t, 3);
    let t5 = psllw_m(t, 5);
    let r = pxor_m(pxor_m(t, t1), pxor_m(t3, t5));

    psllw_lanes(t, 1);
    psllw_lanes(t, 3);
    psllw_lanes(t, 5);
    word_xor(t, t1);
    word_xor(t3, t5);
    word_xor(pxor_m(t, t1), pxor_m(t3, t5));
    word_xor(l, r);
}

proof fn mask_split_16(a: u128)
    ensures ({
        let a02 = pand_m(a, 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128);
        let a13 = pxor_m(a, a02);

        &&& lo64(a02) == lo64(a) & 0x0000_ffff_0000_ffff
        &&& hi64(a02) == hi64(a) & 0x0000_ffff_0000_ffff
        &&& lo64(a13) == lo64(a) ^ (lo64(a) & 0x0000_ffff_0000_ffff)
        &&& hi64(a13) == hi64(a) ^ (hi64(a) & 0x0000_ffff_0000_ffff)
    })
{
    let a02 = a & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;

    assert(a02 as u64 == (a as u64) & 0x0000_ffff_0000_ffff
        && (a02 >> 64) as u64 == ((a >> 64) as u64) & 0x0000_ffff_0000_ffff
        && (a ^ a02) as u64 == (a as u64) ^ ((a as u64) & 0x0000_ffff_0000_ffff)
        && ((a ^ a02) >> 64) as u64
            == ((a >> 64) as u64) ^ (((a >> 64) as u64) & 0x0000_ffff_0000_ffff))
        by (bit_vector)
        requires a02 == a & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
}

proof fn lane_quad_16(qa: u64, qb: u64)
    ensures ({
        let m = 0x0000_ffff_0000_ffffu64;
        let x = clmul64(qa & m, qb & m);
        let y = clmul64(qa ^ (qa & m), qb ^ (qb & m));

        &&& dword(x, 0) == clmul64((qa as u16) as u64, (qb as u16) as u64) as u32
        &&& dword(y, 1)
            == clmul64(((qa >> 16) as u16) as u64, ((qb >> 16) as u16) as u64) as u32
        &&& dword(x, 2)
            == clmul64(((qa >> 32) as u16) as u64, ((qb >> 32) as u16) as u64) as u32
        &&& dword(y, 3)
            == clmul64(((qa >> 48) as u16) as u64, ((qb >> 48) as u16) as u64) as u32
    })
{
    let m = 0x0000_ffff_0000_ffffu64;

    let a0 = (qa as u16) as u64;
    let a1 = ((qa >> 16) as u16) as u64;
    let a2 = ((qa >> 32) as u16) as u64;
    let a3 = ((qa >> 48) as u16) as u64;
    let b0 = (qb as u16) as u64;
    let b1 = ((qb >> 16) as u16) as u64;
    let b2 = ((qb >> 32) as u16) as u64;
    let b3 = ((qb >> 48) as u16) as u64;

    assert(pow2(16) == 0x10000) by (compute);
    assert(pow2(31) == 0x8000_0000) by (compute);

    assert(qa & m == (a0 << 0) ^ (a2 << 32) && qa ^ (qa & m) == (a1 << 16) ^ (a3 << 48))
        by (bit_vector)
        requires
            m == 0x0000_ffff_0000_ffffu64,
            a0 == (qa as u16) as u64,
            a1 == ((qa >> 16) as u16) as u64,
            a2 == ((qa >> 32) as u16) as u64,
            a3 == ((qa >> 48) as u16) as u64;
    assert(qb & m == (b0 << 0) ^ (b2 << 32) && qb ^ (qb & m) == (b1 << 16) ^ (b3 << 48))
        by (bit_vector)
        requires
            m == 0x0000_ffff_0000_ffffu64,
            b0 == (qb as u16) as u64,
            b1 == ((qb >> 16) as u16) as u64,
            b2 == ((qb >> 32) as u16) as u64,
            b3 == ((qb >> 48) as u16) as u64;

    clmul64_xor_l(a0 << 0, a2 << 32, qb & m);
    clmul64_xor_r(a0 << 0, b0 << 0, b2 << 32);
    clmul64_xor_r(a2 << 32, b0 << 0, b2 << 32);

    clmul64_lanes(a0, b0, 0, 0, 16);
    clmul64_lanes(a0, b2, 0, 32, 16);
    clmul64_lanes(a2, b0, 32, 0, 16);
    clmul64_lanes(a2, b2, 32, 32, 16);

    let p00 = clmul64(a0, b0);
    let p02 = clmul64(a0, b2);
    let p20 = clmul64(a2, b0);
    let p22 = clmul64(a2, b2);
    let x = clmul64(qa & m, qb & m);

    assert(x == ((p00 << 0) ^ (p02 << 32)) ^ ((p20 << 32) ^ (p22 << 64)));
    assert(x as u32 == p00 as u32 && (x >> 64) as u32 == p22 as u32) by (bit_vector)
        requires
            x == ((p00 << 0) ^ (p02 << 32)) ^ ((p20 << 32) ^ (p22 << 64)),
            p00 < 0x8000_0000u128,
            p02 < 0x8000_0000u128,
            p20 < 0x8000_0000u128;

    clmul64_xor_l(a1 << 16, a3 << 48, qb ^ (qb & m));
    clmul64_xor_r(a1 << 16, b1 << 16, b3 << 48);
    clmul64_xor_r(a3 << 48, b1 << 16, b3 << 48);

    clmul64_lanes(a1, b1, 16, 16, 16);
    clmul64_lanes(a1, b3, 16, 48, 16);
    clmul64_lanes(a3, b1, 48, 16, 16);
    clmul64_lanes(a3, b3, 48, 48, 16);

    let p11 = clmul64(a1, b1);
    let p13 = clmul64(a1, b3);
    let p31 = clmul64(a3, b1);
    let p33 = clmul64(a3, b3);
    let y = clmul64(qa ^ (qa & m), qb ^ (qb & m));

    assert(y == ((p11 << 32) ^ (p13 << 64)) ^ ((p31 << 64) ^ (p33 << 96)));
    assert((y >> 32) as u32 == p11 as u32 && (y >> 96) as u32 == p33 as u32) by (bit_vector)
        requires
            y == ((p11 << 32) ^ (p13 << 64)) ^ ((p31 << 64) ^ (p33 << 96)),
            p11 < 0x8000_0000u128,
            p13 < 0x8000_0000u128,
            p31 < 0x8000_0000u128;
}

spec fn lane_prod_16(a: u128, b: u128, i: int) -> u128 {
    clmul64(word(a, i) as u64, word(b, i) as u64)
}

proof fn products_packed_16(a: u128, b: u128)
    ensures ({
        let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
        let a02 = pand_m(a, m02);
        let b02 = pand_m(b, m02);
        let a13 = pxor_m(a, a02);
        let b13 = pxor_m(b, b02);
        let z_lo = pblendw_m(pclmulqdq_m(a02, b02, 0x00), pclmulqdq_m(a13, b13, 0x00), 0xcc);
        let z_hi = pblendw_m(pclmulqdq_m(a02, b02, 0x11), pclmulqdq_m(a13, b13, 0x11), 0xcc);

        &&& forall|i: int| 0 <= i < 4 ==> #[trigger] dword(z_lo, i) == lane_prod_16(a, b, i) as u32
        &&& forall|i: int| 0 <= i < 4 ==> #[trigger] dword(z_hi, i)
            == lane_prod_16(a, b, i + 4) as u32
    })
{
    let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
    let a02 = pand_m(a, m02);
    let b02 = pand_m(b, m02);
    let a13 = pxor_m(a, a02);
    let b13 = pxor_m(b, b02);

    mask_split_16(a);
    mask_split_16(b);
    pclmulqdq_sel(a02, b02);
    pclmulqdq_sel(a13, b13);
    lane_quad_16(lo64(a), lo64(b));
    lane_quad_16(hi64(a), hi64(b));
    word_qwords(a);
    word_qwords(b);

    let x_lo = pclmulqdq_m(a02, b02, 0x00);
    let y_lo = pclmulqdq_m(a13, b13, 0x00);
    let x_hi = pclmulqdq_m(a02, b02, 0x11);
    let y_hi = pclmulqdq_m(a13, b13, 0x11);

    pblendw_cc(x_lo, y_lo);
    pblendw_cc(x_hi, y_hi);
    dword_dwords(dword(x_lo, 0), dword(y_lo, 1), dword(x_lo, 2), dword(y_lo, 3));
    dword_dwords(dword(x_hi, 0), dword(y_hi, 1), dword(x_hi, 2), dword(y_hi, 3));
}

proof fn split_packed_16(z_lo: u128, z_hi: u128)
    ensures ({
        let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
        let l = packusdw_m(pand_m(z_lo, m02), pand_m(z_hi, m02));
        let h = packusdw_m(psrld_m(z_lo, 16), psrld_m(z_hi, 16));

        &&& forall|i: int| 0 <= i < 4 ==> #[trigger] word(l, i) == dword(z_lo, i) as u16
        &&& forall|i: int| 4 <= i < 8 ==> #[trigger] word(l, i) == dword(z_hi, i - 4) as u16
        &&& forall|i: int| 0 <= i < 4 ==> #[trigger] word(h, i) == (dword(z_lo, i) >> 16) as u16
        &&& forall|i: int| 4 <= i < 8 ==> #[trigger] word(h, i)
            == (dword(z_hi, i - 4) >> 16) as u16
    })
{
    let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
    let (ml, mh) = (pand_m(z_lo, m02), pand_m(z_hi, m02));
    let (sl, sh) = (psrld_m(z_lo, 16), psrld_m(z_hi, 16));

    assert forall|z: u128, i: int| 0 <= i < 4 implies sat_u16(
        #[trigger] dword(pand_m(z, m02), i),
    ) == dword(z, i) as u16 by {
        low_words(z);
    }

    assert forall|z: u128, i: int| 0 <= i < 4 implies sat_u16(
        #[trigger] dword(psrld_m(z, 16), i),
    ) == (dword(z, i) >> 16) as u16 by {
        let d = dword(z, i);

        psrld_lanes(z, 16);
        assert(d >> 16 <= 0xffff) by (bit_vector);
    }

    word_words(
        sat_u16(dword(ml, 0)),
        sat_u16(dword(ml, 1)),
        sat_u16(dword(ml, 2)),
        sat_u16(dword(ml, 3)),
        sat_u16(dword(mh, 0)),
        sat_u16(dword(mh, 1)),
        sat_u16(dword(mh, 2)),
        sat_u16(dword(mh, 3)),
    );
    word_words(
        sat_u16(dword(sl, 0)),
        sat_u16(dword(sl, 1)),
        sat_u16(dword(sl, 2)),
        sat_u16(dword(sl, 3)),
        sat_u16(dword(sh, 0)),
        sat_u16(dword(sh, 1)),
        sat_u16(dword(sh, 2)),
        sat_u16(dword(sh, 3)),
    );
}

proof fn low_words(z: u128)
    ensures forall|i: int| 0 <= i < 4 ==> sat_u16(
        #[trigger] dword(pand_m(z, 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128), i),
    ) == dword(z, i) as u16
{
    let w = z & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;

    assert(w as u32 <= 0xffff && (w as u32) as u16 == (z as u32) as u16) by (bit_vector)
        requires w == z & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
    assert((w >> 32) as u32 <= 0xffff && ((w >> 32) as u32) as u16 == ((z >> 32) as u32) as u16)
        by (bit_vector)
        requires w == z & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
    assert((w >> 64) as u32 <= 0xffff && ((w >> 64) as u32) as u16 == ((z >> 64) as u32) as u16)
        by (bit_vector)
        requires w == z & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
    assert((w >> 96) as u32 <= 0xffff && ((w >> 96) as u32) as u16 == ((z >> 96) as u32) as u16)
        by (bit_vector)
        requires w == z & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;
}

pub proof fn mul_flat_packed_16_twin_is_lanes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 8 ==> #[trigger] word(mul_flat_packed_16_twin(a, b), i)
        == mul_flat_16_lanes(word(a, i), word(b, i))
{
    let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;

    let a02 = pand_m(a, m02);
    let b02 = pand_m(b, m02);
    let a13 = pxor_m(a, a02);
    let b13 = pxor_m(b, b02);

    let z_lo = pblendw_m(pclmulqdq_m(a02, b02, 0x00), pclmulqdq_m(a13, b13, 0x00), 0xcc);
    let z_hi = pblendw_m(pclmulqdq_m(a02, b02, 0x11), pclmulqdq_m(a13, b13, 0x11), 0xcc);

    let l = packusdw_m(pand_m(z_lo, m02), pand_m(z_hi, m02));
    let h = packusdw_m(psrld_m(z_lo, 16), psrld_m(z_hi, 16));

    products_packed_16(a, b);
    split_packed_16(z_lo, z_hi);
    fold_packed_16_lanes(l, h);

    assert(mul_flat_packed_16_twin(a, b) == fold_packed_16(l, h));

    assert forall|i: int| 0 <= i < 8 implies #[trigger] word(mul_flat_packed_16_twin(a, b), i)
        == mul_flat_16_lanes(word(a, i), word(b, i)) by {
        let pr = lane_prod_16(a, b, i);
        let prod = lo64(pr);

        assert(word(l, i) == (pr as u32) as u16 && word(h, i) == ((pr as u32) >> 16) as u16) by {
            if i < 4 {
                assert(dword(z_lo, i) == pr as u32);
            } else {
                assert(dword(z_hi, i - 4) == lane_prod_16(a, b, (i - 4) + 4) as u32);
            }
        }

        assert((pr as u32) as u16 == ((pr as u64) & 0xFFFF) as u16) by (bit_vector);
        assert(((pr as u32) >> 16) as u16 == ((pr as u64) >> 16) as u16) by (bit_vector);

        shift_fold_16_is_lanes(word(a, i), word(b, i));
    }
}

pub proof fn mul_flat_packed_16_correct(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 8 ==> #[trigger] word(mul_flat_packed_16_twin(a, b), i) as nat
        == gf_mul(word(a, i) as nat, word(b, i) as nat, 16)
{
    mul_flat_packed_16_twin_is_lanes(a, b);

    assert forall|i: int| 0 <= i < 8 implies #[trigger] word(mul_flat_packed_16_twin(a, b), i) as nat
        == gf_mul(word(a, i) as nat, word(b, i) as nat, 16) by {
        mul_flat_16_lanes_correct(word(a, i), word(b, i));
    }
}

// ============================================================
// mul_flat_packed_32, block32.rs: the odd lanes sit at bit 32
// of their quadword, and one PCLMULQDQ per lane pair leaves the
// odd product in the high quadword
// ============================================================

pub open spec fn mul_flat_packed_32_twin(a: u128, b: u128) -> u128 {
    let even = 0x0000_0000_ffff_ffff_0000_0000_ffff_ffffu128;

    let ae = pand_m(a, even);
    let be = pand_m(b, even);
    let ao = pxor_m(a, ae);
    let bo = pxor_m(b, be);

    let u = pxor_m(pclmulqdq_m(ae, be, 0x00), pclmulqdq_m(ao, bo, 0x00));
    let v = pxor_m(pclmulqdq_m(ae, be, 0x11), pclmulqdq_m(ao, bo, 0x11));

    let l = shufps_m(u, v, 0x88);
    let h = shufps_m(u, v, 0xdd);

    let c = pxor_m(pxor_m(psrld_m(h, 30), psrld_m(h, 29)), psrld_m(h, 25));
    let t = pxor_m(h, c);
    let r = pxor_m(pxor_m(t, pslld_m(t, 2)), pxor_m(pslld_m(t, 3), pslld_m(t, 7)));

    pxor_m(l, r)
}

spec fn fold_packed_32(l: u128, h: u128) -> u128 {
    let c = pxor_m(pxor_m(psrld_m(h, 30), psrld_m(h, 29)), psrld_m(h, 25));
    let t = pxor_m(h, c);
    let r = pxor_m(pxor_m(t, pslld_m(t, 2)), pxor_m(pslld_m(t, 3), pslld_m(t, 7)));

    pxor_m(l, r)
}

proof fn fold_packed_32_lanes(l: u128, h: u128)
    ensures forall|i: int| 0 <= i < 4 ==> #[trigger] dword(fold_packed_32(l, h), i)
        == shift_fold_32(dword(l, i), dword(h, i))
{
    let s30 = psrld_m(h, 30);
    let s29 = psrld_m(h, 29);
    let s25 = psrld_m(h, 25);
    let c = pxor_m(pxor_m(s30, s29), s25);
    let t = pxor_m(h, c);

    psrld_lanes(h, 30);
    psrld_lanes(h, 29);
    psrld_lanes(h, 25);
    dword_xor(s30, s29);
    dword_xor(pxor_m(s30, s29), s25);
    dword_xor(h, c);

    let t2 = pslld_m(t, 2);
    let t3 = pslld_m(t, 3);
    let t7 = pslld_m(t, 7);
    let r = pxor_m(pxor_m(t, t2), pxor_m(t3, t7));

    pslld_lanes(t, 2);
    pslld_lanes(t, 3);
    pslld_lanes(t, 7);
    dword_xor(t, t2);
    dword_xor(t3, t7);
    dword_xor(pxor_m(t, t2), pxor_m(t3, t7));
    dword_xor(l, r);
}

proof fn even_odd_split_32(a: u128)
    ensures ({
        let ae = pand_m(a, 0x0000_0000_ffff_ffff_0000_0000_ffff_ffffu128);
        let ao = pxor_m(a, ae);

        &&& lo64(ae) == lo64(a) & 0xffff_ffff
        &&& hi64(ae) == hi64(a) & 0xffff_ffff
        &&& lo64(ao) == lo64(a) ^ (lo64(a) & 0xffff_ffff)
        &&& hi64(ao) == hi64(a) ^ (hi64(a) & 0xffff_ffff)
    })
{
    let ae = a & 0x0000_0000_ffff_ffff_0000_0000_ffff_ffffu128;

    assert(ae as u64 == (a as u64) & 0xffff_ffff
        && (ae >> 64) as u64 == ((a >> 64) as u64) & 0xffff_ffff
        && (a ^ ae) as u64 == (a as u64) ^ ((a as u64) & 0xffff_ffff)
        && ((a ^ ae) >> 64) as u64 == ((a >> 64) as u64) ^ (((a >> 64) as u64) & 0xffff_ffff))
        by (bit_vector)
        requires ae == a & 0x0000_0000_ffff_ffff_0000_0000_ffff_ffffu128;
}

proof fn lane_pair_32(qa: u64, qb: u64)
    ensures ({
        let m = 0xffff_ffffu64;
        let p = clmul64(qa & m, qb & m) ^ clmul64(qa ^ (qa & m), qb ^ (qb & m));

        &&& lo64(p) == lo64(clmul64((qa as u32) as u64, (qb as u32) as u64))
        &&& hi64(p) == lo64(clmul64(((qa >> 32) as u32) as u64, ((qb >> 32) as u32) as u64))
    })
{
    let m = 0xffff_ffffu64;
    let x0 = (qa as u32) as u64;
    let y0 = (qb as u32) as u64;
    let x1 = ((qa >> 32) as u32) as u64;
    let y1 = ((qb >> 32) as u32) as u64;

    assert(pow2(32) == 0x1_0000_0000) by (compute);
    assert(pow2(63) == 0x8000_0000_0000_0000) by (compute);

    assert(qa & m == x0 && qa ^ (qa & m) == x1 << 32) by (bit_vector)
        requires
            m == 0xffff_ffffu64,
            x0 == (qa as u32) as u64,
            x1 == ((qa >> 32) as u32) as u64;
    assert(qb & m == y0 && qb ^ (qb & m) == y1 << 32) by (bit_vector)
        requires
            m == 0xffff_ffffu64,
            y0 == (qb as u32) as u64,
            y1 == ((qb >> 32) as u32) as u64;

    clmul64_lanes(x1, y1, 32, 32, 32);
    clmul64_bound(x0, y0, 32, 32);

    let p0 = clmul64(x0, y0);
    let p1 = clmul64(x1, y1);

    assert((p0 ^ (p1 << 64)) as u64 == p0 as u64 && ((p0 ^ (p1 << 64)) >> 64) as u64 == p1 as u64)
        by (bit_vector)
        requires p0 < 0x8000_0000_0000_0000u128;
}

pub proof fn mul_flat_packed_32_twin_is_lanes(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 4 ==> #[trigger] dword(mul_flat_packed_32_twin(a, b), i)
        == mul_flat_32_lanes(dword(a, i), dword(b, i))
{
    let even = 0x0000_0000_ffff_ffff_0000_0000_ffff_ffffu128;

    let ae = pand_m(a, even);
    let be = pand_m(b, even);
    let ao = pxor_m(a, ae);
    let bo = pxor_m(b, be);

    pclmulqdq_sel(ae, be);
    pclmulqdq_sel(ao, bo);
    even_odd_split_32(a);
    even_odd_split_32(b);
    lane_pair_32(lo64(a), lo64(b));
    lane_pair_32(hi64(a), hi64(b));

    let u = pxor_m(pclmulqdq_m(ae, be, 0x00), pclmulqdq_m(ao, bo, 0x00));
    let v = pxor_m(pclmulqdq_m(ae, be, 0x11), pclmulqdq_m(ao, bo, 0x11));

    let l = shufps_m(u, v, 0x88);
    let h = shufps_m(u, v, 0xdd);

    shufps_sel(u, v);
    dword_dwords(dword(u, 0), dword(u, 2), dword(v, 0), dword(v, 2));
    dword_dwords(dword(u, 1), dword(u, 3), dword(v, 1), dword(v, 3));
    dword_qwords(u);
    dword_qwords(v);
    dword_qwords(a);
    dword_qwords(b);

    assert forall|i: int| 0 <= i < 4 implies #[trigger] dword(mul_flat_packed_32_twin(a, b), i)
        == mul_flat_32_lanes(dword(a, i), dword(b, i)) by {
        let prod = lo64(clmul64(dword(a, i) as u64, dword(b, i) as u64));

        assert(prod as u32 == (prod & 0xFFFF_FFFF) as u32) by (bit_vector);
        assert(dword(l, i) == (prod & 0xFFFF_FFFF) as u32);
        assert(dword(h, i) == (prod >> 32) as u32);

        shift_fold_32_is_lanes(dword(a, i), dword(b, i));
        fold_packed_32_lanes(l, h);

        assert(mul_flat_packed_32_twin(a, b) == fold_packed_32(l, h));
    }
}

pub proof fn mul_flat_packed_32_correct(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 4 ==> #[trigger] dword(mul_flat_packed_32_twin(a, b), i) as nat
        == gf_mul(dword(a, i) as nat, dword(b, i) as nat, 32)
{
    mul_flat_packed_32_twin_is_lanes(a, b);

    assert forall|i: int| 0 <= i < 4 implies #[trigger] dword(mul_flat_packed_32_twin(a, b), i) as nat
        == gf_mul(dword(a, i) as nat, dword(b, i) as nat, 32) by {
        mul_flat_32_lanes_correct(dword(a, i), dword(b, i));
    }
}

// ============================================================
// mul_flat_packed_64, block64.rs: each lane folds in its
// own register, one PUNPCKLQDQ joins the two results
// ============================================================

pub open spec fn mul_flat_packed_64_twin(a: u128, b: u128) -> u128 {
    let rv = movq_xmm_m(0x1b);

    let p0 = pclmulqdq_m(a, b, 0x00);
    let p1 = pclmulqdq_m(a, b, 0x11);

    let h0 = pclmulqdq_m(p0, rv, 0x01);
    let h1 = pclmulqdq_m(p1, rv, 0x01);

    let c0 = pclmulqdq_m(h0, rv, 0x01);
    let c1 = pclmulqdq_m(h1, rv, 0x01);

    let r0 = pxor_m(pxor_m(p0, h0), c0);
    let r1 = pxor_m(pxor_m(p1, h1), c1);

    punpcklqdq_m(r0, r1)
}

pub proof fn mul_flat_packed_64_twin_is_lanes(a: u128, b: u128)
    ensures
        lo64(mul_flat_packed_64_twin(a, b)) == mul_flat_64_lanes(lo64(a), lo64(b)),
        hi64(mul_flat_packed_64_twin(a, b)) == mul_flat_64_lanes(hi64(a), hi64(b)),
{
    let rv = movq_xmm_m(0x1b);

    assert((0x1bu64 as u128) as u64 == 0x1bu64) by (bit_vector);

    pclmulqdq_sel(a, b);

    let p0 = clmul64(lo64(a), lo64(b));
    let p1 = clmul64(hi64(a), hi64(b));

    pclmulqdq_sel(p0, rv);
    pclmulqdq_sel(p1, rv);

    let h0 = clmul64(hi64(p0), 0x1b);
    let h1 = clmul64(hi64(p1), 0x1b);

    pclmulqdq_sel(h0, rv);
    pclmulqdq_sel(h1, rv);

    let c0 = clmul64(hi64(h0), 0x1b);
    let c1 = clmul64(hi64(h1), 0x1b);

    assert(((p0 ^ h0) ^ c0) as u64 == ((p0 as u64) ^ (h0 as u64)) ^ (c0 as u64)) by (bit_vector);
    assert(((p1 ^ h1) ^ c1) as u64 == ((p1 as u64) ^ (h1 as u64)) ^ (c1 as u64)) by (bit_vector);

    qwords_lanes(lo64((p0 ^ h0) ^ c0), lo64((p1 ^ h1) ^ c1));
}

pub proof fn mul_flat_packed_64_correct(a: u128, b: u128)
    ensures
        lo64(mul_flat_packed_64_twin(a, b)) as nat == gf_mul(lo64(a) as nat, lo64(b) as nat, 64),
        hi64(mul_flat_packed_64_twin(a, b)) as nat == gf_mul(hi64(a) as nat, hi64(b) as nat, 64),
{
    mul_flat_packed_64_twin_is_lanes(a, b);
    mul_flat_64_lanes_correct(lo64(a), lo64(b));
    mul_flat_64_lanes_correct(hi64(a), hi64(b));
}

// ============================================================
// mul_hardware_packed in block128.rs runs
// the proven scalar kernel once per lane
// ============================================================

pub open spec fn mul_flat_packed_128_twin(a: Seq<u128>, b: Seq<u128>) -> Seq<u128> {
    Seq::new(a.len(), |i: int| mul_flat_128_twin(a[i], b[i]))
}

pub proof fn mul_flat_packed_128_correct(a: Seq<u128>, b: Seq<u128>)
    requires
        a.len() == 4,
        b.len() == 4,
    ensures forall|l: int| 0 <= l < 4 ==> #[trigger] mul_flat_packed_128_twin(a, b)[l] as nat
        == gf_mul(a[l] as nat, b[l] as nat, 128),
{
    assert forall|l: int| 0 <= l < 4 implies #[trigger] mul_flat_packed_128_twin(a, b)[l] as nat
        == gf_mul(a[l] as nat, b[l] as nat, 128) by {
        mul_flat_128_correct(a[l], b[l]);
    }
}

}
