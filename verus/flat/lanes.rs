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

//! Lane forms of the 8- to 128-bit flat multiplies: each multiply as
//! integer arithmetic over `clmul64`, the 64-bit carry-less product,
//! with no instruction model. A form is proven equal to `gf_mul` once,
//! and a kernel twin on any target is proven equal to its form. The
//! shift and nibble-table folds of the packed kernels are proven here.

use vstd::prelude::*;

use super::bridge::gf_model::{
    clmul, clmul_distrib_l, deg_lt_conv, deg_modulus, gf_mul, lo_plus_hipart_is_xor, modulus, pmod,
    pmod_additive, pow2, pow2_add, pow2_mono, xor, xor_assoc, xor_comm, xor_lt_pow2, xor_mul_pow2,
    xor_rearrange4,
};
use super::bridge::{
    clmul_bound, clmul_shift_limb, clmul64, clmul64_1b, clmul64_2b, clmul64_8d, clmul64_bound,
    clmul64_reflect, double_fold, fold_step, hi64, lo64, lo64_total, pmod_below, schoolbook_clmul,
    u128_pack, u128_split, xor8_reflect, xor16_reflect, xor32_reflect, xor64_reflect,
    xor128_reflect,
};

use vstd::arithmetic::mul::{
    lemma_mul_is_associative, lemma_mul_is_commutative, lemma_mul_strict_inequality,
};

verus! {

// ============================================================
// Width and split helpers
// ============================================================

proof fn u64_split8(x: u64)
    requires x < 0x1_0000,
    ensures
        x as nat == xor(((x & 0xFF) as u8) as nat, pow2(8) * (((x >> 8) as u8) as nat)),
        (((x & 0xFF) as u8) as nat) < pow2(8),
        (((x >> 8) as u8) as nat) < pow2(8),
{
    assert(pow2(8) == 0x100) by (compute);
    assert(x == ((x & 0xFF) as u8) as u64 + 0x100 * (((x >> 8) as u8) as u64) &&
        (((x & 0xFF) as u8) as u64) < 0x100 &&
        (((x >> 8) as u8) as u64) < 0x100) by (bit_vector)
        requires x < 0x1_0000u64;

    lo_plus_hipart_is_xor(8, ((x & 0xFF) as u8) as nat, ((x >> 8) as u8) as nat);
}

proof fn u64_split16(x: u64)
    requires x < 0x1_0000_0000,
    ensures
        x as nat == xor(((x & 0xFFFF) as u16) as nat, pow2(16) * (((x >> 16) as u16) as nat)),
        (((x & 0xFFFF) as u16) as nat) < pow2(16),
        (((x >> 16) as u16) as nat) < pow2(16),
{
    assert(pow2(16) == 0x10000) by (compute);
    assert(x == ((x & 0xFFFF) as u16) as u64 + 0x10000 * (((x >> 16) as u16) as u64) &&
        (((x & 0xFFFF) as u16) as u64) < 0x10000 &&
        (((x >> 16) as u16) as u64) < 0x10000) by (bit_vector)
        requires x < 0x1_0000_0000u64;

    lo_plus_hipart_is_xor(16, ((x & 0xFFFF) as u16) as nat, ((x >> 16) as u16) as nat);
}

proof fn u64_split32(x: u64)
    ensures
        x as nat == xor(
            ((x & 0xFFFF_FFFF) as u32) as nat,
            pow2(32) * (((x >> 32) as u32) as nat),
        ),
        (((x & 0xFFFF_FFFF) as u32) as nat) < pow2(32),
        (((x >> 32) as u32) as nat) < pow2(32),
{
    assert(pow2(32) == 0x1_0000_0000) by (compute);
    assert(x == ((x & 0xFFFF_FFFF) as u32) as u64 + 0x1_0000_0000 * (((x >> 32) as u32) as u64) &&
        (((x & 0xFFFF_FFFF) as u32) as u64) < 0x1_0000_0000 &&
        (((x >> 32) as u32) as u64) < 0x1_0000_0000) by (bit_vector);

    lo_plus_hipart_is_xor(32, ((x & 0xFFFF_FFFF) as u32) as nat, ((x >> 32) as u32) as nat);
}

// ============================================================
// mul_flat_8: one product, two folds by 0x1b
// ============================================================

pub open spec fn mul_flat_8_lanes(a: u8, b: u8) -> u8 {
    let prod = lo64(clmul64(a as u64, b as u64));
    let l = (prod & 0xFF) as u8;
    let h = (prod >> 8) as u8;

    let h_red = lo64(clmul64(h as u64, 0x1b));
    let folded = (h_red & 0xFF) as u8;
    let carry = (h_red >> 8) as u8;

    let c_red = lo64(clmul64(carry as u64, 0x1b));

    (l ^ folded) ^ (c_red as u8)
}

pub proof fn mul_flat_8_lanes_correct(a: u8, b: u8)
    ensures mul_flat_8_lanes(a, b) as nat == gf_mul(a as nat, b as nat, 8)
{
    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);
    assert(pow2(5) == 0x20) by (compute);
    assert(pow2(7) == 0x80) by (compute);
    assert(pow2(11) == 0x800) by (compute);
    assert(pow2(3) == 0x8) by (compute);

    clmul64_reflect(a as u64, b as u64);
    clmul_bound(a as nat, b as nat, 8, 8);

    let pr = clmul64(a as u64, b as u64);
    let prn = clmul(a as nat, b as nat);

    lo64_total(pr);

    let prod = lo64(pr);
    let l = (prod & 0xFF) as u8;
    let h = (prod >> 8) as u8;

    u64_split8(prod);

    assert(prn == xor(l as nat, pow2(8) * (h as nat)));
    assert(((prod >> 8) as u8) < 0x80) by (bit_vector)
        requires prod < 0x8000u64;

    // clmul(h, 0x1b) has degree < 11: the carry is 3 bits.
    clmul64_reflect(h as u64, 0x1b);
    clmul_bound(h as nat, 0x1b, 7, 5);

    let hr = clmul64(h as u64, 0x1b);
    let hrn = clmul(h as nat, 0x1b);

    lo64_total(hr);

    let h_red = lo64(hr);
    let folded = (h_red & 0xFF) as u8;
    let carry = (h_red >> 8) as u8;

    u64_split8(h_red);

    assert(hrn == xor(folded as nat, pow2(8) * (carry as nat)));
    assert((carry as nat) < pow2(3)) by {
        assert(h_red < 0x800);
        assert(((h_red >> 8) as u8) < 0x8) by (bit_vector) requires h_red < 0x800u64;
    }

    // clmul(carry, 0x1b): degree < 7, already reduced.
    clmul64_reflect(carry as u64, 0x1b);
    clmul_bound(carry as nat, 0x1b, 3, 5);

    let cr = clmul64(carry as u64, 0x1b);
    let crn = clmul(carry as nat, 0x1b);

    lo64_total(cr);

    let c_red = lo64(cr);

    assert((c_red as u8) as nat == crn) by {
        assert(c_red < 0x80);
        assert((c_red as u8) as u64 == c_red) by (bit_vector) requires c_red < 0x80u64;
    }

    pow2_mono(7, 8);
    double_fold(l as nat, h as nat, folded as nat, carry as nat, 8);

    xor8_reflect(l, folded);
    xor8_reflect(l ^ folded, c_red as u8);
}

// ============================================================
// The 0x1b fold as shifts on one 8-bit lane: the carry is
// the bits the left shifts by 3 and 4 push out of a 7-bit h
// ============================================================

pub open spec fn shift_fold_8(l: u8, h: u8) -> u8 {
    let c = (h >> 4) ^ (h >> 5);
    let t = h ^ c;

    l ^ ((t ^ (t << 1)) ^ ((t << 3) ^ (t << 4)))
}

pub proof fn shift_fold_8_is_lanes(a: u8, b: u8)
    ensures ({
        let prod = lo64(clmul64(a as u64, b as u64));

        shift_fold_8((prod & 0xFF) as u8, (prod >> 8) as u8) == mul_flat_8_lanes(a, b)
    })
{
    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);

    let pr = clmul64(a as u64, b as u64);

    clmul64_bound(a as u64, b as u64, 8, 8);

    let prod = lo64(pr);
    let l = (prod & 0xFF) as u8;
    let h = (prod >> 8) as u8;

    assert((((pr as u64) >> 8) as u8) < 0x80) by (bit_vector)
        requires pr < 0x8000u128;

    let hs = (((h as u64) << 4) ^ ((h as u64) << 3)) ^ (((h as u64) << 1) ^ (h as u64));
    let carry = (hs >> 8) as u8;
    let cs =
        (((carry as u64) << 4) ^ ((carry as u64) << 3)) ^ (((carry as u64) << 1) ^ (carry as u64));

    clmul64_1b(h as u64);
    clmul64_1b(carry as u64);

    assert((hs as u128) as u64 == hs && (cs as u128) as u64 == cs) by (bit_vector);

    let c = (h >> 4) ^ (h >> 5);
    let t = h ^ c;

    assert(l ^ ((t ^ (t << 1)) ^ ((t << 3) ^ (t << 4)))
        == (l ^ ((hs & 0xFF) as u8)) ^ (cs as u8)) by (bit_vector)
        requires
            h < 0x80u8,
            hs == (((h as u64) << 4) ^ ((h as u64) << 3)) ^ (((h as u64) << 1) ^ (h as u64)),
            carry == (hs >> 8) as u8,
            cs == (((carry as u64) << 4) ^ ((carry as u64) << 3))
                ^ (((carry as u64) << 1) ^ (carry as u64)),
            c == (h >> 4) ^ (h >> 5),
            t == h ^ c;
}

// ============================================================
// The 0x1b fold as two nibble tables, block8.rs:
// tbl_lo[n] is n·0x1b, below degree 8, and
// tbl_hi[n] is (16n)·0x1b reduced mod 0x11b
// ============================================================

// block8.rs
pub open spec fn tbl_lo_8(n: u8) -> u8 {
    if n == 0 { 0x00 } else if n == 1 { 0x1b } else if n == 2 { 0x36 } else if n == 3 { 0x2d }
    else if n == 4 { 0x6c } else if n == 5 { 0x77 } else if n == 6 { 0x5a } else if n == 7 { 0x41 }
    else if n == 8 { 0xd8 } else if n == 9 { 0xc3 } else if n == 10 { 0xee } else if n == 11 { 0xf5 }
    else if n == 12 { 0xb4 } else if n == 13 { 0xaf } else if n == 14 { 0x82 } else { 0x99 }
}

// block8.rs
pub open spec fn tbl_hi_8(n: u8) -> u8 {
    if n == 0 { 0x00 } else if n == 1 { 0xab } else if n == 2 { 0x4d } else if n == 3 { 0xe6 }
    else if n == 4 { 0x9a } else if n == 5 { 0x31 } else if n == 6 { 0xd7 } else if n == 7 { 0x7c }
    else if n == 8 { 0x2f } else if n == 9 { 0x84 } else if n == 10 { 0x62 } else if n == 11 { 0xc9 }
    else if n == 12 { 0xb5 } else if n == 13 { 0x1e } else if n == 14 { 0xf8 } else { 0x53 }
}

proof fn tbl_lo_8_correct(n: u8)
    requires n < 16,
    ensures tbl_lo_8(n) as nat == clmul(n as nat, 0x1b)
{
    if n == 0 { assert(clmul(0, 0x1b) == 0x00nat) by (compute); }
    else if n == 1 { assert(clmul(1, 0x1b) == 0x1bnat) by (compute); }
    else if n == 2 { assert(clmul(2, 0x1b) == 0x36nat) by (compute); }
    else if n == 3 { assert(clmul(3, 0x1b) == 0x2dnat) by (compute); }
    else if n == 4 { assert(clmul(4, 0x1b) == 0x6cnat) by (compute); }
    else if n == 5 { assert(clmul(5, 0x1b) == 0x77nat) by (compute); }
    else if n == 6 { assert(clmul(6, 0x1b) == 0x5anat) by (compute); }
    else if n == 7 { assert(clmul(7, 0x1b) == 0x41nat) by (compute); }
    else if n == 8 { assert(clmul(8, 0x1b) == 0xd8nat) by (compute); }
    else if n == 9 { assert(clmul(9, 0x1b) == 0xc3nat) by (compute); }
    else if n == 10 { assert(clmul(10, 0x1b) == 0xeenat) by (compute); }
    else if n == 11 { assert(clmul(11, 0x1b) == 0xf5nat) by (compute); }
    else if n == 12 { assert(clmul(12, 0x1b) == 0xb4nat) by (compute); }
    else if n == 13 { assert(clmul(13, 0x1b) == 0xafnat) by (compute); }
    else if n == 14 { assert(clmul(14, 0x1b) == 0x82nat) by (compute); }
    else { assert(clmul(15, 0x1b) == 0x99nat) by (compute); }
}

proof fn tbl_hi_8_correct(n: u8)
    requires n < 16,
    ensures tbl_hi_8(n) as nat == pmod(clmul(16 * (n as nat), 0x1b), modulus(8))
{
    assert(modulus(8) == 0x11b) by (compute);

    if n == 0 { assert(pmod(clmul(0, 0x1b), 0x11b) == 0x00nat) by (compute); }
    else if n == 1 { assert(pmod(clmul(16, 0x1b), 0x11b) == 0xabnat) by (compute); }
    else if n == 2 { assert(pmod(clmul(32, 0x1b), 0x11b) == 0x4dnat) by (compute); }
    else if n == 3 { assert(pmod(clmul(48, 0x1b), 0x11b) == 0xe6nat) by (compute); }
    else if n == 4 { assert(pmod(clmul(64, 0x1b), 0x11b) == 0x9anat) by (compute); }
    else if n == 5 { assert(pmod(clmul(80, 0x1b), 0x11b) == 0x31nat) by (compute); }
    else if n == 6 { assert(pmod(clmul(96, 0x1b), 0x11b) == 0xd7nat) by (compute); }
    else if n == 7 { assert(pmod(clmul(112, 0x1b), 0x11b) == 0x7cnat) by (compute); }
    else if n == 8 { assert(pmod(clmul(128, 0x1b), 0x11b) == 0x2fnat) by (compute); }
    else if n == 9 { assert(pmod(clmul(144, 0x1b), 0x11b) == 0x84nat) by (compute); }
    else if n == 10 { assert(pmod(clmul(160, 0x1b), 0x11b) == 0x62nat) by (compute); }
    else if n == 11 { assert(pmod(clmul(176, 0x1b), 0x11b) == 0xc9nat) by (compute); }
    else if n == 12 { assert(pmod(clmul(192, 0x1b), 0x11b) == 0xb5nat) by (compute); }
    else if n == 13 { assert(pmod(clmul(208, 0x1b), 0x11b) == 0x1enat) by (compute); }
    else if n == 14 { assert(pmod(clmul(224, 0x1b), 0x11b) == 0xf8nat) by (compute); }
    else { assert(pmod(clmul(240, 0x1b), 0x11b) == 0x53nat) by (compute); }
}

pub open spec fn table_fold_8(data: u8, carry: u8) -> u8 {
    data ^ (tbl_lo_8(carry & 0xF) ^ tbl_hi_8(carry >> 4))
}

pub proof fn table_fold_8_correct(data: u8, carry: u8)
    ensures table_fold_8(data, carry) as nat
        == pmod(xor(data as nat, pow2(8) * (carry as nat)), modulus(8))
{
    assert(pow2(4) == 0x10) by (compute);
    assert(pow2(5) == 0x20) by (compute);
    assert(pow2(8) == 0x100) by (compute);

    fold_step(data as nat, carry as nat, 8);

    // The carry splits into nibbles; the fold distributes
    let c_lo = carry & 0xF;
    let c_hi = carry >> 4;

    assert(carry == (carry & 0xF) + 16 * (carry >> 4) &&
        ((carry & 0xF)) < 16 &&
        ((carry >> 4)) < 16) by (bit_vector);

    lo_plus_hipart_is_xor(4, c_lo as nat, c_hi as nat);

    assert((carry as nat) == xor(c_lo as nat, pow2(4) * (c_hi as nat)));

    let t1 = clmul(c_lo as nat, 0x1b);
    let t2 = clmul(pow2(4) * (c_hi as nat), 0x1b);

    clmul_distrib_l(c_lo as nat, pow2(4) * (c_hi as nat), 0x1b);

    assert(clmul(carry as nat, 0x1b) == xor(t1, t2));

    // pmod splits over the xor; each summand is a table row
    xor_assoc(data as nat, t1, t2);
    deg_modulus(8);
    pmod_additive(xor(data as nat, t1), t2, modulus(8));

    // data ^ t1 is already reduced
    clmul_bound(c_lo as nat, 0x1b, 4, 5);
    pow2_mono(8, 8);
    xor_lt_pow2(data as nat, t1, 8);
    deg_lt_conv(xor(data as nat, t1), 8);
    pmod_below(xor(data as nat, t1), 8);

    // t2's residue is the high table row
    tbl_hi_8_correct(c_hi);

    assert(pow2(4) * (c_hi as nat) == 16 * (c_hi as nat));
    assert(pmod(t2, modulus(8)) == tbl_hi_8(c_hi) as nat);

    // t1 is the low table row
    tbl_lo_8_correct(c_lo);

    // Assemble:
    // gf == (data ^ t1) ^ tbl_hi == data ^ (t1 ^ tbl_hi)
    xor8_reflect(tbl_lo_8(c_lo), tbl_hi_8(c_hi));
    xor8_reflect(data, tbl_lo_8(c_lo) ^ tbl_hi_8(c_hi));
    xor_assoc(data as nat, t1, tbl_hi_8(c_hi) as nat);
}

pub proof fn table_fold_8_is_lanes(a: u8, b: u8)
    ensures ({
        let prod = lo64(clmul64(a as u64, b as u64));

        table_fold_8((prod & 0xFF) as u8, (prod >> 8) as u8) == mul_flat_8_lanes(a, b)
    })
{
    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);

    clmul64_reflect(a as u64, b as u64);
    clmul_bound(a as nat, b as nat, 8, 8);

    let pr = clmul64(a as u64, b as u64);

    lo64_total(pr);

    let prod = lo64(pr);

    u64_split8(prod);
    table_fold_8_correct((prod & 0xFF) as u8, (prod >> 8) as u8);
    mul_flat_8_lanes_correct(a, b);
}

// ============================================================
// mul_flat_16: one product, two folds by 0x2b
// ============================================================

pub open spec fn mul_flat_16_lanes(a: u16, b: u16) -> u16 {
    let prod = lo64(clmul64(a as u64, b as u64));
    let l = (prod & 0xFFFF) as u16;
    let h = (prod >> 16) as u16;

    let h_red = lo64(clmul64(h as u64, 0x2b));
    let folded = (h_red & 0xFFFF) as u16;
    let carry = (h_red >> 16) as u16;

    let c_red = lo64(clmul64(carry as u64, 0x2b));

    (l ^ folded) ^ (c_red as u16)
}

pub proof fn mul_flat_16_lanes_correct(a: u16, b: u16)
    ensures mul_flat_16_lanes(a, b) as nat == gf_mul(a as nat, b as nat, 16)
{
    assert(pow2(16) == 0x10000) by (compute);
    assert(pow2(31) == 0x8000_0000) by (compute);
    assert(pow2(6) == 0x40) by (compute);
    assert(pow2(15) == 0x8000) by (compute);
    assert(pow2(20) == 0x10_0000) by (compute);
    assert(pow2(4) == 0x10) by (compute);
    assert(pow2(9) == 0x200) by (compute);

    clmul64_reflect(a as u64, b as u64);
    clmul_bound(a as nat, b as nat, 16, 16);

    let pr = clmul64(a as u64, b as u64);
    let prn = clmul(a as nat, b as nat);

    lo64_total(pr);

    let prod = lo64(pr);
    let l = (prod & 0xFFFF) as u16;
    let h = (prod >> 16) as u16;

    u64_split16(prod);

    assert(prn == xor(l as nat, pow2(16) * (h as nat)));
    assert(((prod >> 16) as u16) < 0x8000) by (bit_vector)
        requires prod < 0x8000_0000u64;

    // clmul(h, 0x2b) has degree < 20: the carry is 4 bits.
    clmul64_reflect(h as u64, 0x2b);
    clmul_bound(h as nat, 0x2b, 15, 6);

    let hr = clmul64(h as u64, 0x2b);
    let hrn = clmul(h as nat, 0x2b);

    lo64_total(hr);

    let h_red = lo64(hr);
    let folded = (h_red & 0xFFFF) as u16;
    let carry = (h_red >> 16) as u16;

    u64_split16(h_red);

    assert(hrn == xor(folded as nat, pow2(16) * (carry as nat)));
    assert((carry as nat) < pow2(4)) by {
        assert(h_red < 0x10_0000);
        assert(((h_red >> 16) as u16) < 0x10) by (bit_vector) requires h_red < 0x10_0000u64;
    }

    // clmul(carry, 0x2b): degree < 9, already reduced.
    clmul64_reflect(carry as u64, 0x2b);
    clmul_bound(carry as nat, 0x2b, 4, 6);

    let cr = clmul64(carry as u64, 0x2b);
    let crn = clmul(carry as nat, 0x2b);

    lo64_total(cr);

    let c_red = lo64(cr);

    assert((c_red as u16) as nat == crn) by {
        assert(c_red < 0x200);
        assert((c_red as u16) as u64 == c_red) by (bit_vector) requires c_red < 0x200u64;
    }

    pow2_mono(9, 16);
    double_fold(l as nat, h as nat, folded as nat, carry as nat, 16);

    xor16_reflect(l, folded);
    xor16_reflect(l ^ folded, c_red as u16);
}

// ============================================================
// The 0x2b fold as shifts on one 16-bit lane: the carry is
// the bits the left shifts by 3 and 5 push out of a 15-bit h
// ============================================================

pub open spec fn shift_fold_16(l: u16, h: u16) -> u16 {
    let c = (h >> 11) ^ (h >> 13);
    let t = h ^ c;

    l ^ ((t ^ (t << 1)) ^ ((t << 3) ^ (t << 5)))
}

pub proof fn shift_fold_16_is_lanes(a: u16, b: u16)
    ensures ({
        let prod = lo64(clmul64(a as u64, b as u64));

        shift_fold_16((prod & 0xFFFF) as u16, (prod >> 16) as u16) == mul_flat_16_lanes(a, b)
    })
{
    assert(pow2(16) == 0x10000) by (compute);
    assert(pow2(31) == 0x8000_0000) by (compute);

    let pr = clmul64(a as u64, b as u64);

    clmul64_bound(a as u64, b as u64, 16, 16);

    let prod = lo64(pr);
    let l = (prod & 0xFFFF) as u16;
    let h = (prod >> 16) as u16;

    assert((((pr as u64) >> 16) as u16) < 0x8000) by (bit_vector)
        requires pr < 0x8000_0000u128;

    let hs = (((h as u64) << 5) ^ ((h as u64) << 3)) ^ (((h as u64) << 1) ^ (h as u64));
    let carry = (hs >> 16) as u16;
    let cs =
        (((carry as u64) << 5) ^ ((carry as u64) << 3)) ^ (((carry as u64) << 1) ^ (carry as u64));

    clmul64_2b(h as u64);
    clmul64_2b(carry as u64);

    assert((hs as u128) as u64 == hs && (cs as u128) as u64 == cs) by (bit_vector);

    let c = (h >> 11) ^ (h >> 13);
    let t = h ^ c;

    assert(l ^ ((t ^ (t << 1)) ^ ((t << 3) ^ (t << 5)))
        == (l ^ ((hs & 0xFFFF) as u16)) ^ (cs as u16)) by (bit_vector)
        requires
            h < 0x8000u16,
            hs == (((h as u64) << 5) ^ ((h as u64) << 3)) ^ (((h as u64) << 1) ^ (h as u64)),
            carry == (hs >> 16) as u16,
            cs == (((carry as u64) << 5) ^ ((carry as u64) << 3))
                ^ (((carry as u64) << 1) ^ (carry as u64)),
            c == (h >> 11) ^ (h >> 13),
            t == h ^ c;
}

// ============================================================
// mul_flat_32: one product, two folds by 0x8d
// ============================================================

pub open spec fn mul_flat_32_lanes(a: u32, b: u32) -> u32 {
    let prod = lo64(clmul64(a as u64, b as u64));
    let l = (prod & 0xFFFF_FFFF) as u32;
    let h = (prod >> 32) as u32;

    let h_red = lo64(clmul64(h as u64, 0x8d));
    let folded = (h_red & 0xFFFF_FFFF) as u32;
    let carry = (h_red >> 32) as u32;

    let c_red = lo64(clmul64(carry as u64, 0x8d));

    (l ^ folded) ^ (c_red as u32)
}

pub proof fn mul_flat_32_lanes_correct(a: u32, b: u32)
    ensures mul_flat_32_lanes(a, b) as nat == gf_mul(a as nat, b as nat, 32)
{
    assert(pow2(32) == 0x1_0000_0000) by (compute);
    assert(pow2(63) == 0x8000_0000_0000_0000) by (compute);
    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(31) == 0x8000_0000) by (compute);
    assert(pow2(38) == 0x40_0000_0000) by (compute);
    assert(pow2(6) == 0x40) by (compute);
    assert(pow2(13) == 0x2000) by (compute);

    clmul64_reflect(a as u64, b as u64);
    clmul_bound(a as nat, b as nat, 32, 32);

    let pr = clmul64(a as u64, b as u64);
    let prn = clmul(a as nat, b as nat);

    lo64_total(pr);

    let prod = lo64(pr);
    let l = (prod & 0xFFFF_FFFF) as u32;
    let h = (prod >> 32) as u32;

    u64_split32(prod);

    assert(prn == xor(l as nat, pow2(32) * (h as nat)));
    assert(((prod >> 32) as u32) < 0x8000_0000) by (bit_vector)
        requires prod < 0x8000_0000_0000_0000u64;

    // clmul(h, 0x8d) has degree < 38: the carry is 6 bits.
    clmul64_reflect(h as u64, 0x8d);
    clmul_bound(h as nat, 0x8d, 31, 8);

    let hr = clmul64(h as u64, 0x8d);
    let hrn = clmul(h as nat, 0x8d);

    lo64_total(hr);

    let h_red = lo64(hr);
    let folded = (h_red & 0xFFFF_FFFF) as u32;
    let carry = (h_red >> 32) as u32;

    u64_split32(h_red);

    assert(hrn == xor(folded as nat, pow2(32) * (carry as nat)));
    assert((carry as nat) < pow2(6)) by {
        assert(h_red < 0x40_0000_0000);
        assert(((h_red >> 32) as u32) < 0x40) by (bit_vector) requires h_red < 0x40_0000_0000u64;
    }

    // clmul(carry, 0x8d): degree < 13, already reduced.
    clmul64_reflect(carry as u64, 0x8d);
    clmul_bound(carry as nat, 0x8d, 6, 8);

    let cr = clmul64(carry as u64, 0x8d);
    let crn = clmul(carry as nat, 0x8d);

    lo64_total(cr);

    let c_red = lo64(cr);

    assert((c_red as u32) as nat == crn) by {
        assert(c_red < 0x2000);
        assert((c_red as u32) as u64 == c_red) by (bit_vector) requires c_red < 0x2000u64;
    }

    pow2_mono(13, 32);
    double_fold(l as nat, h as nat, folded as nat, carry as nat, 32);

    xor32_reflect(l, folded);
    xor32_reflect(l ^ folded, c_red as u32);
}

// ============================================================
// The 0x8d fold as shifts on one 32-bit lane: the carry is
// the bits the three left shifts push out
// ============================================================

pub open spec fn shift_fold_32(l: u32, h: u32) -> u32 {
    let c = ((h >> 30) ^ (h >> 29)) ^ (h >> 25);
    let t = h ^ c;

    l ^ ((t ^ (t << 2)) ^ ((t << 3) ^ (t << 7)))
}

pub proof fn shift_fold_32_is_lanes(a: u32, b: u32)
    ensures ({
        let prod = lo64(clmul64(a as u64, b as u64));

        shift_fold_32((prod & 0xFFFF_FFFF) as u32, (prod >> 32) as u32) == mul_flat_32_lanes(a, b)
    })
{
    let prod = lo64(clmul64(a as u64, b as u64));
    let l = (prod & 0xFFFF_FFFF) as u32;
    let h = (prod >> 32) as u32;

    let hs = (((h as u64) << 7) ^ ((h as u64) << 3)) ^ (((h as u64) << 2) ^ (h as u64));
    let carry = (hs >> 32) as u32;
    let cs =
        (((carry as u64) << 7) ^ ((carry as u64) << 3)) ^ (((carry as u64) << 2) ^ (carry as u64));

    clmul64_8d(h as u64);
    clmul64_8d(carry as u64);

    assert((hs as u128) as u64 == hs && (cs as u128) as u64 == cs) by (bit_vector);

    let c = ((h >> 30) ^ (h >> 29)) ^ (h >> 25);
    let t = h ^ c;

    assert(l ^ ((t ^ (t << 2)) ^ ((t << 3) ^ (t << 7)))
        == (l ^ ((hs & 0xFFFF_FFFF) as u32)) ^ (cs as u32)) by (bit_vector)
        requires
            hs == (((h as u64) << 7) ^ ((h as u64) << 3)) ^ (((h as u64) << 2) ^ (h as u64)),
            carry == (hs >> 32) as u32,
            cs == (((carry as u64) << 7) ^ ((carry as u64) << 3))
                ^ (((carry as u64) << 2) ^ (carry as u64)),
            c == ((h >> 30) ^ (h >> 29)) ^ (h >> 25),
            t == h ^ c;
}

// ============================================================
// mul_flat_64: one product, two folds by 0x1b
// ============================================================

pub open spec fn mul_flat_64_lanes(a: u64, b: u64) -> u64 {
    let prod = clmul64(a, b);
    let l = lo64(prod);
    let h = hi64(prod);

    let h_red = clmul64(h, 0x1b);
    let folded = lo64(h_red);
    let carry = hi64(h_red);

    let carry_red = clmul64(carry, 0x1b);

    (l ^ folded) ^ lo64(carry_red)
}

pub proof fn mul_flat_64_lanes_correct(a: u64, b: u64)
    ensures mul_flat_64_lanes(a, b) as nat == gf_mul(a as nat, b as nat, 64)
{
    assert(pow2(64) == 0x1_0000_0000_0000_0000) by (compute);
    assert(pow2(127) == 0x8000_0000_0000_0000_0000_0000_0000_0000) by (compute);
    assert(pow2(63) == 0x8000_0000_0000_0000) by (compute);
    assert(pow2(5) == 0x20) by (compute);
    assert(pow2(67) == 0x8_0000_0000_0000_0000) by (compute);
    assert(pow2(3) == 8) by (compute);
    assert(pow2(7) == 0x80) by (compute);

    clmul64_reflect(a, b);
    clmul_bound(a as nat, b as nat, 64, 64);

    let prod = clmul64(a, b);
    let prn = clmul(a as nat, b as nat);
    let l = lo64(prod);
    let h = hi64(prod);

    u128_split(prod);

    assert(prn == xor(l as nat, pow2(64) * (h as nat)));

    fold_step(l as nat, h as nat, 64);

    // clmul(h, 0x1b): degree < 67, the carry is 3 bits
    assert(((prod >> 64) as u64) < 0x8000_0000_0000_0000) by (bit_vector)
        requires prod < 0x8000_0000_0000_0000_0000_0000_0000_0000u128;

    clmul64_reflect(h, 0x1b);
    clmul_bound(h as nat, 0x1b, 63, 5);

    let h_red = clmul64(h, 0x1b);
    let hrn = clmul(h as nat, 0x1b);
    let folded = lo64(h_red);
    let carry = hi64(h_red);

    u128_split(h_red);

    assert(hrn == xor(folded as nat, pow2(64) * (carry as nat)));
    assert(((h_red >> 64) as u64) < 8) by (bit_vector)
        requires h_red < 0x8_0000_0000_0000_0000u128;

    xor_assoc(l as nat, folded as nat, pow2(64) * (carry as nat));
    fold_step(xor(l as nat, folded as nat), carry as nat, 64);

    // clmul(carry, 0x1b): degree < 7, already reduced
    clmul64_reflect(carry, 0x1b);
    clmul_bound(carry as nat, 0x1b, 3, 5);

    let cr = clmul64(carry, 0x1b);
    let crn = clmul(carry as nat, 0x1b);

    lo64_total(cr);

    xor64_reflect(l, folded);
    xor64_reflect(l ^ folded, lo64(cr));
    xor_lt_pow2(l as nat, folded as nat, 64);
    pow2_mono(7, 64);
    xor_lt_pow2(xor(l as nat, folded as nat), crn, 64);
    deg_lt_conv(xor(xor(l as nat, folded as nat), crn), 64);
    pmod_below(xor(xor(l as nat, folded as nat), crn), 64);
}

// ============================================================
// mul_flat_128:
// two-limb schoolbook, four products, two-stage 0x87 fold
// ============================================================

pub open spec fn mul_flat_128_lanes(a: u128, b: u128) -> u128 {
    let a0 = lo64(a);
    let a1 = hi64(a);
    let b0 = lo64(b);
    let b1 = hi64(b);

    let d0 = clmul64(a0, b0);
    let d2 = clmul64(a1, b1);
    let x0 = clmul64(a0, b1);
    let x1 = clmul64(a1, b0);

    let mid = x0 ^ x1;

    let c0 = lo64(d0);
    let c1 = hi64(d0) ^ lo64(mid);
    let c2 = lo64(d2) ^ hi64(mid);
    let c3 = hi64(d2);

    let p0 = clmul64(c2, 0x87);
    let p1 = clmul64(c3, 0x87);

    let folded_0 = lo64(p0);
    let folded_1 = hi64(p0) ^ lo64(p1);
    let carry = hi64(p1);

    let final_0 = c0 ^ folded_0;
    let final_1 = c1 ^ folded_1;

    // deg(carry·R) < 14; the high lane is zero.
    let carry_mul = clmul64(carry, 0x87);

    (((final_0 as u128) | ((final_1 as u128) << 64))) ^ carry_mul
}

proof fn mul_comm_p64(x: nat)
    ensures pow2(64) * x == x * pow2(64)
{
    lemma_mul_is_commutative(pow2(64) as int, x as int);
}

pub proof fn mul_flat_128_lanes_correct(a: u128, b: u128)
    ensures mul_flat_128_lanes(a, b) as nat == gf_mul(a as nat, b as nat, 128)
{
    let p = pow2(64);

    assert(pow2(64) == 0x1_0000_0000_0000_0000) by (compute);
    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(71) == 0x80_0000_0000_0000_0000) by (compute);
    assert(pow2(7) == 0x80) by (compute);
    assert(pow2(14) == 0x4000) by (compute);

    let a0 = lo64(a);
    let a1 = hi64(a);
    let b0 = lo64(b);
    let b1 = hi64(b);

    // The packed operands split into limb xor-forms
    u128_split(a);
    u128_split(b);
    mul_comm_p64(a1 as nat);
    mul_comm_p64(b1 as nat);

    // Schoolbook at the clmul level
    schoolbook_clmul(a0 as nat, a1 as nat, b0 as nat, b1 as nat, 64);

    let d0 = clmul64(a0, b0);
    let d2 = clmul64(a1, b1);
    let x0 = clmul64(a0, b1);
    let x1 = clmul64(a1, b0);
    let dd0 = clmul(a0 as nat, b0 as nat);
    let dd2 = clmul(a1 as nat, b1 as nat);
    let midn = xor(clmul(a0 as nat, b1 as nat), clmul(a1 as nat, b0 as nat));

    clmul64_reflect(a0, b0);
    clmul64_reflect(a1, b1);
    clmul64_reflect(a0, b1);
    clmul64_reflect(a1, b0);

    let prn = clmul(a as nat, b as nat);

    assert(prn == xor(dd0, xor(midn * p, dd2 * p * p)));

    // The four products in u128 lane view
    let mid = x0 ^ x1;

    xor128_reflect(x0, x1);

    assert(mid as nat == midn);

    let c0 = lo64(d0);
    let c1 = hi64(d0) ^ lo64(mid);
    let c2 = lo64(d2) ^ hi64(mid);
    let c3 = hi64(d2);

    u128_split(d0);
    u128_split(mid);
    u128_split(d2);
    xor64_reflect(hi64(d0), lo64(mid));
    xor64_reflect(lo64(d2), hi64(mid));

    let hd0 = hi64(d0) as nat;
    let lm = lo64(mid) as nat;
    let hm = hi64(mid) as nat;
    let ld2 = lo64(d2) as nat;
    let c0n = c0 as nat;
    let c1n = c1 as nat;
    let c2n = c2 as nat;
    let c3n = c3 as nat;

    // Regroup the three split products by lane weight:
    // prn == c0 ^ p·c1 ^ p²·c2 ^ p³·c3.
    assert(midn * p == xor(p * lm, p * (p * hm))) by {
        mul_comm_p64(midn);
        xor_mul_pow2(64, lm, p * hm);
    }

    assert(dd2 * p * p == xor(p * (p * ld2), p * (p * (p * c3n)))) by {
        mul_comm_p64(dd2);
        xor_mul_pow2(64, ld2, p * c3n);

        assert(p * dd2 == xor(p * ld2, p * (p * c3n)));

        mul_comm_p64(dd2 * p);
        xor_mul_pow2(64, p * ld2, p * (p * c3n));

        assert(p * (dd2 * p) == xor(p * (p * ld2), p * (p * (p * c3n))));
        assert(dd2 * p * p == p * (dd2 * p)) by {
            lemma_mul_is_commutative((dd2 * p) as int, p as int);
        }
    }

    let w1 = p * c1n;
    let w2 = p * (p * c2n);
    let w3 = p * (p * (p * c3n));

    assert(prn == xor(c0n, xor(w1, xor(w2, w3)))) by {
        let w = xor(w2, w3);

        // Merge the two weight-p and the two weight-p² terms
        xor_mul_pow2(64, hd0, lm);
        xor_comm(hm, ld2);
        xor_mul_pow2(64, hm, ld2);
        xor_mul_pow2(64, p * hm, p * ld2);

        assert(w1 == xor(p * hd0, p * lm));
        assert(w2 == xor(p * (p * hm), p * (p * ld2)));

        // (p·lm ^ p²·hm) ^ (p²·ld2 ^ w3) == p·lm ^ (w2 ^ w3)
        xor_assoc(p * (p * hm), p * (p * ld2), w3);
        xor_assoc(p * lm, p * (p * hm), xor(p * (p * ld2), w3));

        // (c0 ^ p·hd0) ^ (p·lm ^ w) == c0 ^ (w1 ^ w)
        xor_assoc(p * hd0, p * lm, w);
        xor_assoc(c0n, p * hd0, xor(p * lm, w));
    }

    // Halve: prn == L ^ 2^128·H with L, H the 128-bit rows
    let ln = xor(c0n, w1);
    let hn = xor(c2n, p * c3n);

    pow2_add(64, 64);

    assert(prn == xor(ln, pow2(128) * hn)) by {
        mul_comm_p64(p * c2n);
        lemma_mul_is_associative(p as int, p as int, c2n as int);

        assert(w2 == (p * p) * c2n);

        mul_comm_p64(p * (p * c3n));
        lemma_mul_is_associative(p as int, p as int, (p * c3n) as int);

        assert(w3 == (p * p) * (p * c3n));

        xor_mul_pow2(128, c2n, p * c3n);

        assert(xor(w2, w3) == pow2(128) * hn);

        xor_assoc(c0n, w1, xor(w2, w3));
    }

    fold_step(ln, hn, 128);

    // clmul(H, 0x87) through the two fold products
    let p0 = clmul64(c2, 0x87);
    let p1 = clmul64(c3, 0x87);
    let pp0 = clmul(c2n, 0x87);
    let pp1 = clmul(c3n, 0x87);

    clmul64_reflect(c2, 0x87);
    clmul64_reflect(c3, 0x87);
    clmul_bound(c2n, 0x87, 64, 8);
    clmul_bound(c3n, 0x87, 64, 8);

    let chn = clmul(hn, 0x87);

    assert(chn == xor(pp0, pp1 * p)) by {
        clmul_distrib_l(c2n, p * c3n, 0x87);
        mul_comm_p64(c3n);
        clmul_shift_limb(c3n, 0x87, 64);
    }

    let f0 = lo64(p0);
    let hp0 = hi64(p0) as nat;
    let lp1 = lo64(p1) as nat;
    let carry = hi64(p1);
    let folded_1 = hi64(p0) ^ lo64(p1);

    u128_split(p0);
    u128_split(p1);
    xor64_reflect(hi64(p0), lo64(p1));

    assert((carry as nat) < pow2(7)) by {
        assert(((p1 >> 64) as u64) < 0x80) by (bit_vector)
            requires p1 < 0x80_0000_0000_0000_0000u128;
    }

    // chn == f0 ^ p·folded_1 ^ p²·carry
    let cyn = carry as nat;
    let f1n = folded_1 as nat;

    assert(chn == xor(f0 as nat, xor(p * f1n, pow2(128) * cyn))) by {
        mul_comm_p64(pp1);
        xor_mul_pow2(64, lp1, p * cyn);

        assert(pp1 * p == xor(p * lp1, p * (p * cyn)));
        assert(p * (p * cyn) == pow2(128) * cyn) by {
            lemma_mul_is_associative(p as int, p as int, cyn as int);
        }

        xor_mul_pow2(64, hp0, lp1);

        assert(xor(p * hp0, p * lp1) == p * f1n);

        // (f0 ^ p·hp0) ^ (p·lp1 ^ p²·cy) regroups
        xor_assoc(f0 as nat, p * hp0, xor(p * lp1, pow2(128) * cyn));
        xor_assoc(p * hp0, p * lp1, pow2(128) * cyn);
    }

    // L ^ clmul(H, 0x87) == F0 ^ p·F1 ^ p²·carry
    let final_0 = c0 ^ f0;
    let final_1 = c1 ^ folded_1;
    let ff0 = final_0 as nat;
    let ff1 = final_1 as nat;

    xor64_reflect(c0, f0);
    xor64_reflect(c1, folded_1);

    assert(xor(ln, chn) == xor(xor(ff0, p * ff1), pow2(128) * cyn)) by {
        xor_rearrange4(c0n, w1, f0 as nat, xor(p * f1n, pow2(128) * cyn));

        assert(xor(w1, xor(p * f1n, pow2(128) * cyn))
            == xor(p * ff1, pow2(128) * cyn)) by {
            xor_assoc(w1, p * f1n, pow2(128) * cyn);
            xor_mul_pow2(64, c1n, f1n);
        }

        xor_assoc(ff0, p * ff1, pow2(128) * cyn);
    }

    fold_step(xor(ff0, p * ff1), cyn, 128);

    // clmul(carry, 0x87): degree < 14, already reduced
    clmul64_reflect(carry, 0x87);
    clmul_bound(cyn, 0x87, 7, 8);

    let cr = clmul64(carry, 0x87);
    let crn = clmul(cyn, 0x87);

    lo64_total(cr);

    let carry_res = lo64(cr);
    let res_lo = final_0 ^ carry_res;
    let packed = (final_0 as u128) | ((final_1 as u128) << 64);

    xor64_reflect(final_0, carry_res);

    // cr < 2^64; the xor lands entirely in the low lane.
    assert(packed ^ cr == (res_lo as u128) | ((final_1 as u128) << 64)) by (bit_vector)
        requires
            packed == (final_0 as u128) | ((final_1 as u128) << 64),
            res_lo == final_0 ^ (cr as u64),
            cr < 0x1_0000_0000_0000_0000u128;

    // Reassociate the low-lane carry into F0
    assert(xor(xor(ff0, p * ff1), crn) == xor(res_lo as nat, p * ff1)) by {
        xor_assoc(ff0, p * ff1, crn);
        xor_comm(p * ff1, crn);
        xor_assoc(ff0, crn, p * ff1);
    }

    // The packed result is reduced
    u128_pack(res_lo, final_1);
    pow2_mono(14, 64);
    xor_lt_pow2(ff0, crn, 64);

    assert((p * ff1) < pow2(128)) by {
        lemma_mul_strict_inequality(ff1 as int, pow2(64) as int, p as int);
        lemma_mul_is_commutative(ff1 as int, p as int);
    }

    pow2_mono(64, 128);
    xor_lt_pow2(res_lo as nat, p * ff1, 128);
    deg_lt_conv(xor(res_lo as nat, p * ff1), 128);
    pmod_below(xor(res_lo as nat, p * ff1), 128);
}

}
