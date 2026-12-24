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

//! Twins of the scalar x86_64 flat multiplies (`mod x86` in
//! src/towers/): PCLMULQDQ is proven equal to `clmul64`, and
//! each twin equal to its lane form in `lanes`.

use vstd::prelude::*;

use super::sse_t::{
    bit64, hi64, lo64, movd_r32_m, movd_xmm_m, movq_r64_m, movq_xmm_m, pclmul_dest,
    pclmul_dest_bit, pclmul_tmp, pclmulqdq_m, pshufd_m, psrldq_m, psrlq_m, pxor_m, qwords,
};
use super::views::{pshufd_swap, qwords_lanes};

use crate::bridge::gf_model::{clmul_one_r, gf_mul, pow2};
use crate::bridge::{
    clmul64, clmul64_1b, clmul64_2b, clmul64_bound, clmul64_reflect, clmul64_xor_l, clmul64_xor_r,
};
use crate::lanes::{
    mul_flat_8_lanes, mul_flat_8_lanes_correct, mul_flat_16_lanes, mul_flat_16_lanes_correct,
    mul_flat_32_lanes, mul_flat_32_lanes_correct, mul_flat_64_lanes, mul_flat_64_lanes_correct,
    mul_flat_128_lanes, mul_flat_128_lanes_correct, shift_fold_8_is_lanes, shift_fold_16_is_lanes,
};

verus! {

// ============================================================
// PCLMULQDQ reflection: the Operation loops compute clmul64
// ============================================================

spec fn bit128(x: u128, i: int) -> bool {
    0 <= i < 128 && (x >> (i as u128)) & 1 == 1
}

spec fn low_bits(x: u128, n: int) -> u128 {
    if n >= 128 {
        x
    } else {
        x & !(!0u128 << (n as u128))
    }
}

proof fn tmp_zero(t2: u64, i: int, lo: int, hi: int)
    ensures !pclmul_tmp(0, t2, i, lo, hi)
    decreases hi - lo
{
    if lo < hi {
        tmp_zero(t2, i, lo, hi - 1);

        if 0 <= hi - 1 < 64 {
            let j = (hi - 1) as u64;

            assert((0u64 >> j) & 1 == 0) by (bit_vector);
        }
    }
}

proof fn tmp_peel_low(t1: u64, t2: u64, i: int, lo: int, hi: int)
    requires lo < hi
    ensures
        pclmul_tmp(t1, t2, i, lo, hi) == ((bit64(t1, lo) && bit64(t2, i - lo)) != pclmul_tmp(
            t1,
            t2,
            i,
            lo + 1,
            hi,
        )),
    decreases hi - lo
{
    if lo + 1 < hi {
        tmp_peel_low(t1, t2, i, lo, hi - 1);
    } else {
        assert(!pclmul_tmp(t1, t2, i, lo, lo));
        assert(!pclmul_tmp(t1, t2, i, lo + 1, lo + 1));
    }
}

proof fn tmp_shift(t1: u64, t2: u64, i: int, lo: int, hi: int)
    requires
        0 <= lo,
        hi <= 63,
    ensures pclmul_tmp(t1, t2, i, lo + 1, hi + 1) == pclmul_tmp(t1 / 2, t2, i - 1, lo, hi)
    decreases hi - lo
{
    if lo < hi {
        tmp_shift(t1, t2, i, lo, hi - 1);

        let h = (hi - 1) as u64;

        assert((t1 >> ((h + 1) as u64)) & 1 == ((t1 / 2) >> h) & 1) by (bit_vector)
            requires h < 63;
    }
}

proof fn dest_bit_step(t1: u64, t2: u64, i: int)
    requires 0 <= i < 128
    ensures
        pclmul_dest_bit(t1, t2, i) == ((t1 % 2 == 1 && bit64(t2, i)) != (i >= 1
            && pclmul_dest_bit(t1 / 2, t2, i - 1))),
{
    assert((t1 >> 0u64) & 1 == t1 % 2) by (bit_vector);
    assert(((t1 / 2) >> 63u64) & 1 == 0) by (bit_vector);

    if i == 0 {
        assert(!pclmul_tmp(t1, t2, 0, 0, 0));
    } else if i < 64 {
        tmp_peel_low(t1, t2, i, 0, i + 1);
        tmp_shift(t1, t2, i, 0, i);
    } else if i == 64 {
        tmp_shift(t1, t2, 64, 0, 63);
    } else if i < 127 {
        tmp_shift(t1, t2, i, i - 64, 63);
    } else {
        assert(!pclmul_tmp(t1 / 2, t2, 126, 63, 63));
    }
}

proof fn clmul64_bit(a: u64, b: u64, i: int)
    requires 0 <= i < 128
    ensures bit128(clmul64(a, b), i) == pclmul_dest_bit(a, b, i)
    decreases a
{
    let k = i as u128;

    assert((0u128 >> k) & 1 == 0) by (bit_vector);

    if a == 0 {
        if i < 64 {
            tmp_zero(b, i, 0, i + 1);
        } else if i < 127 {
            tmp_zero(b, i, i - 63, 64);
        }
    } else {
        let low: u128 = if a % 2 == 1 { b as u128 } else { 0 };
        let r = clmul64(a / 2, b);
        let s = r << 1;

        dest_bit_step(a, b, i);

        assert(((low ^ s) >> k) & 1 == 1 <==> (((low >> k) & 1 == 1) != ((s >> k) & 1 == 1)))
            by (bit_vector);

        if i >= 1 {
            clmul64_bit(a / 2, b, i - 1);

            let km = (i - 1) as u128;

            assert(((r << 1) >> ((km + 1) as u128)) & 1 == (r >> km) & 1) by (bit_vector)
                requires km < 127;
        } else {
            assert(((r << 1) >> 0u128) & 1 == 0) by (bit_vector);
        }

        if i < 64 {
            let j = i as u64;

            assert((((b as u128) >> (j as u128)) & 1 == 1) <==> ((b >> j) & 1 == 1))
                by (bit_vector)
                requires j < 64;
        } else {
            assert(((b as u128) >> k) & 1 == 0) by (bit_vector)
                requires 64 <= k < 128;
        }
    }
}

proof fn dest_is_low_bits(t1: u64, t2: u64, x: u128, n: int)
    requires
        0 <= n <= 128,
        forall|i: int| 0 <= i < n ==> bit128(x, i) == #[trigger] pclmul_dest_bit(t1, t2, i),
    ensures pclmul_dest(t1, t2, n) == low_bits(x, n)
    decreases n
{
    if n == 0 {
        assert(x & !(!0u128 << 0u128) == 0) by (bit_vector);
    } else {
        dest_is_low_bits(t1, t2, x, n - 1);

        let m = (n - 1) as u128;

        assert(bit128(x, n - 1) == pclmul_dest_bit(t1, t2, n - 1));

        if n == 128 {
            assert(x == if (x >> m) & 1 == 1 {
                (x & !(!0u128 << m)) | (1u128 << m)
            } else {
                x & !(!0u128 << m)
            }) by (bit_vector)
                requires m == 127;
        } else {
            let nu = n as u128;

            assert(x & !(!0u128 << nu) == if (x >> m) & 1 == 1 {
                (x & !(!0u128 << m)) | (1u128 << m)
            } else {
                x & !(!0u128 << m)
            }) by (bit_vector)
                requires
                    nu == m + 1,
                    m < 127,
            ;
        }
    }
}

pub proof fn pclmul_is_clmul64(a: u64, b: u64)
    ensures pclmul_dest(a, b, 128) == clmul64(a, b)
{
    let x = clmul64(a, b);

    assert forall|i: int| 0 <= i < 128 implies bit128(x, i) == #[trigger] pclmul_dest_bit(
        a,
        b,
        i,
    ) by {
        clmul64_bit(a, b, i);
    }

    dest_is_low_bits(a, b, x, 128);
}

pub proof fn pclmulqdq_sel(a: u128, b: u128)
    ensures
        pclmulqdq_m(a, b, 0x00) == clmul64(lo64(a), lo64(b)),
        pclmulqdq_m(a, b, 0x11) == clmul64(hi64(a), hi64(b)),
        pclmulqdq_m(a, b, 0x10) == clmul64(lo64(a), hi64(b)),
        pclmulqdq_m(a, b, 0x01) == clmul64(hi64(a), lo64(b)),
{
    assert(0x00u8 & 0x01 == 0 && 0x00u8 & 0x10 == 0) by (bit_vector);
    assert(0x11u8 & 0x01 != 0 && 0x11u8 & 0x10 != 0) by (bit_vector);
    assert(0x10u8 & 0x01 == 0 && 0x10u8 & 0x10 != 0) by (bit_vector);
    assert(0x01u8 & 0x01 != 0 && 0x01u8 & 0x10 == 0) by (bit_vector);

    pclmul_is_clmul64(lo64(a), lo64(b));
    pclmul_is_clmul64(hi64(a), hi64(b));
    pclmul_is_clmul64(lo64(a), hi64(b));
    pclmul_is_clmul64(hi64(a), lo64(b));
}

// ============================================================
// mul_8, block8.rs: one product, the carry read off the
// product by shifts, one fold by 0x1b
// ============================================================

pub open spec fn mul_8_twin(a: u8, b: u8) -> u8 {
    let rv = movd_xmm_m(0x1b);

    let prod = pclmulqdq_m(movd_xmm_m(a as u32), movd_xmm_m(b as u32), 0x00);
    let c = pxor_m(psrlq_m(prod, 13), psrlq_m(prod, 12));
    let t = pxor_m(psrlq_m(prod, 8), c);
    let red = pclmulqdq_m(t, rv, 0x00);

    movd_r32_m(pxor_m(prod, red)) as u8
}

pub proof fn mul_8_twin_is_lanes(a: u8, b: u8)
    ensures mul_8_twin(a, b) == mul_flat_8_lanes(a, b)
{
    let rv = movd_xmm_m(0x1b);

    assert(((a as u32) as u128) as u64 == a as u64) by (bit_vector);
    assert(((b as u32) as u128) as u64 == b as u64) by (bit_vector);
    assert((0x1bu32 as u128) as u64 == 0x1bu64) by (bit_vector);
    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(15) == 0x8000) by (compute);

    pclmulqdq_sel(movd_xmm_m(a as u32), movd_xmm_m(b as u32));
    clmul64_bound(a as u64, b as u64, 8, 8);

    let prod = clmul64(a as u64, b as u64);
    let p = lo64(prod);

    let s13 = psrlq_m(prod, 13);
    let s12 = psrlq_m(prod, 12);
    let s8 = psrlq_m(prod, 8);
    let t = pxor_m(s8, pxor_m(s13, s12));
    let tl = (p >> 8) ^ ((p >> 13) ^ (p >> 12));

    qwords_lanes(p >> 13, hi64(prod) >> 13);
    qwords_lanes(p >> 12, hi64(prod) >> 12);
    qwords_lanes(p >> 8, hi64(prod) >> 8);

    assert((s8 ^ (s13 ^ s12)) as u64 == (s8 as u64) ^ ((s13 as u64) ^ (s12 as u64)))
        by (bit_vector);
    assert(lo64(t) == tl);

    pclmulqdq_sel(t, rv);

    assert(tl < 0x1_0000_0000) by (bit_vector)
        requires
            tl == (p >> 8) ^ ((p >> 13) ^ (p >> 12)),
            p == prod as u64,
            prod < 0x8000u128;

    clmul64_1b(tl);

    let red = clmul64(tl, 0x1b);
    let l = (p & 0xFF) as u8;
    let h = (p >> 8) as u8;
    let c8 = (h >> 4) ^ (h >> 5);
    let t8 = h ^ c8;

    assert(((prod ^ red) as u32) as u8 == l ^ ((t8 ^ (t8 << 1)) ^ ((t8 << 3) ^ (t8 << 4))))
        by (bit_vector)
        requires
            prod < 0x8000u128,
            p == prod as u64,
            tl == (p >> 8) ^ ((p >> 13) ^ (p >> 12)),
            red == (((tl << 4) ^ (tl << 3)) ^ ((tl << 1) ^ tl)) as u128,
            l == (p & 0xFF) as u8,
            h == (p >> 8) as u8,
            c8 == (h >> 4) ^ (h >> 5),
            t8 == h ^ c8;

    shift_fold_8_is_lanes(a, b);
}

pub proof fn mul_8_correct(a: u8, b: u8)
    ensures mul_8_twin(a, b) as nat == gf_mul(a as nat, b as nat, 8)
{
    mul_8_twin_is_lanes(a, b);
    mul_flat_8_lanes_correct(a, b);
}

// ============================================================
// mul_flat_16, block16.rs: one product, the carry read off
// the product by shifts, one fold by 0x2b
// ============================================================

pub open spec fn mul_flat_16_twin(a: u16, b: u16) -> u16 {
    let rv = movd_xmm_m(0x2b);

    let prod = pclmulqdq_m(movd_xmm_m(a as u32), movd_xmm_m(b as u32), 0x00);
    let c = pxor_m(psrlq_m(prod, 29), psrlq_m(prod, 27));
    let t = pxor_m(psrlq_m(prod, 16), c);
    let red = pclmulqdq_m(t, rv, 0x00);

    movd_r32_m(pxor_m(prod, red)) as u16
}

pub proof fn mul_flat_16_twin_is_lanes(a: u16, b: u16)
    ensures mul_flat_16_twin(a, b) == mul_flat_16_lanes(a, b)
{
    let rv = movd_xmm_m(0x2b);

    assert(((a as u32) as u128) as u64 == a as u64) by (bit_vector);
    assert(((b as u32) as u128) as u64 == b as u64) by (bit_vector);
    assert((0x2bu32 as u128) as u64 == 0x2bu64) by (bit_vector);
    assert(pow2(16) == 0x10000) by (compute);
    assert(pow2(31) == 0x8000_0000) by (compute);

    pclmulqdq_sel(movd_xmm_m(a as u32), movd_xmm_m(b as u32));
    clmul64_bound(a as u64, b as u64, 16, 16);

    let prod = clmul64(a as u64, b as u64);
    let p = lo64(prod);

    let s29 = psrlq_m(prod, 29);
    let s27 = psrlq_m(prod, 27);
    let s16 = psrlq_m(prod, 16);
    let t = pxor_m(s16, pxor_m(s29, s27));
    let tl = (p >> 16) ^ ((p >> 29) ^ (p >> 27));

    qwords_lanes(p >> 29, hi64(prod) >> 29);
    qwords_lanes(p >> 27, hi64(prod) >> 27);
    qwords_lanes(p >> 16, hi64(prod) >> 16);

    assert((s16 ^ (s29 ^ s27)) as u64 == (s16 as u64) ^ ((s29 as u64) ^ (s27 as u64)))
        by (bit_vector);
    assert(lo64(t) == tl);

    pclmulqdq_sel(t, rv);

    assert(tl < 0x1_0000_0000) by (bit_vector)
        requires
            tl == (p >> 16) ^ ((p >> 29) ^ (p >> 27)),
            p == prod as u64,
            prod < 0x8000_0000u128;

    clmul64_2b(tl);

    let red = clmul64(tl, 0x2b);
    let l = (p & 0xFFFF) as u16;
    let h = (p >> 16) as u16;
    let c16 = (h >> 11) ^ (h >> 13);
    let t16 = h ^ c16;

    assert(((prod ^ red) as u32) as u16 == l ^ ((t16 ^ (t16 << 1)) ^ ((t16 << 3) ^ (t16 << 5))))
        by (bit_vector)
        requires
            prod < 0x8000_0000u128,
            p == prod as u64,
            tl == (p >> 16) ^ ((p >> 29) ^ (p >> 27)),
            red == (((tl << 5) ^ (tl << 3)) ^ ((tl << 1) ^ tl)) as u128,
            l == (p & 0xFFFF) as u16,
            h == (p >> 16) as u16,
            c16 == (h >> 11) ^ (h >> 13),
            t16 == h ^ c16;

    shift_fold_16_is_lanes(a, b);
}

pub proof fn mul_flat_16_correct(a: u16, b: u16)
    ensures mul_flat_16_twin(a, b) as nat == gf_mul(a as nat, b as nat, 16)
{
    mul_flat_16_twin_is_lanes(a, b);
    mul_flat_16_lanes_correct(a, b);
}

// ============================================================
// mul_flat_32, block32.rs: one product, two folds by 0x8d,
// each high half brought down by PSRLQ
// ============================================================

pub open spec fn mul_flat_32_twin(a: u32, b: u32) -> u32 {
    let rv = movd_xmm_m(0x8d);

    let prod = pclmulqdq_m(movd_xmm_m(a), movd_xmm_m(b), 0x00);
    let h_red = pclmulqdq_m(psrlq_m(prod, 32), rv, 0x00);
    let c_red = pclmulqdq_m(psrlq_m(h_red, 32), rv, 0x00);

    movd_r32_m(pxor_m(pxor_m(prod, h_red), c_red))
}

pub proof fn mul_flat_32_twin_is_lanes(a: u32, b: u32)
    ensures mul_flat_32_twin(a, b) == mul_flat_32_lanes(a, b)
{
    let rv = movd_xmm_m(0x8d);

    assert((a as u128) as u64 == a as u64) by (bit_vector);
    assert((b as u128) as u64 == b as u64) by (bit_vector);
    assert((0x8du32 as u128) as u64 == 0x8du64) by (bit_vector);

    pclmulqdq_sel(movd_xmm_m(a), movd_xmm_m(b));

    let prod = clmul64(a as u64, b as u64);
    let h = (lo64(prod) >> 32) as u32;

    qwords_lanes(lo64(prod) >> 32, hi64(prod) >> 32);
    assert(((prod as u64) >> 32) == (((prod as u64) >> 32) as u32) as u64) by (bit_vector);

    pclmulqdq_sel(psrlq_m(prod, 32), rv);

    let h_red = clmul64(h as u64, 0x8d);
    let carry = (lo64(h_red) >> 32) as u32;

    qwords_lanes(lo64(h_red) >> 32, hi64(h_red) >> 32);
    assert(((h_red as u64) >> 32) == (((h_red as u64) >> 32) as u32) as u64) by (bit_vector);

    pclmulqdq_sel(psrlq_m(h_red, 32), rv);

    let c_red = clmul64(carry as u64, 0x8d);

    let l = ((prod as u64) & 0xFFFF_FFFF) as u32;
    let folded = ((h_red as u64) & 0xFFFF_FFFF) as u32;

    assert(((prod ^ h_red) ^ c_red) as u32 == (l ^ folded) ^ ((c_red as u64) as u32))
        by (bit_vector)
        requires
            l == ((prod as u64) & 0xFFFF_FFFF) as u32,
            folded == ((h_red as u64) & 0xFFFF_FFFF) as u32;
}

pub proof fn mul_flat_32_correct(a: u32, b: u32)
    ensures mul_flat_32_twin(a, b) as nat == gf_mul(a as nat, b as nat, 32)
{
    mul_flat_32_twin_is_lanes(a, b);
    mul_flat_32_lanes_correct(a, b);
}

// ============================================================
// mul_flat_64, block64.rs: one product, two folds by 0x1b
// ============================================================

pub open spec fn mul_flat_64_twin(a: u64, b: u64) -> u64 {
    let rv = movq_xmm_m(0x1b);

    let prod = pclmulqdq_m(movq_xmm_m(a), movq_xmm_m(b), 0x00);
    let h_red = pclmulqdq_m(prod, rv, 0x01);
    let c_red = pclmulqdq_m(h_red, rv, 0x01);

    movq_r64_m(pxor_m(pxor_m(prod, h_red), c_red))
}

pub proof fn mul_flat_64_twin_is_lanes(a: u64, b: u64)
    ensures mul_flat_64_twin(a, b) == mul_flat_64_lanes(a, b)
{
    let rv = movq_xmm_m(0x1b);

    assert((a as u128) as u64 == a) by (bit_vector);
    assert((b as u128) as u64 == b) by (bit_vector);
    assert((0x1bu64 as u128) as u64 == 0x1bu64) by (bit_vector);

    pclmulqdq_sel(movq_xmm_m(a), movq_xmm_m(b));

    let prod = clmul64(a, b);

    pclmulqdq_sel(prod, rv);

    let h_red = clmul64(hi64(prod), 0x1b);

    pclmulqdq_sel(h_red, rv);

    let c_red = clmul64(hi64(h_red), 0x1b);

    assert(((prod ^ h_red) ^ c_red) as u64 == ((prod as u64) ^ (h_red as u64)) ^ (c_red as u64))
        by (bit_vector);
}

pub proof fn mul_flat_64_correct(a: u64, b: u64)
    ensures mul_flat_64_twin(a, b) as nat == gf_mul(a as nat, b as nat, 64)
{
    mul_flat_64_twin_is_lanes(a, b);
    mul_flat_64_lanes_correct(a, b);
}

// ============================================================
// mul_flat_128, block128.rs: two-limb Karatsuba, three
// products, the fold by 0x86 through one quadword swap
// ============================================================

pub open spec fn mul_flat_128_twin(a: u128, b: u128) -> u128 {
    let d0 = pclmulqdq_m(a, b, 0x00);
    let d2 = pclmulqdq_m(a, b, 0x11);

    let a_sum = pxor_m(a, psrldq_m(a, 8));
    let b_sum = pxor_m(b, psrldq_m(b, 8));

    let m = pclmulqdq_m(a_sum, b_sum, 0x00);

    let k = movq_xmm_m(0x86);

    let top = pclmulqdq_m(d2, k, 0x01);
    let u = pxor_m(pxor_m(pxor_m(m, d0), d2), top);

    let v = pxor_m(d2, pshufd_m(u, 0x4e));
    let low = pclmulqdq_m(v, k, 0x00);

    pxor_m(pxor_m(d0, v), low)
}

pub proof fn clmul64_86(x: u64)
    ensures clmul64(x, 0x86) == clmul64(x, 0x87) ^ (x as u128)
{
    assert(0x86u64 ^ 1 == 0x87) by (bit_vector);

    clmul64_xor_r(x, 0x86, 1);
    clmul64_reflect(x, 1);
    clmul_one_r(x as nat);

    let p = clmul64(x, 0x86);
    let q = clmul64(x, 1);

    assert((p ^ q) ^ q == p) by (bit_vector);
}

pub proof fn fold_86_is_lanes(d0: u128, d2: u128, mid: u128)
    ensures
        ({
            let u = mid ^ clmul64(hi64(d2), 0x86);
            let v = d2 ^ qwords(hi64(u), lo64(u));

            (d0 ^ v) ^ clmul64(lo64(v), 0x86)
        }) == ({
            let p0 = clmul64(lo64(d2) ^ hi64(mid), 0x87);
            let p1 = clmul64(hi64(d2), 0x87);

            let final_0 = lo64(d0) ^ lo64(p0);
            let final_1 = (hi64(d0) ^ lo64(mid)) ^ (hi64(p0) ^ lo64(p1));

            ((final_0 as u128) | ((final_1 as u128) << 64)) ^ clmul64(hi64(p1), 0x87)
        }),
{
    let c2 = lo64(d2) ^ hi64(mid);
    let c3 = hi64(d2);

    let p0 = clmul64(c2, 0x87);
    let p1 = clmul64(c3, 0x87);
    let carry = hi64(p1);

    clmul64_86(c3);

    let u = mid ^ clmul64(c3, 0x86);
    let v = d2 ^ qwords(hi64(u), lo64(u));

    assert(v as u64 == ((d2 as u64) ^ ((mid >> 64u128) as u64)) ^ ((p1 >> 64u128) as u64)
        && (v >> 64u128) as u64 == (mid as u64) ^ (p1 as u64)) by (bit_vector)
        requires
            u == mid ^ (p1 ^ (((d2 >> 64u128) as u64) as u128)),
            v == d2 ^ ((((u >> 64u128) as u64) as u128) | (((u as u64) as u128) << 64u128)),
    ;

    clmul64_86(c2 ^ carry);
    clmul64_xor_l(c2, carry, 0x87);

    let carry_mul = clmul64(carry, 0x87);
    let m0 = lo64(mid);
    let q0 = lo64(p1);

    assert((d0 ^ v) ^ ((p0 ^ carry_mul) ^ ((v as u64) as u128))
        == ((((d0 as u64) ^ (p0 as u64)) as u128)
        | (((((d0 >> 64u128) as u64) ^ m0) ^ (((p0 >> 64u128) as u64) ^ q0)) as u128) << 64u128)
        ^ carry_mul) by (bit_vector)
        requires (v >> 64u128) as u64 == m0 ^ q0;
}

proof fn karatsuba_mid(a0: u64, a1: u64, b0: u64, b1: u64)
    ensures
        (clmul64(a0 ^ a1, b0 ^ b1) ^ clmul64(a0, b0)) ^ clmul64(a1, b1)
            == clmul64(a0, b1) ^ clmul64(a1, b0),
{
    clmul64_xor_l(a0, a1, b0 ^ b1);
    clmul64_xor_r(a0, b0, b1);
    clmul64_xor_r(a1, b0, b1);

    let d0 = clmul64(a0, b0);
    let d2 = clmul64(a1, b1);
    let x0 = clmul64(a0, b1);
    let x1 = clmul64(a1, b0);

    assert((((d0 ^ x0) ^ (x1 ^ d2)) ^ d0) ^ d2 == x0 ^ x1) by (bit_vector);
}

pub proof fn mul_flat_128_twin_is_lanes(a: u128, b: u128)
    ensures mul_flat_128_twin(a, b) == mul_flat_128_lanes(a, b)
{
    let k = movq_xmm_m(0x86);

    assert((8 * 8nat) as u128 == 64u128);
    assert((0x86u64 as u128) as u64 == 0x86u64) by (bit_vector);

    let a_sum = a ^ (a >> 64u128);
    let b_sum = b ^ (b >> 64u128);

    assert((a ^ (a >> 64u128)) as u64 == (a as u64) ^ ((a >> 64u128) as u64)) by (bit_vector);
    assert((b ^ (b >> 64u128)) as u64 == (b as u64) ^ ((b >> 64u128) as u64)) by (bit_vector);

    pclmulqdq_sel(a, b);
    pclmulqdq_sel(a_sum, b_sum);
    karatsuba_mid(lo64(a), hi64(a), lo64(b), hi64(b));

    let d0 = clmul64(lo64(a), lo64(b));
    let d2 = clmul64(hi64(a), hi64(b));
    let mid = clmul64(lo64(a), hi64(b)) ^ clmul64(hi64(a), lo64(b));

    pclmulqdq_sel(d2, k);

    let u = mid ^ clmul64(hi64(d2), 0x86);
    let v = d2 ^ qwords(hi64(u), lo64(u));

    pshufd_swap(u);
    pclmulqdq_sel(v, k);

    fold_86_is_lanes(d0, d2, mid);
}

pub proof fn mul_flat_128_correct(a: u128, b: u128)
    ensures mul_flat_128_twin(a, b) as nat == gf_mul(a as nat, b as nat, 128)
{
    mul_flat_128_twin_is_lanes(a, b);
    mul_flat_128_lanes_correct(a, b);
}

}
