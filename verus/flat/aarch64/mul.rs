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

//! Twins of the scalar NEON flat multiplies (src/towers/
//! block{8,16,32,64,128}.rs `mod neon`), each proven equal to
//! `gf_model::gf_mul` at its width. The twins transcribe the
//! production dataflow over the instruction model. PMULL is
//! proven equal to `clmul64`, and each twin from 16 bits up
//! equal to its lane form in `lanes`, where the folds are
//! proven. The folds of `mul_8`, a `vmull_p8` kernel, are here.

use vstd::prelude::*;

use super::neon_t::{
    clmul8_lane, hi8, hi64, lo8, lo64, vdup_m8, vdupq_n_p64_m, vextq_m, vmull_high_p64_m,
    vmull_p8_m, vmull_p64_m,
};

use crate::bridge::gf_model::{
    clmul, clmul_shift_r, clmul_zero_r, deg_clmul, deg_lt_conv, deg_upper, gf_mul,
    lo_plus_hipart_is_xor, pow2, pow2_mono, pow2_pos, xor, xor_assoc, xor_lt_pow2,
};
use crate::bridge::{
    clmul_bound, clmul64, clmul64_reflect, fold_step, pmod_below, r_poly, xor8_reflect,
    xor16_reflect,
};
use crate::lanes::{
    mul_flat_16_lanes, mul_flat_16_lanes_correct, mul_flat_32_lanes, mul_flat_32_lanes_correct,
    mul_flat_64_lanes, mul_flat_64_lanes_correct, mul_flat_128_lanes, mul_flat_128_lanes_correct,
};

verus! {

// ============================================================
// PMULL reflection: the model recursion computes clmul
// ============================================================

pub proof fn vmull_p64_is_clmul64(a: u64, b: u64)
    ensures vmull_p64_m(a, b) == clmul64(a, b)
    decreases a
{
    if a != 0 {
        vmull_p64_is_clmul64(a / 2, b);
    }
}

pub proof fn clmul64_bridge(a: u64, b: u64)
    ensures
        vmull_p64_m(a, b) as nat == clmul(a as nat, b as nat),
        vmull_p64_m(a, b) < pow2(127),
{
    vmull_p64_is_clmul64(a, b);
    clmul64_reflect(a, b);
}

pub proof fn clmul8_bridge(a: u8, b: u8)
    ensures
        clmul8_lane(a, b) as nat == clmul(a as nat, b as nat),
        clmul8_lane(a, b) < pow2(15),
    decreases a
{
    assert(pow2(15) == 0x8000) by (compute);

    if a == 0 {
    } else {
        clmul8_bridge(a / 2, b);

        let t = clmul8_lane(a / 2, b);

        if a / 2 == 0 || b == 0 {
            clmul_zero_r((a / 2) as nat);

            assert(clmul((a / 2) as nat, 0) == 0);
            assert((t as nat) < pow2(14)) by {
                pow2_mono(0, 14);

                if a / 2 == 0 {
                    assert(clmul(0, b as nat) == 0);
                }
            }
        } else {
            assert(pow2(7) == 128) by (compute);
            assert(pow2(8) == 256) by (compute);

            deg_lt_conv((a / 2) as nat, 7);
            deg_lt_conv(b as nat, 8);
            deg_clmul((a / 2) as nat, b as nat);
            deg_upper(clmul((a / 2) as nat, b as nat), 14);
        }

        assert(pow2(14) == 0x4000) by (compute);
        assert((t << 1) as nat == 2 * (t as nat)) by (bit_vector) requires t < 0x4000u16;

        clmul_shift_r((a / 2) as nat, b as nat);

        let sel: u16 = if a % 2 == 1 { b as u16 } else { 0 };

        assert(sel ^ (t << 1) < 0x8000u16) by (bit_vector)
            requires sel <= 0xFFu16, t < 0x4000u16;

        xor16_reflect(sel, t << 1);

        assert((a as nat) / 2 == (a / 2) as nat);
        assert((a as nat) % 2 == (a % 2) as nat);
        assert(clmul(a as nat, b as nat)
            == xor(if a as nat % 2 == 1 { b as nat } else { 0 }, clmul((a / 2) as nat, 2 * (b as nat))));
    }
}

// ============================================================
// Width and split helpers
// ============================================================

pub proof fn u16_split8(x: u16)
    ensures
        x as nat == xor((lo8(x)) as nat, pow2(8) * ((hi8(x)) as nat)),
        ((lo8(x)) as nat) < pow2(8),
        ((hi8(x)) as nat) < pow2(8),
{
    assert(pow2(8) == 0x100) by (compute);
    assert(x == (x as u8) as u16 + 0x100 * (((x >> 8) as u8) as u16) &&
        ((x as u8) as u16) < 0x100 &&
        (((x >> 8) as u8) as u16) < 0x100) by (bit_vector);

    lo_plus_hipart_is_xor(8, (x as u8) as nat, ((x >> 8) as u8) as nat);
}

// ============================================================
// mul_flat_16, block16.rs
// ============================================================

pub open spec fn mul_flat_16_twin(a: u16, b: u16) -> u16 {
    let prod = lo64(vmull_p64_m(a as u64, b as u64));
    let l = (prod & 0xFFFF) as u16;
    let h = (prod >> 16) as u16;

    let h_red = lo64(vmull_p64_m(h as u64, 0x2b));
    let folded = (h_red & 0xFFFF) as u16;
    let carry = (h_red >> 16) as u16;

    let c_red = lo64(vmull_p64_m(carry as u64, 0x2b));

    (l ^ folded) ^ (c_red as u16)
}

pub proof fn mul_flat_16_twin_is_lanes(a: u16, b: u16)
    ensures mul_flat_16_twin(a, b) == mul_flat_16_lanes(a, b)
{
    vmull_p64_is_clmul64(a as u64, b as u64);

    let prod = lo64(clmul64(a as u64, b as u64));
    let h = (prod >> 16) as u16;

    vmull_p64_is_clmul64(h as u64, 0x2b);

    let h_red = lo64(clmul64(h as u64, 0x2b));
    let carry = (h_red >> 16) as u16;

    vmull_p64_is_clmul64(carry as u64, 0x2b);
}

pub proof fn mul_flat_16_correct(a: u16, b: u16)
    ensures mul_flat_16_twin(a, b) as nat == gf_mul(a as nat, b as nat, 16)
{
    mul_flat_16_twin_is_lanes(a, b);
    mul_flat_16_lanes_correct(a, b);
}

// ============================================================
// mul_flat_32, block32.rs
// ============================================================

pub open spec fn mul_flat_32_twin(a: u32, b: u32) -> u32 {
    let prod = lo64(vmull_p64_m(a as u64, b as u64));
    let l = (prod & 0xFFFF_FFFF) as u32;
    let h = (prod >> 32) as u32;

    let h_red = lo64(vmull_p64_m(h as u64, 0x8d));
    let folded = (h_red & 0xFFFF_FFFF) as u32;
    let carry = (h_red >> 32) as u32;

    let c_red = lo64(vmull_p64_m(carry as u64, 0x8d));

    (l ^ folded) ^ (c_red as u32)
}

pub proof fn mul_flat_32_twin_is_lanes(a: u32, b: u32)
    ensures mul_flat_32_twin(a, b) == mul_flat_32_lanes(a, b)
{
    vmull_p64_is_clmul64(a as u64, b as u64);

    let prod = lo64(clmul64(a as u64, b as u64));
    let h = (prod >> 32) as u32;

    vmull_p64_is_clmul64(h as u64, 0x8d);

    let h_red = lo64(clmul64(h as u64, 0x8d));
    let carry = (h_red >> 32) as u32;

    vmull_p64_is_clmul64(carry as u64, 0x8d);
}

pub proof fn mul_flat_32_correct(a: u32, b: u32)
    ensures mul_flat_32_twin(a, b) as nat == gf_mul(a as nat, b as nat, 32)
{
    mul_flat_32_twin_is_lanes(a, b);
    mul_flat_32_lanes_correct(a, b);
}

// ============================================================
// mul_8, block8.rs: the tower Mul dispatch at 8 bits
// ============================================================

pub open spec fn mul_8_twin(a: u8, b: u8) -> u8 {
    let prod = vmull_p8_m(vdup_m8(a, 8), vdup_m8(b, 8))[0];
    let l = lo8(prod);
    let h = hi8(prod);

    let h_red = vmull_p8_m(vdup_m8(h, 8), vdup_m8(0x1b, 8))[0];
    let folded = lo8(h_red);
    let carry = hi8(h_red);

    let c_red = vmull_p8_m(vdup_m8(carry, 8), vdup_m8(0x1b, 8))[0];

    (l ^ folded) ^ lo8(c_red)
}

pub proof fn mul_8_correct(a: u8, b: u8)
    ensures mul_8_twin(a, b) as nat == gf_mul(a as nat, b as nat, 8)
{
    assert(pow2(8) == 0x100) by (compute);
    assert(pow2(5) == 0x20) by (compute);
    assert(pow2(7) == 0x80) by (compute);
    assert(pow2(12) == 0x1000) by (compute);
    assert(pow2(3) == 8) by (compute);

    // Lane 0 of PMULL over broadcast inputs is the scalar clmul.
    assert(vmull_p8_m(vdup_m8(a, 8), vdup_m8(b, 8))[0] == clmul8_lane(a, b));

    clmul8_bridge(a, b);

    let prod = clmul8_lane(a, b);
    let prn = clmul(a as nat, b as nat);

    u16_split8(prod);

    let l = lo8(prod);
    let h = hi8(prod);

    assert(prn == xor(l as nat, pow2(8) * (h as nat)));

    fold_step(l as nat, h as nat, 8);

    // clmul(h, 0x1b) has degree < 12: the carry is 4 bits.
    assert(vmull_p8_m(vdup_m8(h, 8), vdup_m8(0x1b, 8))[0] == clmul8_lane(h, 0x1b));

    clmul8_bridge(h, 0x1b);
    clmul_bound(h as nat, 0x1b, 8, 5);

    let h_red = clmul8_lane(h, 0x1b);
    let hrn = clmul(h as nat, 0x1b);

    u16_split8(h_red);

    let folded = lo8(h_red);
    let carry = hi8(h_red);

    assert(hrn == xor(folded as nat, pow2(8) * (carry as nat)));

    xor_assoc(l as nat, folded as nat, pow2(8) * (carry as nat));
    fold_step(xor(l as nat, folded as nat), carry as nat, 8);

    // clmul(carry, 0x1b) has degree < 8: carry < 2^4 and
    // 0x1b < 2^5 keep the last product below 2^8, and its
    // low byte is the whole value.
    assert(vmull_p8_m(vdup_m8(carry, 8), vdup_m8(0x1b, 8))[0] == clmul8_lane(carry, 0x1b));

    clmul8_bridge(carry, 0x1b);

    assert((carry as nat) < pow2(4)) by {
        assert(pow2(4) == 0x10) by (compute);
        assert(h_red < 0x1000);
        assert(((h_red >> 8) as u8) < 0x10) by (bit_vector) requires h_red < 0x1000u16;
    }

    clmul_bound(carry as nat, 0x1b, 4, 5);

    let c_red = clmul8_lane(carry, 0x1b);
    let crn = clmul(carry as nat, 0x1b);

    assert((lo8(c_red)) as nat == crn) by {
        assert(pow2(8) == 0x100) by (compute);
        assert(c_red < 0x100);
        assert((c_red as u8) as u16 == c_red) by (bit_vector) requires c_red < 0x100u16;
    }

    xor8_reflect(l, folded);
    xor8_reflect(l ^ folded, lo8(c_red));
    xor_lt_pow2(l as nat, folded as nat, 8);
    xor_lt_pow2(xor(l as nat, folded as nat), crn, 8);
    deg_lt_conv(xor(xor(l as nat, folded as nat), crn), 8);
    pmod_below(xor(xor(l as nat, folded as nat), crn), 8);
}

// ============================================================
// mul_flat_64, block64.rs
// ============================================================

pub open spec fn mul_flat_64_twin(a: u64, b: u64) -> u64 {
    let rv = vdupq_n_p64_m(0x1b);

    let prod = vmull_p64_m(a, b);
    let h_red = vmull_high_p64_m(prod, rv);
    let c_red = vmull_high_p64_m(h_red, rv);

    lo64((prod ^ h_red) ^ c_red)
}

pub proof fn mul_flat_64_twin_is_lanes(a: u64, b: u64)
    ensures mul_flat_64_twin(a, b) == mul_flat_64_lanes(a, b)
{
    assert(hi64(vdupq_n_p64_m(0x1b)) == 0x1b) by (compute);

    let prod = vmull_p64_m(a, b);
    let h_red = vmull_p64_m(hi64(prod), 0x1b);
    let c_red = vmull_p64_m(hi64(h_red), 0x1b);

    vmull_p64_is_clmul64(a, b);
    vmull_p64_is_clmul64(hi64(prod), 0x1b);
    vmull_p64_is_clmul64(hi64(h_red), 0x1b);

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
// mul_flat_128, block128.rs:
// two-limb schoolbook, four product PMULLs, two-stage 0x87 fold
// ============================================================

pub open spec fn mul_flat_128_twin(a: u128, b: u128) -> u128 {
    let bs = vextq_m(b, b, 8);

    let d0 = vmull_p64_m(lo64(a), lo64(b));
    let d2 = vmull_high_p64_m(a, b);
    let x0 = vmull_p64_m(lo64(a), lo64(bs));
    let x1 = vmull_high_p64_m(a, bs);

    let mid = x0 ^ x1;

    let zero = 0u128;
    let lo = d0 ^ vextq_m(zero, mid, 8);
    let hi = d2 ^ vextq_m(mid, zero, 8);

    let rv = vdupq_n_p64_m(0x87);

    let p0 = vmull_p64_m(lo64(hi), lo64(rv));
    let p1 = vmull_high_p64_m(hi, rv);

    let fold = p0 ^ vextq_m(zero, p1, 8);

    let carry_mul = vmull_high_p64_m(p1, rv);

    (lo ^ fold) ^ carry_mul
}

proof fn vextq_8(a: u128, b: u128)
    ensures vextq_m(a, b, 8) == (a >> 64u128) | (b << 64u128)
{
    assert((8 * 8nat) as u128 == 64u128);
    assert((128 - 8 * 8nat) as u128 == 64u128);
}

pub proof fn mul_flat_128_twin_is_lanes(a: u128, b: u128)
    ensures mul_flat_128_twin(a, b) == mul_flat_128_lanes(a, b)
{
    assert(((0x87u64 as u128) | ((0x87u64 as u128) << 64u128)) as u64 == 0x87u64) by (bit_vector);
    assert((((0x87u64 as u128) | ((0x87u64 as u128) << 64u128)) >> 64u128) as u64 == 0x87u64)
        by (bit_vector);

    vextq_8(b, b);

    assert((((b >> 64u128) | (b << 64u128)) as u64) == ((b >> 64u128) as u64)) by (bit_vector);
    assert(((((b >> 64u128) | (b << 64u128)) >> 64u128) as u64) == (b as u64)) by (bit_vector);

    let d0 = vmull_p64_m(lo64(a), lo64(b));
    let d2 = vmull_p64_m(hi64(a), hi64(b));
    let mid = vmull_p64_m(lo64(a), hi64(b)) ^ vmull_p64_m(hi64(a), lo64(b));

    vmull_p64_is_clmul64(lo64(a), lo64(b));
    vmull_p64_is_clmul64(hi64(a), hi64(b));
    vmull_p64_is_clmul64(lo64(a), hi64(b));
    vmull_p64_is_clmul64(hi64(a), lo64(b));

    vextq_8(0u128, mid);
    vextq_8(mid, 0u128);

    assert((0u128 >> 64u128) | (mid << 64u128) == mid << 64u128) by (bit_vector);
    assert((mid >> 64u128) | (0u128 << 64u128) == mid >> 64u128) by (bit_vector);
    assert(((d2 ^ (mid >> 64u128)) as u64) == (d2 as u64) ^ ((mid >> 64u128) as u64)) by (bit_vector);
    assert((((d2 ^ (mid >> 64u128)) >> 64u128) as u64) == ((d2 >> 64u128) as u64)) by (bit_vector);

    let p0 = vmull_p64_m(lo64(d2) ^ hi64(mid), 0x87);
    let p1 = vmull_p64_m(hi64(d2), 0x87);

    vmull_p64_is_clmul64(lo64(d2) ^ hi64(mid), 0x87);
    vmull_p64_is_clmul64(hi64(d2), 0x87);
    vmull_p64_is_clmul64(hi64(p1), 0x87);

    vextq_8(0u128, p1);

    assert((0u128 >> 64u128) | (p1 << 64u128) == p1 << 64u128) by (bit_vector);
    assert((d0 ^ (mid << 64u128)) ^ (p0 ^ (p1 << 64u128)) == ((((d0 as u64) ^ (p0 as u64)) as u128)
        | (((((d0 >> 64u128) as u64) ^ (mid as u64)) ^ (((p0 >> 64u128) as u64) ^ (p1 as u64)))
        as u128) << 64u128)) by (bit_vector);
}

pub proof fn mul_flat_128_correct(a: u128, b: u128)
    ensures mul_flat_128_twin(a, b) as nat == gf_mul(a as nat, b as nat, 128)
{
    mul_flat_128_twin_is_lanes(a, b);
    mul_flat_128_lanes_correct(a, b);
}

} // verus!
