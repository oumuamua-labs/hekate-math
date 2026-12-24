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

//! Twins of the x86_64 multiplies of `cfg(avx512)` builds
//! (src/x86_64/mul.rs, `mod x86` in src/towers/): a byte and a 128-bit
//! lane proven equal to `gf_mul`, a lane pair to `mul_hardware_256_twin`.

use vstd::prelude::*;

use super::avx512_t::{
    vpblendd_ymm_m, vpblendmd_zmm_m, vpclmulqdq_ymm_m, vpclmulqdq_zmm_m, vpermq_ymm_m,
    vpermq_zmm_m, vpshufd_ymm_m, vpshufd_zmm_m, vpxor_ymm_m, vpxor_zmm_m,
};
use super::avx512_views::{
    vpblendd_ymm_halves, vpblendmd_zmm_halves, vpermq_ymm_lanes, vpermq_zmm_lanes,
};
use super::mul::{fold_86_is_lanes, pclmulqdq_sel};
use super::sse_t::{
    byte, gf2p8_reduce, gf2p8_tword, gf2p8mul_byte, gf2p8mulb_m, hi64, lo64, movd_r32_m,
    movd_xmm_m, pclmulqdq_m, pshufd_m, pxor_m, qwords,
};
use super::views::{byte_dword, gf2p8mulb_lanes, pshufd_swap};

use crate::bridge::gf_model::{gf_mul, gf_mul_comm};
use crate::bridge::{clmul64, xor128_reflect};
use crate::convert::mul_hardware_256_twin;
use crate::lanes::{
    mul_flat_8_lanes_correct, mul_flat_128_lanes, mul_flat_128_lanes_correct, shift_fold_8,
    shift_fold_8_is_lanes,
};

verus! {

// ============================================================
// GF2P8MULB reflection: the first loop of gf2p8mul_byte is
// clmul64 of the two bytes, the second the fold by 0x1b
// ============================================================

spec fn sel(a: u64, b: u64) -> u128 {
    if a & 1 == 1 { b as u128 } else { 0 }
}

spec fn clmul64_low8(a: u64, b: u64) -> u128 {
    let c = sel(a >> 7, b);
    let c = sel(a >> 6, b) ^ (c << 1);
    let c = sel(a >> 5, b) ^ (c << 1);
    let c = sel(a >> 4, b) ^ (c << 1);
    let c = sel(a >> 3, b) ^ (c << 1);
    let c = sel(a >> 2, b) ^ (c << 1);
    let c = sel(a >> 1, b) ^ (c << 1);

    sel(a, b) ^ (c << 1)
}

proof fn clmul64_peel(a: u64, b: u64)
    ensures clmul64(a, b) == sel(a, b) ^ (clmul64(a >> 1, b) << 1)
{
    assert(a % 2 == a & 1 && a / 2 == a >> 1) by (bit_vector);
    assert(0u128 ^ (0u128 << 1) == 0) by (bit_vector);
}

proof fn clmul64_byte_sel(a: u64, b: u64)
    requires a < 0x100
    ensures clmul64(a, b) == clmul64_low8(a, b)
{
    clmul64_peel(a, b);
    clmul64_peel(a >> 1, b);
    clmul64_peel(a >> 2, b);
    clmul64_peel(a >> 3, b);
    clmul64_peel(a >> 4, b);
    clmul64_peel(a >> 5, b);
    clmul64_peel(a >> 6, b);
    clmul64_peel(a >> 7, b);

    assert((a >> 1) >> 1 == a >> 2 && (a >> 2) >> 1 == a >> 3 && (a >> 3) >> 1 == a >> 4) by (bit_vector);
    assert((a >> 4) >> 1 == a >> 5 && (a >> 5) >> 1 == a >> 6 && (a >> 6) >> 1 == a >> 7) by (bit_vector);
    assert((a >> 7) >> 1 == 0) by (bit_vector)
        requires a < 0x100u64;

    let top = sel(a >> 7, b);

    assert(top ^ (0u128 << 1) == top) by (bit_vector);
}

pub proof fn gf2p8_tword_is_clmul64(x: u8, y: u8)
    ensures gf2p8_tword(x, y) as u128 == clmul64(y as u64, x as u64)
{
    assert(gf2p8_tword(x, y) as u128 == clmul64_low8(y as u64, x as u64)) by (bit_vector);

    clmul64_byte_sel(y as u64, x as u64);
}

proof fn gf2p8_reduce_is_fold(t: u16)
    requires t < 0x8000
    ensures gf2p8_reduce(t) as u8 == shift_fold_8((t & 0xFF) as u8, (t >> 8) as u8)
{
    assert(gf2p8_reduce(t) as u8 == shift_fold_8((t & 0xFF) as u8, (t >> 8) as u8)) by (bit_vector)
        requires t < 0x8000u16;
}

pub proof fn gf2p8mul_byte_correct(x: u8, y: u8)
    ensures gf2p8mul_byte(x, y) as nat == gf_mul(x as nat, y as nat, 8)
{
    let t = gf2p8_tword(x, y);

    gf2p8_tword_is_clmul64(x, y);

    assert(gf2p8_tword(x, y) < 0x8000) by (bit_vector);
    assert(((t as u128) as u64 & 0xFF) as u8 == (t & 0xFF) as u8
        && (((t as u128) as u64) >> 8) as u8 == (t >> 8) as u8) by (bit_vector);

    gf2p8_reduce_is_fold(t);
    shift_fold_8_is_lanes(y, x);
    mul_flat_8_lanes_correct(y, x);
    gf_mul_comm(y as nat, x as nat, 8);
}

// ============================================================
// mul_8 and mul_flat_packed_8, mod x86
// in block8.rs: one GF2P8MULB
// ============================================================

pub open spec fn mul_8_twin(a: u8, b: u8) -> u8 {
    let prod = gf2p8mulb_m(movd_xmm_m(a as u32), movd_xmm_m(b as u32));

    movd_r32_m(prod) as u8
}

pub proof fn mul_8_correct(a: u8, b: u8)
    ensures mul_8_twin(a, b) as nat == gf_mul(a as nat, b as nat, 8)
{
    let xa = movd_xmm_m(a as u32);
    let xb = movd_xmm_m(b as u32);
    let prod = gf2p8mulb_m(xa, xb);

    assert(((a as u32) as u128) as u8 == a && ((b as u32) as u128) as u8 == b) by (bit_vector);

    gf2p8mulb_lanes(xa, xb);
    byte_dword(prod);

    assert(byte(prod, 0) == gf2p8mul_byte(byte(xa, 0), byte(xb, 0)));

    gf2p8mul_byte_correct(a, b);
}

pub open spec fn mul_flat_packed_8_twin(a: u128, b: u128) -> u128 {
    gf2p8mulb_m(a, b)
}

pub proof fn mul_flat_packed_8_correct(a: u128, b: u128)
    ensures forall|i: int| 0 <= i < 16 ==> #[trigger] byte(mul_flat_packed_8_twin(a, b), i) as nat
        == gf_mul(byte(a, i) as nat, byte(b, i) as nat, 8)
{
    gf2p8mulb_lanes(a, b);

    assert forall|i: int| 0 <= i < 16 implies #[trigger] byte(mul_flat_packed_8_twin(a, b), i) as nat
        == gf_mul(byte(a, i) as nat, byte(b, i) as nat, 8) by {
        gf2p8mul_byte_correct(byte(a, i), byte(b, i));
    }
}

// ============================================================
// mul_flat_128x4, src/x86_64/mul.rs: per lane a
// two-limb schoolbook, four products, the fold
// by 0x86 through one quadword swap
// ============================================================

pub open spec fn mul_flat_128x4_twin(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    let k = [0x86u128, 0x86u128, 0x86u128, 0x86u128];

    let d0 = vpclmulqdq_zmm_m(a, b, 0x00);
    let d2 = vpclmulqdq_zmm_m(a, b, 0x11);
    let x0 = vpclmulqdq_zmm_m(a, b, 0x10);
    let x1 = vpclmulqdq_zmm_m(a, b, 0x01);

    let top = vpclmulqdq_zmm_m(d2, k, 0x01);
    let u = vpxor_zmm_m(vpxor_zmm_m(x0, x1), top);

    let v = vpxor_zmm_m(d2, vpshufd_zmm_m(u, 0x4e));
    let low = vpclmulqdq_zmm_m(v, k, 0x00);

    vpxor_zmm_m(vpxor_zmm_m(d0, v), low)
}

pub open spec fn mul_lane_twin(a: u128, b: u128) -> u128 {
    let k = 0x86u128;

    let d0 = pclmulqdq_m(a, b, 0x00);
    let d2 = pclmulqdq_m(a, b, 0x11);
    let x0 = pclmulqdq_m(a, b, 0x10);
    let x1 = pclmulqdq_m(a, b, 0x01);

    let top = pclmulqdq_m(d2, k, 0x01);
    let u = pxor_m(pxor_m(x0, x1), top);

    let v = pxor_m(d2, pshufd_m(u, 0x4e));
    let low = pclmulqdq_m(v, k, 0x00);

    pxor_m(pxor_m(d0, v), low)
}

pub proof fn mul_lane_twin_is_lanes(a: u128, b: u128)
    ensures mul_lane_twin(a, b) == mul_flat_128_lanes(a, b)
{
    let k = 0x86u128;

    assert(0x86u128 as u64 == 0x86u64) by (bit_vector);

    pclmulqdq_sel(a, b);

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

pub proof fn mul_lane_twin_correct(a: u128, b: u128)
    ensures mul_lane_twin(a, b) as nat == gf_mul(a as nat, b as nat, 128)
{
    mul_lane_twin_is_lanes(a, b);
    mul_flat_128_lanes_correct(a, b);
}

pub proof fn mul_flat_128x4_lanes(a: [u128; 4], b: [u128; 4])
    ensures forall|l: int| 0 <= l < 4 ==> #[trigger] mul_flat_128x4_twin(a, b)[l]
        == mul_lane_twin(a[l], b[l])
{
}

pub proof fn mul_flat_128x4_correct(a: [u128; 4], b: [u128; 4])
    ensures forall|l: int| 0 <= l < 4 ==> #[trigger] mul_flat_128x4_twin(a, b)[l] as nat
        == gf_mul(a[l] as nat, b[l] as nat, 128)
{
    mul_flat_128x4_lanes(a, b);

    assert forall|l: int| 0 <= l < 4 implies #[trigger] mul_flat_128x4_twin(a, b)[l] as nat
        == gf_mul(a[l] as nat, b[l] as nat, 128) by {
        mul_lane_twin_correct(a[l], b[l]);
    }
}

// ============================================================
// mul_flat_128x2, src/x86_64/mul.rs: the same steps on ymm
// ============================================================

pub open spec fn mul_flat_128x2_twin(a: [u128; 2], b: [u128; 2]) -> [u128; 2] {
    let k = [0x86u128, 0x86u128];

    let d0 = vpclmulqdq_ymm_m(a, b, 0x00);
    let d2 = vpclmulqdq_ymm_m(a, b, 0x11);
    let x0 = vpclmulqdq_ymm_m(a, b, 0x10);
    let x1 = vpclmulqdq_ymm_m(a, b, 0x01);

    let top = vpclmulqdq_ymm_m(d2, k, 0x01);
    let u = vpxor_ymm_m(vpxor_ymm_m(x0, x1), top);

    let v = vpxor_ymm_m(d2, vpshufd_ymm_m(u, 0x4e));
    let low = vpclmulqdq_ymm_m(v, k, 0x00);

    vpxor_ymm_m(vpxor_ymm_m(d0, v), low)
}

pub proof fn mul_flat_128x2_lanes(a: [u128; 2], b: [u128; 2])
    ensures forall|l: int| 0 <= l < 2 ==> #[trigger] mul_flat_128x2_twin(a, b)[l]
        == mul_lane_twin(a[l], b[l])
{
}

pub proof fn mul_flat_128x2_correct(a: [u128; 2], b: [u128; 2])
    ensures forall|l: int| 0 <= l < 2 ==> #[trigger] mul_flat_128x2_twin(a, b)[l] as nat
        == gf_mul(a[l] as nat, b[l] as nat, 128)
{
    mul_flat_128x2_lanes(a, b);

    assert forall|l: int| 0 <= l < 2 implies #[trigger] mul_flat_128x2_twin(a, b)[l] as nat
        == gf_mul(a[l] as nat, b[l] as nat, 128) by {
        mul_lane_twin_correct(a[l], b[l]);
    }
}

// ============================================================
// The pair product of block256.rs on one element, its four
// flat-128 multiplies as lane multiplies
// ============================================================

pub open spec fn mul_pair_twin(
    a_lo: u128, a_hi: u128, b_lo: u128, b_hi: u128, tau: u128,
) -> (u128, u128) {
    let v1 = mul_lane_twin(a_hi, b_hi);
    let v0 = mul_lane_twin(a_lo, b_lo);

    let v1_tau = mul_lane_twin(v1, tau);
    let v_sum = mul_lane_twin(pxor_m(a_hi, a_lo), pxor_m(b_hi, b_lo));

    (pxor_m(v0, v1_tau), pxor_m(v0, v_sum))
}

pub proof fn mul_pair_twin_correct(a_lo: u128, a_hi: u128, b_lo: u128, b_hi: u128, tau: u128)
    ensures ({
        let p = mul_pair_twin(a_lo, a_hi, b_lo, b_hi, tau);
        let r = mul_hardware_256_twin(
            a_lo as nat, a_hi as nat, b_lo as nat, b_hi as nat, tau as nat,
        );

        p.0 as nat == r.0 && p.1 as nat == r.1
    })
{
    let v1 = mul_lane_twin(a_hi, b_hi);
    let v0 = mul_lane_twin(a_lo, b_lo);

    let a_sum = a_hi ^ a_lo;
    let b_sum = b_hi ^ b_lo;

    mul_lane_twin_correct(a_hi, b_hi);
    mul_lane_twin_correct(a_lo, b_lo);
    mul_lane_twin_correct(v1, tau);
    mul_lane_twin_correct(a_sum, b_sum);

    assert(a_hi ^ a_lo == a_lo ^ a_hi) by (bit_vector);
    assert(b_hi ^ b_lo == b_lo ^ b_hi) by (bit_vector);

    xor128_reflect(a_lo, a_hi);
    xor128_reflect(b_lo, b_hi);

    xor128_reflect(v0, mul_lane_twin(v1, tau));
    xor128_reflect(v0, mul_lane_twin(a_sum, b_sum));
}

// ============================================================
// mul_flat_256 and mul_flat_packed_256, mod x86 in block256.rs:
// the operands lane-swapped, [v1, v0] in one lane multiply,
// [v1 τ, v_sum] in the second
// ============================================================

pub open spec fn mul_flat_256_twin(a: [u128; 2], b: [u128; 2], tau_flat: u128) -> [u128; 2] {
    let tau = [tau_flat, 0u128];

    let a_sw = vpermq_ymm_m(a, 0x4e);
    let b_sw = vpermq_ymm_m(b, 0x4e);

    let v1_v0 = mul_flat_128x2_twin(a_sw, b_sw);
    let v0_v0 = vpermq_ymm_m(v1_v0, 0xee);

    let v1_asum = vpblendd_ymm_m(v1_v0, vpxor_ymm_m(a, a_sw), 0xf0);
    let tau_bsum = vpblendd_ymm_m(tau, vpxor_ymm_m(b, b_sw), 0xf0);

    let v1tau_vsum = mul_flat_128x2_twin(v1_asum, tau_bsum);

    vpxor_ymm_m(v0_v0, v1tau_vsum)
}

pub open spec fn mul_flat_packed_256_twin(
    a: [u128; 4], b: [u128; 4], tau_flat: u128,
) -> [u128; 4] {
    let tau = [tau_flat, 0u128, tau_flat, 0u128];

    let a_sw = vpermq_zmm_m(a, 0x4e);
    let b_sw = vpermq_zmm_m(b, 0x4e);

    let v1_v0 = mul_flat_128x4_twin(a_sw, b_sw);
    let v0_v0 = vpermq_zmm_m(v1_v0, 0xee);

    let v1_asum = vpblendmd_zmm_m(0xf0f0, v1_v0, vpxor_zmm_m(a, a_sw));
    let tau_bsum = vpblendmd_zmm_m(0xf0f0, tau, vpxor_zmm_m(b, b_sw));

    let v1tau_vsum = mul_flat_128x4_twin(v1_asum, tau_bsum);

    vpxor_zmm_m(v0_v0, v1tau_vsum)
}

pub proof fn mul_flat_256_twin_is_pair(a: [u128; 2], b: [u128; 2], tau_flat: u128)
    ensures ({
        let t = mul_flat_256_twin(a, b, tau_flat);
        let p = mul_pair_twin(a[0], a[1], b[0], b[1], tau_flat);

        t[0] == p.0 && t[1] == p.1
    })
{
    hide(mul_flat_128x2_twin);
    hide(mul_lane_twin);

    let tau = [tau_flat, 0u128];

    let a_sw = vpermq_ymm_m(a, 0x4e);
    let b_sw = vpermq_ymm_m(b, 0x4e);

    vpermq_ymm_lanes(a);
    vpermq_ymm_lanes(b);

    let v1_v0 = mul_flat_128x2_twin(a_sw, b_sw);

    mul_flat_128x2_lanes(a_sw, b_sw);
    vpermq_ymm_lanes(v1_v0);

    let a_sums = vpxor_ymm_m(a, a_sw);
    let b_sums = vpxor_ymm_m(b, b_sw);

    vpblendd_ymm_halves(v1_v0, a_sums);
    vpblendd_ymm_halves(tau, b_sums);

    mul_flat_128x2_lanes(vpblendd_ymm_m(v1_v0, a_sums, 0xf0), vpblendd_ymm_m(tau, b_sums, 0xf0));
}

pub proof fn mul_flat_packed_256_twin_is_pair(a: [u128; 4], b: [u128; 4], tau_flat: u128)
    ensures ({
        let t = mul_flat_packed_256_twin(a, b, tau_flat);
        let p0 = mul_pair_twin(a[0], a[1], b[0], b[1], tau_flat);
        let p1 = mul_pair_twin(a[2], a[3], b[2], b[3], tau_flat);

        t[0] == p0.0 && t[1] == p0.1 && t[2] == p1.0 && t[3] == p1.1
    })
{
    hide(mul_flat_128x4_twin);
    hide(mul_lane_twin);

    let tau = [tau_flat, 0u128, tau_flat, 0u128];

    let a_sw = vpermq_zmm_m(a, 0x4e);
    let b_sw = vpermq_zmm_m(b, 0x4e);

    vpermq_zmm_lanes(a);
    vpermq_zmm_lanes(b);

    let v1_v0 = mul_flat_128x4_twin(a_sw, b_sw);

    mul_flat_128x4_lanes(a_sw, b_sw);
    vpermq_zmm_lanes(v1_v0);

    let a_sums = vpxor_zmm_m(a, a_sw);
    let b_sums = vpxor_zmm_m(b, b_sw);

    vpblendmd_zmm_halves(v1_v0, a_sums);
    vpblendmd_zmm_halves(tau, b_sums);

    mul_flat_128x4_lanes(
        vpblendmd_zmm_m(0xf0f0, v1_v0, a_sums),
        vpblendmd_zmm_m(0xf0f0, tau, b_sums),
    );
}

pub proof fn mul_flat_256_correct(a: [u128; 2], b: [u128; 2], tau_flat: u128)
    ensures ({
        let t = mul_flat_256_twin(a, b, tau_flat);
        let r = mul_hardware_256_twin(
            a[0] as nat, a[1] as nat, b[0] as nat, b[1] as nat, tau_flat as nat,
        );

        t[0] as nat == r.0 && t[1] as nat == r.1
    })
{
    mul_flat_256_twin_is_pair(a, b, tau_flat);
    mul_pair_twin_correct(a[0], a[1], b[0], b[1], tau_flat);
}

pub proof fn mul_flat_packed_256_correct(a: [u128; 4], b: [u128; 4], tau_flat: u128)
    ensures ({
        let t = mul_flat_packed_256_twin(a, b, tau_flat);
        let r0 = mul_hardware_256_twin(
            a[0] as nat, a[1] as nat, b[0] as nat, b[1] as nat, tau_flat as nat,
        );
        let r1 = mul_hardware_256_twin(
            a[2] as nat, a[3] as nat, b[2] as nat, b[3] as nat, tau_flat as nat,
        );

        t[0] as nat == r0.0 && t[1] as nat == r0.1 && t[2] as nat == r1.0 && t[3] as nat == r1.1
    })
{
    mul_flat_packed_256_twin_is_pair(a, b, tau_flat);
    mul_pair_twin_correct(a[0], a[1], b[0], b[1], tau_flat);
    mul_pair_twin_correct(a[2], a[3], b[2], b[3], tau_flat);
}

}
