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

//! Ties machine words to the `gf_model` field: `clmul64` reflects
//! to `clmul`, the double-fold reduction of every scalar kernel is
//! one `pmod`-congruence lemma (`fold_step`), and limb-split Karatsuba
//! is proven once at the `clmul` level for any limb width.

use vstd::prelude::*;

#[path = "../gf_model.rs"]
pub mod gf_model;

use gf_model::{
    clmul, clmul_assoc, clmul_comm, clmul_distrib_l, clmul_distrib_r, clmul_one_r, clmul_pow2,
    clmul_zero_r, deg, deg_clmul, deg_lt_conv, deg_modulus, deg_upper, lo_plus_hipart_is_xor,
    modulus, pmod, pmod_additive, pmod_of_multiple, pow2, pow2_add, pow2_mono, pow2_pos, xor,
    xor_assoc, xor_comm, xor_lt_pow2, xor_mul_pow2, xor_rearrange4, xor_self, xor_zero,
};
use vstd::arithmetic::mul::{
    lemma_mul_is_associative, lemma_mul_is_commutative, lemma_mul_strict_inequality,
};
use vstd::bits::lemma_u64_shl_is_mul;

verus! {

// gf_model::pow2 agrees with vstd's
pub proof fn pow2_bridge(e: nat)
    ensures pow2(e) == vstd::arithmetic::power2::pow2(e)
    decreases e
{
    if e == 0 {
        vstd::arithmetic::power::lemma_pow0(2);
    } else {
        pow2_bridge((e - 1) as nat);
        vstd::arithmetic::power2::lemma_pow2_unfold(e);
    }
}

// ============================================================
// XOR reflection: gf_model::xor on uN values is native ^
// ============================================================

pub proof fn xor128_reflect(x: u128, y: u128)
    ensures xor(x as nat, y as nat) == (x ^ y) as nat
    decreases x as nat + y as nat
{
    if x == 0 && y == 0 {
        assert(xor(x as nat, y as nat) == 0) by {
            reveal_with_fuel(xor, 1);
        }
        assert(x ^ y == 0) by (bit_vector) requires x == 0 && y == 0;
    } else {
        xor128_reflect(x / 2, y / 2);

        let xl = (x % 2) ^ (y % 2);
        let xh = (x / 2) ^ (y / 2);

        assert((x as nat) / 2 == (x / 2) as nat);
        assert((y as nat) / 2 == (y / 2) as nat);
        assert(xor((x as nat) / 2, (y as nat) / 2) == xh as nat);

        assert(xor(x as nat, y as nat) == ((x as nat) % 2 + (y as nat) % 2) % 2 + 2
            * xor((x as nat) / 2, (y as nat) / 2)) by {
            reveal_with_fuel(xor, 1);
        }

        assert((x % 2) ^ (y % 2) == ((x % 2) + (y % 2)) % 2) by (bit_vector);
        assert(((x as nat) % 2 + (y as nat) % 2) % 2 == xl as nat);
        assert(x ^ y == ((x % 2) ^ (y % 2)) + 2 * ((x / 2) ^ (y / 2))) by (bit_vector);
        assert((x ^ y) as nat == xl as nat + 2 * (xh as nat));
        assert(xor(x as nat, y as nat) == xl as nat + 2 * (xh as nat));
    }
}

// The smaller widths embed into u128: zero-extension
// commutes with ^.
pub proof fn xor64_reflect(x: u64, y: u64)
    ensures xor(x as nat, y as nat) == (x ^ y) as nat
{
    xor128_reflect(x as u128, y as u128);

    assert((x as u128) ^ (y as u128) == (x ^ y) as u128) by (bit_vector);
}

pub proof fn xor32_reflect(x: u32, y: u32)
    ensures xor(x as nat, y as nat) == (x ^ y) as nat
{
    xor128_reflect(x as u128, y as u128);

    assert((x as u128) ^ (y as u128) == (x ^ y) as u128) by (bit_vector);
}

pub proof fn xor16_reflect(x: u16, y: u16)
    ensures xor(x as nat, y as nat) == (x ^ y) as nat
{
    xor128_reflect(x as u128, y as u128);

    assert((x as u128) ^ (y as u128) == (x ^ y) as u128) by (bit_vector);
}

pub proof fn xor8_reflect(x: u8, y: u8)
    ensures xor(x as nat, y as nat) == (x ^ y) as nat
{
    xor128_reflect(x as u128, y as u128);

    assert((x as u128) ^ (y as u128) == (x ^ y) as u128) by (bit_vector);
}

// ============================================================
// Carry-less reflection: clmul64 computes clmul
// ============================================================

pub open spec fn clmul64(a: u64, b: u64) -> u128
    decreases a
{
    if a == 0 {
        0
    } else {
        (if a % 2 == 1 { b as u128 } else { 0 }) ^ (clmul64(a / 2, b) << 1)
    }
}

pub proof fn clmul64_reflect(a: u64, b: u64)
    ensures
        clmul64(a, b) as nat == clmul(a as nat, b as nat),
        clmul64(a, b) < pow2(127),
    decreases a
{
    assert(pow2(127) == 0x8000_0000_0000_0000_0000_0000_0000_0000) by (compute);

    if a == 0 {
    } else {
        clmul64_reflect(a / 2, b);

        let t = clmul64(a / 2, b);

        // deg(clmul(a/2, b)) <= 62 + 63 < 126:
        // the shift up by one cannot truncate.
        if a / 2 == 0 || b == 0 {
            clmul_zero_r((a / 2) as nat);

            assert(clmul((a / 2) as nat, 0) == 0);
            assert((t as nat) < pow2(126)) by {
                pow2_mono(0, 126);

                if a / 2 == 0 {
                    assert(clmul(0, b as nat) == 0);
                }
            }
        } else {
            assert(pow2(63) == 0x8000_0000_0000_0000) by (compute);
            assert(pow2(64) == 0x1_0000_0000_0000_0000) by (compute);

            deg_lt_conv((a / 2) as nat, 63);
            deg_lt_conv(b as nat, 64);
            deg_clmul((a / 2) as nat, b as nat);
            deg_upper(clmul((a / 2) as nat, b as nat), 126);
        }

        assert(pow2(126) == 0x4000_0000_0000_0000_0000_0000_0000_0000) by (compute);
        assert((t << 1) as nat == 2 * (t as nat)) by (bit_vector)
            requires t < 0x4000_0000_0000_0000_0000_0000_0000_0000u128;

        clmul_shift_r_wrap((a / 2) as nat, b as nat);

        let sel: u128 = if a % 2 == 1 { b as u128 } else { 0 };

        assert(sel ^ (t << 1) < 0x8000_0000_0000_0000_0000_0000_0000_0000u128) by (bit_vector)
            requires
                sel <= 0xFFFF_FFFF_FFFF_FFFFu128,
                t < 0x4000_0000_0000_0000_0000_0000_0000_0000u128;

        xor128_reflect(sel, t << 1);

        assert((a as nat) / 2 == (a / 2) as nat);
        assert((a as nat) % 2 == (a % 2) as nat);
        assert(clmul(a as nat, b as nat)
            == xor(if a as nat % 2 == 1 { b as nat } else { 0 }, clmul((a / 2) as nat, 2 * (b as nat))));
    }
}

pub proof fn clmul64_xor_l(x: u64, y: u64, b: u64)
    ensures clmul64(x ^ y, b) == clmul64(x, b) ^ clmul64(y, b)
{
    clmul64_reflect(x ^ y, b);
    clmul64_reflect(x, b);
    clmul64_reflect(y, b);

    xor64_reflect(x, y);
    clmul_distrib_l(x as nat, y as nat, b as nat);
    xor128_reflect(clmul64(x, b), clmul64(y, b));
}

pub proof fn clmul64_xor_r(a: u64, x: u64, y: u64)
    ensures clmul64(a, x ^ y) == clmul64(a, x) ^ clmul64(a, y)
{
    clmul64_reflect(a, x ^ y);
    clmul64_reflect(a, x);
    clmul64_reflect(a, y);

    xor64_reflect(x, y);
    clmul_distrib_r(a as nat, x as nat, y as nat);
    xor128_reflect(clmul64(a, x), clmul64(a, y));
}

// clmul(a, 2b) == 2 clmul(a, b), re-exported shape.
proof fn clmul_shift_r_wrap(a: nat, b: nat)
    ensures clmul(a, 2 * b) == 2 * clmul(a, b)
{
    gf_model::clmul_shift_r(a, b);
}

// ============================================================
// The double-fold reduction, one congruence step: since
// x^k ≡ r (mod x^k + r), folding the high part through
// clmul(·, r) preserves the residue
// ============================================================

pub open spec fn r_poly(k: nat) -> nat {
    if k == 8 {
        0x1b
    } else if k == 16 {
        0x2b
    } else if k == 32 {
        0x8d
    } else if k == 64 {
        0x1b
    } else if k == 128 {
        0x87
    } else {
        0
    }
}

pub proof fn modulus_split(k: nat)
    requires k == 8 || k == 16 || k == 32 || k == 64 || k == 128,
    ensures
        modulus(k) == xor(pow2(k), r_poly(k)),
        modulus(k) == pow2(k) + r_poly(k),
{
    pow2_mono(8, k);

    assert(pow2(8) == 256) by (compute);

    lo_plus_hipart_is_xor(k, r_poly(k), 1);

    assert(pow2(k) * 1 == pow2(k));

    xor_comm(r_poly(k), pow2(k));
}

pub proof fn fold_step(l: nat, h: nat, k: nat)
    requires k == 8 || k == 16 || k == 32 || k == 64 || k == 128,
    ensures pmod(xor(l, pow2(k) * h), modulus(k))
        == pmod(xor(l, clmul(h, r_poly(k))), modulus(k))
{
    let m = modulus(k);
    let r = r_poly(k);
    let hp = pow2(k) * h;
    let cr = clmul(h, r);

    deg_modulus(k);
    modulus_split(k);

    // clmul(h, m) == xor(hp, cr)
    clmul_distrib_r(h, pow2(k), r);
    clmul_pow2(h, k);
    lemma_mul_is_commutative(h as int, pow2(k) as int);

    // hp == xor(clmul(h, m), cr)
    xor_assoc(hp, cr, cr);
    xor_self(cr);
    xor_zero(hp);

    // xor(l, hp) == xor(xor(l, cr), clmul(h, m))
    let chm = clmul(h, m);

    assert(xor(l, hp) == xor(l, xor(chm, cr)));

    xor_comm(chm, cr);
    xor_assoc(l, cr, chm);

    pmod_additive(xor(l, cr), chm, m);
    pmod_of_multiple(h, m);
    xor_zero(pmod(xor(l, cr), m));
}

// clmul of width-bounded operands is width-bounded:
// deg < da + db - 1.
pub proof fn clmul_bound(a: nat, b: nat, da: nat, db: nat)
    requires
        a < pow2(da),
        b < pow2(db),
        da >= 1,
        db >= 1,
    ensures clmul(a, b) < pow2((da + db - 1) as nat)
{
    gf_model::pow2_pos((da + db - 1) as nat);

    if a == 0 {
        assert(clmul(0, b) == 0);
    } else if b == 0 {
        clmul_zero_r(a);
    } else {
        gf_model::deg_lt_conv(a, da);
        gf_model::deg_lt_conv(b, db);
        deg_clmul(a, b);
        gf_model::deg_upper(clmul(a, b), (da + db - 1) as nat);
    }
}

pub proof fn clmul64_bound(a: u64, b: u64, da: nat, db: nat)
    requires
        (a as nat) < pow2(da),
        (b as nat) < pow2(db),
        da >= 1,
        db >= 1,
    ensures (clmul64(a, b) as nat) < pow2((da + db - 1) as nat)
{
    clmul64_reflect(a, b);
    clmul_bound(a as nat, b as nat, da, db);
}

// A reduced value is its own residue.
pub proof fn pmod_below(a: nat, k: nat)
    requires
        k == 8 || k == 16 || k == 32 || k == 64 || k == 128,
        deg(a) < k,
    ensures pmod(a, modulus(k)) == a
{
    deg_modulus(k);
}

pub proof fn double_fold(l: nat, h: nat, folded: nat, carry: nat, k: nat)
    requires
        k == 8 || k == 16 || k == 32,
        l < pow2(k),
        folded < pow2(k),
        clmul(h, r_poly(k)) == xor(folded, pow2(k) * carry),
        clmul(carry, r_poly(k)) < pow2(k),
    ensures
        pmod(xor(l, pow2(k) * h), modulus(k)) == xor(xor(l, folded), clmul(carry, r_poly(k))),
{
    let cr = clmul(carry, r_poly(k));

    fold_step(l, h, k);
    xor_assoc(l, folded, pow2(k) * carry);
    fold_step(xor(l, folded), carry, k);

    xor_lt_pow2(l, folded, k);
    xor_lt_pow2(xor(l, folded), cr, k);
    deg_lt_conv(xor(xor(l, folded), cr), k);
    pmod_below(xor(xor(l, folded), cr), k);
}

// ============================================================
// A fold constant 2^a ^ 2^b ^ 2^c ^ 1
// multiplies as four shifted copies.
// ============================================================

pub proof fn clmul_four_terms(h: nat, r: nat, a: nat, b: nat, c: nat)
    requires r == xor(xor(pow2(a), pow2(b)), xor(pow2(c), 1))
    ensures clmul(h, r) == xor(xor(h * pow2(a), h * pow2(b)), xor(h * pow2(c), h))
{
    clmul_distrib_r(h, xor(pow2(a), pow2(b)), xor(pow2(c), 1));
    clmul_distrib_r(h, pow2(a), pow2(b));
    clmul_distrib_r(h, pow2(c), 1);
    clmul_pow2(h, a);
    clmul_pow2(h, b);
    clmul_pow2(h, c);
    clmul_one_r(h);
}

pub proof fn clmul64_8d(h: u64)
    requires h < 0x1_0000_0000
    ensures clmul64(h, 0x8d) == (((h << 7) ^ (h << 3)) ^ ((h << 2) ^ h)) as u128
{
    assert(pow2(7) == 128 && pow2(3) == 8 && pow2(2) == 4) by (compute);
    assert(0x8d == xor(xor(128nat, 8nat), xor(4nat, 1nat))) by (compute);

    clmul64_reflect(h, 0x8d);
    clmul_four_terms(h as nat, 0x8d, 7, 3, 2);

    assert((h << 7) == h * 128 && (h << 3) == h * 8 && (h << 2) == h * 4) by (bit_vector)
        requires h < 0x1_0000_0000u64;

    xor64_reflect(h << 7, h << 3);
    xor64_reflect(h << 2, h);
    xor64_reflect((h << 7) ^ (h << 3), (h << 2) ^ h);
}

pub proof fn clmul64_2b(h: u64)
    requires h < 0x1_0000_0000
    ensures clmul64(h, 0x2b) == (((h << 5) ^ (h << 3)) ^ ((h << 1) ^ h)) as u128
{
    assert(pow2(5) == 32 && pow2(3) == 8 && pow2(1) == 2) by (compute);
    assert(0x2b == xor(xor(32nat, 8nat), xor(2nat, 1nat))) by (compute);

    clmul64_reflect(h, 0x2b);
    clmul_four_terms(h as nat, 0x2b, 5, 3, 1);

    assert((h << 5) == h * 32 && (h << 3) == h * 8 && (h << 1) == h * 2) by (bit_vector)
        requires h < 0x1_0000_0000u64;

    xor64_reflect(h << 5, h << 3);
    xor64_reflect(h << 1, h);
    xor64_reflect((h << 5) ^ (h << 3), (h << 1) ^ h);
}

pub proof fn clmul64_1b(h: u64)
    requires h < 0x1_0000_0000
    ensures clmul64(h, 0x1b) == (((h << 4) ^ (h << 3)) ^ ((h << 1) ^ h)) as u128
{
    assert(pow2(4) == 16 && pow2(3) == 8 && pow2(1) == 2) by (compute);
    assert(0x1b == xor(xor(16nat, 8nat), xor(2nat, 1nat))) by (compute);

    clmul64_reflect(h, 0x1b);
    clmul_four_terms(h as nat, 0x1b, 4, 3, 1);

    assert((h << 4) == h * 16 && (h << 3) == h * 8 && (h << 1) == h * 2) by (bit_vector)
        requires h < 0x1_0000_0000u64;

    xor64_reflect(h << 4, h << 3);
    xor64_reflect(h << 1, h);
    xor64_reflect((h << 4) ^ (h << 3), (h << 1) ^ h);
}

// ============================================================
// Limb-split Karatsuba at the clmul level, any limb width
// ============================================================

// clmul(x·2^m, y) == clmul(x, y)·2^m.
pub proof fn clmul_shift_limb(x: nat, y: nat, m: nat)
    ensures clmul(x * pow2(m), y) == clmul(x, y) * pow2(m)
{
    clmul_pow2(x, m);
    clmul_assoc(x, pow2(m), y);
    clmul_comm(pow2(m), y);
    clmul_assoc(x, y, pow2(m));
    clmul_pow2(clmul(x, y), m);
}

pub proof fn clmul_shift_limb_r(x: nat, y: nat, m: nat)
    ensures clmul(x, y * pow2(m)) == clmul(x, y) * pow2(m)
{
    clmul_comm(x, y * pow2(m));
    clmul_shift_limb(y, x, m);
    clmul_comm(y, x);
}

// The 2×2 limb product with the d1 ^ d0 ^ d2 mid-term:
// cross terms survive, the diagonal cancels in char 2.
pub proof fn schoolbook_clmul(a0: nat, a1: nat, b0: nat, b1: nat, m: nat)
    ensures ({
        let p = pow2(m);
        let d0 = clmul(a0, b0);
        let d2 = clmul(a1, b1);
        let mid = xor(clmul(a0, b1), clmul(a1, b0));

        clmul(xor(a0, a1 * p), xor(b0, b1 * p))
            == xor(d0, xor(mid * p, d2 * p * p))
    })
{
    let p = pow2(m);
    let d0 = clmul(a0, b0);
    let d2 = clmul(a1, b1);
    let c01 = clmul(a0, b1);
    let c10 = clmul(a1, b0);
    let mid = xor(c01, c10);
    let bb = xor(b0, b1 * p);

    // Full expansion of the packed product.
    clmul_distrib_l(a0, a1 * p, bb);
    clmul_distrib_r(a0, b0, b1 * p);
    clmul_distrib_r(a1 * p, b0, b1 * p);
    clmul_shift_limb_r(a0, b1, m);
    clmul_shift_limb(a1, b0, m);
    clmul_shift_limb(a1, b1 * p, m);
    clmul_shift_limb_r(a1, b1, m);

    assert(clmul(a1 * p, b1 * p) == d2 * p * p) by {
        lemma_mul_is_associative(d2 as int, p as int, p as int);
    }

    assert(clmul(xor(a0, a1 * p), bb)
        == xor(xor(d0, c01 * p), xor(c10 * p, d2 * p * p)));

    // mid·p splits back into the two cross terms
    xor_mul_pow2(m, c01, c10);
    lemma_mul_is_commutative(p as int, c01 as int);
    lemma_mul_is_commutative(p as int, c10 as int);
    lemma_mul_is_commutative(p as int, mid as int);

    // Regroup xor(xor(d0, c01·p), xor(c10·p, d2·p²))
    // as xor(d0, xor(mid·p, d2·p²)).
    xor_assoc(d0, c01 * p, xor(c10 * p, d2 * p * p));
    xor_assoc(c01 * p, c10 * p, d2 * p * p);
}

pub proof fn karatsuba_clmul(a0: nat, a1: nat, b0: nat, b1: nat, m: nat)
    ensures ({
        let p = pow2(m);
        let d0 = clmul(a0, b0);
        let d2 = clmul(a1, b1);
        let d1 = clmul(xor(a0, a1), xor(b0, b1));
        let mid = xor(d1, xor(d0, d2));

        clmul(xor(a0, a1 * p), xor(b0, b1 * p))
            == xor(d0, xor(mid * p, d2 * p * p))
    })
{
    let d0 = clmul(a0, b0);
    let d2 = clmul(a1, b1);
    let d1 = clmul(xor(a0, a1), xor(b0, b1));
    let c01 = clmul(a0, b1);
    let c10 = clmul(a1, b0);

    schoolbook_clmul(a0, a1, b0, b1, m);

    // mid == xor(c01, c10): the d0/d2 diagonal cancels.
    clmul_distrib_l(a0, a1, xor(b0, b1));
    clmul_distrib_r(a0, b0, b1);
    clmul_distrib_r(a1, b0, b1);

    assert(d1 == xor(xor(d0, c01), xor(c10, d2)));

    let mid = xor(d1, xor(d0, d2));
    let dd = xor(d0, d2);
    let cc = xor(c01, c10);

    assert(mid == cc) by {
        // Regroup d1's four terms into (d0 ^ d2) ^ (c01 ^ c10),
        // then the dd pair cancels against mid's dd.
        xor_comm(c10, d2);
        xor_rearrange4(d0, c01, d2, c10);

        assert(d1 == xor(dd, cc));

        xor_comm(dd, cc);
        xor_assoc(cc, dd, dd);
        xor_self(dd);
        xor_zero(cc);
    }
}

// ============================================================
// Lanes inside a quadword: operands at bits s
// and t put their product at bit s + t.
// ============================================================

proof fn clmul64_shl(x: u64, y: u64, xs: u64, yt: u64, s: nat, t: nat)
    requires
        xs as nat == (x as nat) * pow2(s),
        yt as nat == (y as nat) * pow2(t),
    ensures clmul64(xs, yt) as nat == (clmul64(x, y) as nat) * pow2(s + t)
{
    let p = clmul(x as nat, y as nat);

    clmul64_reflect(xs, yt);
    clmul64_reflect(x, y);

    clmul_shift_limb(x as nat, (y as nat) * pow2(t), s);
    clmul_shift_limb_r(x as nat, y as nat, t);

    pow2_add(s, t);
    lemma_mul_is_associative(p as int, pow2(t) as int, pow2(s) as int);
    lemma_mul_is_commutative(pow2(t) as int, pow2(s) as int);
}

proof fn shl128_is_mul(p: u128, k: u128)
    requires
        k < 128,
        (p as nat) * pow2(k as nat) < pow2(128),
    ensures (p << k) as nat == (p as nat) * pow2(k as nat)
    decreases k
{
    assert(pow2(128) == 0x1_0000_0000_0000_0000_0000_0000_0000_0000) by (compute);

    if k == 0 {
        assert(pow2(0) == 1) by (compute);
        assert(p << 0u128 == p) by (bit_vector);
    } else {
        let j = (k - 1) as u128;
        let q = p << j;

        assert(pow2(1) == 2) by (compute);
        pow2_add(j as nat, 1);
        lemma_mul_is_associative(p as int, pow2(j as nat) as int, 2);

        shl128_is_mul(p, j);

        assert(p << k == q << 1u128) by (bit_vector)
            requires
                q == p << j,
                k == j + 1,
                k < 128u128;
        assert((q << 1u128) == 2 * q) by (bit_vector)
            requires q < 0x8000_0000_0000_0000_0000_0000_0000_0000u128;
    }
}

pub proof fn clmul64_lanes(x: u64, y: u64, s: u64, t: u64, d: nat)
    requires
        (x as nat) < pow2(d),
        (y as nat) < pow2(d),
        d >= 1,
        s + d <= 64,
        t + d <= 64,
    ensures
        clmul64(x << s, y << t) == clmul64(x, y) << ((s + t) as u128),
        (clmul64(x, y) as nat) < pow2((2 * d - 1) as nat),
{
    let p = clmul64(x, y);
    let w = (2 * d - 1) as nat;

    assert(pow2(64) == 0x1_0000_0000_0000_0000) by (compute);

    pow2_pos(s as nat);
    pow2_pos(t as nat);
    pow2_add(d, s as nat);
    pow2_add(d, t as nat);
    pow2_mono(d + s as nat, 64);
    pow2_mono(d + t as nat, 64);
    lemma_mul_strict_inequality(x as int, pow2(d) as int, pow2(s as nat) as int);
    lemma_mul_strict_inequality(y as int, pow2(d) as int, pow2(t as nat) as int);

    pow2_bridge(s as nat);
    pow2_bridge(t as nat);
    lemma_u64_shl_is_mul(x, s);
    lemma_u64_shl_is_mul(y, t);

    clmul64_shl(x, y, x << s, y << t, s as nat, t as nat);
    clmul64_bound(x, y, d, d);

    pow2_pos((s + t) as nat);
    pow2_add(w, (s + t) as nat);
    pow2_mono(w + (s + t) as nat, 128);
    lemma_mul_strict_inequality(p as int, pow2(w) as int, pow2((s + t) as nat) as int);

    shl128_is_mul(p, (s + t) as u128);
}

// ============================================================
// Packing reflections: the LE u128 lane view as nat
// ============================================================

pub open spec fn lo64(x: u128) -> u64 {
    x as u64
}

pub open spec fn hi64(x: u128) -> u64 {
    (x >> 64) as u64
}

pub proof fn u128_split(x: u128)
    ensures
        x as nat == xor(lo64(x) as nat, pow2(64) * (hi64(x) as nat)),
        (lo64(x) as nat) < pow2(64),
{
    assert(pow2(64) == 0x1_0000_0000_0000_0000) by (compute);
    assert(x == (x as u64) as u128 + 0x1_0000_0000_0000_0000u128 * (((x >> 64) as u64) as u128))
        by (bit_vector);

    lo_plus_hipart_is_xor(64, (x as u64) as nat, ((x >> 64) as u64) as nat);
}

// The u128 lane-0 read is total below 2^64.
pub proof fn lo64_total(x: u128)
    requires x < 0x1_0000_0000_0000_0000,
    ensures lo64(x) as nat == x as nat
{
    assert((x as u64) as u128 == x) by (bit_vector)
        requires x < 0x1_0000_0000_0000_0000u128;
}

pub proof fn u128_pack(lo: u64, hi: u64)
    ensures ((lo as u128) | ((hi as u128) << 64)) as nat == xor(lo as nat, pow2(64) * (hi as nat))
{
    assert(pow2(64) == 0x1_0000_0000_0000_0000) by (compute);
    assert((lo as u128) | ((hi as u128) << 64)
        == (lo as u128) + 0x1_0000_0000_0000_0000u128 * (hi as u128)) by (bit_vector);

    lo_plus_hipart_is_xor(64, lo as nat, hi as nat);
}

} // verus!
