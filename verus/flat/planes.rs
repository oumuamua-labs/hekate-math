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

//! Nibble planes of the batch promotes, with no instruction model.
//! Plane `p` is the `NIBBLE_PROMOTE` table of nibble position `p`:
//! entry `[j][v]` is byte `j` of the lift of nibble value `v` there.
//! Byte `j` of a lifted value is proven equal to the XOR of one entry
//! per plane, and a promote twin on any target fetches those entries.

use vstd::prelude::*;

use crate::bridge::gf_model::{bit_comb, bit_comb_additive, pow2, xor, xor_split};
use crate::bridge::{xor8_reflect, xor16_reflect, xor32_reflect, xor64_reflect};

verus! {

// ============================================================
// Byte j of a value, and of the XOR of two
// ============================================================

pub open spec fn byte_at(x: nat, j: int) -> nat {
    (x / pow2((8 * j) as nat)) % 256
}

proof fn byte_at_xor(a: nat, b: nat, j: int)
    requires 0 <= j
    ensures byte_at(xor(a, b), j) == xor(byte_at(a, j), byte_at(b, j))
{
    let m = (8 * j) as nat;

    xor_split(m, a, b);
    xor_split(8, a / pow2(m), b / pow2(m));

    assert(pow2(8) == 256) by (compute);
}

proof fn pair_byte(t0: u8, t1: u8, a: nat, b: nat, j: int)
    requires
        0 <= j,
        t0 as nat == byte_at(a, j),
        t1 as nat == byte_at(b, j),
    ensures (t0 ^ t1) as nat == byte_at(xor(a, b), j)
{
    xor8_reflect(t0, t1);
    byte_at_xor(a, b, j);
}

// ============================================================
// Nibble tables: NIBBLE_PROMOTE_{N}_{p}_TO_128[j][v] is byte
// j of the lift of nibble v at position p (build/main.rs).
// ============================================================

pub open spec fn nibble_tables(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, n: nat, planes: int) -> bool {
    &&& tbl.len() == planes
    &&& forall|p: int, j: int| 0 <= p < planes && 0 <= j < 16 ==> (#[trigger] tbl[p][j]).len() == 16
    &&& forall|p: int, j: int, v: int|
        0 <= p < planes && 0 <= j < 16 && 0 <= v < 16 ==> (#[trigger] tbl[p][j][v]) as nat == byte_at(
            bit_comb((v as nat) * pow2((4 * p) as nat), basis, n),
            j,
        )
}

proof fn table_byte(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    n: nat,
    planes: int,
    p: int,
    j: int,
    v: u8,
)
    requires
        nibble_tables(tbl, basis, n, planes),
        0 <= p < planes,
        0 <= j < 16,
        v < 16,
    ensures tbl[p][j][v as int] as nat == byte_at(
        bit_comb((v as nat) * pow2((4 * p) as nat), basis, n),
        j,
    )
{
}

// ============================================================
// Byte j of the lift of a Block8 value: two table bytes
// ============================================================

pub open spec fn plane_byte_8(tbl: Seq<Seq<Seq<u8>>>, v: u8, j: int) -> u8 {
    tbl[0][j][(v & 0x0F) as int] ^ tbl[1][j][(v >> 4) as int]
}

pub proof fn plane_byte_8_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, v: u8, j: int)
    requires
        nibble_tables(tbl, basis, 8, 2),
        0 <= j < 16,
    ensures plane_byte_8(tbl, v, j) as nat == byte_at(bit_comb(v as nat, basis, 8), j)
{
    let lo = v & 0x0F;
    let hi = v >> 4;
    let hi_sh = (v >> 4) << 4;

    assert(lo < 16 && hi < 16 && (lo ^ hi_sh) == v && hi_sh == 16 * hi) by (bit_vector)
        requires
            lo == v & 0x0F,
            hi == v >> 4,
            hi_sh == (v >> 4) << 4,
    ;

    let t0 = tbl[0][j][lo as int];
    let t1 = tbl[1][j][hi as int];

    let p0 = pow2((4 * 0) as nat);
    let p1 = pow2((4 * 1) as nat);

    assert(pow2((4 * 0) as nat) == 1 && pow2((4 * 1) as nat) == 16) by (compute);
    assert((lo as nat) * p0 == lo as nat && (hi as nat) * p1 == (hi as nat) * 16)
        by (nonlinear_arith)
        requires p0 == 1, p1 == 16;

    let a = bit_comb(lo as nat, basis, 8);
    let b = bit_comb((hi as nat) * 16, basis, 8);

    table_byte(tbl, basis, 8, 2, 0, j, lo);
    table_byte(tbl, basis, 8, 2, 1, j, hi);

    pair_byte(t0, t1, a, b, j);
    bit_comb_additive(lo as nat, (hi as nat) * 16, basis, 8);
    xor8_reflect(lo, hi_sh);
}

// ============================================================
// Byte j of the lift of a Block16 value: four table bytes
// ============================================================

pub open spec fn plane_byte_16(tbl: Seq<Seq<Seq<u8>>>, v: u16, j: int) -> u8 {
    let b0 = v as u8;
    let b1 = (v >> 8) as u8;

    (tbl[0][j][(b0 & 0x0F) as int] ^ tbl[1][j][(b0 >> 4) as int])
        ^ (tbl[2][j][(b1 & 0x0F) as int] ^ tbl[3][j][(b1 >> 4) as int])
}

pub proof fn plane_byte_16_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, v: u16, j: int)
    requires
        nibble_tables(tbl, basis, 16, 4),
        0 <= j < 16,
    ensures plane_byte_16(tbl, v, j) as nat == byte_at(bit_comb(v as nat, basis, 16), j)
{
    let b0 = v as u8;
    let b1 = (v >> 8) as u8;

    let n0 = b0 & 0x0F;
    let n1 = b0 >> 4;
    let n2 = b1 & 0x0F;
    let n3 = b1 >> 4;

    let m0 = n0 as u16;
    let m1 = (n1 as u16) << 4;
    let m2 = (n2 as u16) << 8;
    let m3 = (n3 as u16) << 12;

    assert(n0 < 16 && n1 < 16 && n2 < 16 && n3 < 16 && m1 == 16 * (n1 as u16) && m2 == 256 * (n2
        as u16) && m3 == 4096 * (n3 as u16) && v == (m0 ^ m1) ^ (m2 ^ m3)) by (bit_vector)
        requires
            b0 == v as u8,
            b1 == (v >> 8) as u8,
            n0 == b0 & 0x0F,
            n1 == b0 >> 4,
            n2 == b1 & 0x0F,
            n3 == b1 >> 4,
            m0 == n0 as u16,
            m1 == (n1 as u16) << 4,
            m2 == (n2 as u16) << 8,
            m3 == (n3 as u16) << 12,
    ;

    let t0 = tbl[0][j][n0 as int];
    let t1 = tbl[1][j][n1 as int];
    let t2 = tbl[2][j][n2 as int];
    let t3 = tbl[3][j][n3 as int];

    let p0 = pow2((4 * 0) as nat);
    let p1 = pow2((4 * 1) as nat);
    let p2 = pow2((4 * 2) as nat);
    let p3 = pow2((4 * 3) as nat);

    assert(pow2((4 * 0) as nat) == 1 && pow2((4 * 1) as nat) == 16 && pow2((4 * 2) as nat) == 256
        && pow2((4 * 3) as nat) == 4096) by (compute);

    let x0 = (n0 as nat) * p0;
    let x1 = (n1 as nat) * p1;
    let x2 = (n2 as nat) * p2;
    let x3 = (n3 as nat) * p3;

    assert(x0 == m0 as nat && x1 == m1 as nat && x2 == m2 as nat && x3 == m3 as nat)
        by (nonlinear_arith)
        requires
            p0 == 1,
            p1 == 16,
            p2 == 256,
            p3 == 4096,
            x0 == (n0 as nat) * p0,
            x1 == (n1 as nat) * p1,
            x2 == (n2 as nat) * p2,
            x3 == (n3 as nat) * p3,
            m0 as nat == n0 as nat,
            m1 as nat == 16 * (n1 as nat),
            m2 as nat == 256 * (n2 as nat),
            m3 as nat == 4096 * (n3 as nat),
    ;

    let a0 = bit_comb(x0, basis, 16);
    let a1 = bit_comb(x1, basis, 16);
    let a2 = bit_comb(x2, basis, 16);
    let a3 = bit_comb(x3, basis, 16);

    table_byte(tbl, basis, 16, 4, 0, j, n0);
    table_byte(tbl, basis, 16, 4, 1, j, n1);
    table_byte(tbl, basis, 16, 4, 2, j, n2);
    table_byte(tbl, basis, 16, 4, 3, j, n3);

    pair_byte(t0, t1, a0, a1, j);
    pair_byte(t2, t3, a2, a3, j);
    pair_byte(t0 ^ t1, t2 ^ t3, xor(a0, a1), xor(a2, a3), j);

    bit_comb_additive(x0, x1, basis, 16);
    bit_comb_additive(x2, x3, basis, 16);
    bit_comb_additive(xor(x0, x1), xor(x2, x3), basis, 16);

    xor16_reflect(m0, m1);
    xor16_reflect(m2, m3);
    xor16_reflect(m0 ^ m1, m2 ^ m3);
}

// ============================================================
// Byte j of the lift of a Block32 value: eight table bytes
// ============================================================

pub open spec fn plane_byte_32(tbl: Seq<Seq<Seq<u8>>>, v: u32, j: int) -> u8 {
    let b0 = (v >> 0u32) as u8;
    let b1 = (v >> 8u32) as u8;
    let b2 = (v >> 16u32) as u8;
    let b3 = (v >> 24u32) as u8;

    ((tbl[0][j][(b0 & 0x0F) as int] ^ tbl[1][j][(b0 >> 4) as int])
        ^ (tbl[2][j][(b1 & 0x0F) as int] ^ tbl[3][j][(b1 >> 4) as int]))
        ^ ((tbl[4][j][(b2 & 0x0F) as int] ^ tbl[5][j][(b2 >> 4) as int])
            ^ (tbl[6][j][(b3 & 0x0F) as int] ^ tbl[7][j][(b3 >> 4) as int]))
}

pub proof fn plane_byte_32_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, v: u32, j: int)
    requires
        nibble_tables(tbl, basis, 32, 8),
        0 <= j < 16,
    ensures plane_byte_32(tbl, v, j) as nat == byte_at(bit_comb(v as nat, basis, 32), j)
{
    let b0 = (v >> 0u32) as u8;
    let b1 = (v >> 8u32) as u8;
    let b2 = (v >> 16u32) as u8;
    let b3 = (v >> 24u32) as u8;

    let n0 = b0 & 0x0F;
    let n1 = b0 >> 4;
    let n2 = b1 & 0x0F;
    let n3 = b1 >> 4;
    let n4 = b2 & 0x0F;
    let n5 = b2 >> 4;
    let n6 = b3 & 0x0F;
    let n7 = b3 >> 4;

    let m0 = n0 as u32;
    let m1 = (n1 as u32) << 4;
    let m2 = (n2 as u32) << 8;
    let m3 = (n3 as u32) << 12;
    let m4 = (n4 as u32) << 16;
    let m5 = (n5 as u32) << 20;
    let m6 = (n6 as u32) << 24;
    let m7 = (n7 as u32) << 28;

    assert(n0 < 16 && n1 < 16 && n2 < 16 && n3 < 16 && n4 < 16 && n5 < 16 && n6 < 16 && n7 < 16
        && m1 == 16 * (n1 as u32) && m2 == 256 * (n2 as u32) && m3 == 4096 * (n3 as u32) && m4
        == 65536 * (n4 as u32) && m5 == 1048576 * (n5 as u32) && m6 == 16777216 * (n6 as u32) && m7
        == 268435456 * (n7 as u32) && v == ((m0 ^ m1) ^ (m2 ^ m3)) ^ ((m4 ^ m5) ^ (m6 ^ m7)))
        by (bit_vector)
        requires
            b0 == (v >> 0u32) as u8,
            b1 == (v >> 8u32) as u8,
            b2 == (v >> 16u32) as u8,
            b3 == (v >> 24u32) as u8,
            n0 == b0 & 0x0F,
            n1 == b0 >> 4,
            n2 == b1 & 0x0F,
            n3 == b1 >> 4,
            n4 == b2 & 0x0F,
            n5 == b2 >> 4,
            n6 == b3 & 0x0F,
            n7 == b3 >> 4,
            m0 == n0 as u32,
            m1 == (n1 as u32) << 4,
            m2 == (n2 as u32) << 8,
            m3 == (n3 as u32) << 12,
            m4 == (n4 as u32) << 16,
            m5 == (n5 as u32) << 20,
            m6 == (n6 as u32) << 24,
            m7 == (n7 as u32) << 28,
    ;

    let t0 = tbl[0][j][n0 as int];
    let t1 = tbl[1][j][n1 as int];
    let t2 = tbl[2][j][n2 as int];
    let t3 = tbl[3][j][n3 as int];
    let t4 = tbl[4][j][n4 as int];
    let t5 = tbl[5][j][n5 as int];
    let t6 = tbl[6][j][n6 as int];
    let t7 = tbl[7][j][n7 as int];

    let p0 = pow2((4 * 0) as nat);
    let p1 = pow2((4 * 1) as nat);
    let p2 = pow2((4 * 2) as nat);
    let p3 = pow2((4 * 3) as nat);
    let p4 = pow2((4 * 4) as nat);
    let p5 = pow2((4 * 5) as nat);
    let p6 = pow2((4 * 6) as nat);
    let p7 = pow2((4 * 7) as nat);

    assert(pow2((4 * 0) as nat) == 1 && pow2((4 * 1) as nat) == 16 && pow2((4 * 2) as nat) == 256
        && pow2((4 * 3) as nat) == 4096 && pow2((4 * 4) as nat) == 65536 && pow2((4 * 5) as nat)
        == 1048576 && pow2((4 * 6) as nat) == 16777216 && pow2((4 * 7) as nat) == 268435456)
        by (compute);

    let x0 = (n0 as nat) * p0;
    let x1 = (n1 as nat) * p1;
    let x2 = (n2 as nat) * p2;
    let x3 = (n3 as nat) * p3;
    let x4 = (n4 as nat) * p4;
    let x5 = (n5 as nat) * p5;
    let x6 = (n6 as nat) * p6;
    let x7 = (n7 as nat) * p7;

    assert(x0 == m0 as nat && x1 == m1 as nat && x2 == m2 as nat && x3 == m3 as nat && x4 == m4
        as nat && x5 == m5 as nat && x6 == m6 as nat && x7 == m7 as nat) by (nonlinear_arith)
        requires
            p0 == 1,
            p1 == 16,
            p2 == 256,
            p3 == 4096,
            p4 == 65536,
            p5 == 1048576,
            p6 == 16777216,
            p7 == 268435456,
            x0 == (n0 as nat) * p0,
            x1 == (n1 as nat) * p1,
            x2 == (n2 as nat) * p2,
            x3 == (n3 as nat) * p3,
            x4 == (n4 as nat) * p4,
            x5 == (n5 as nat) * p5,
            x6 == (n6 as nat) * p6,
            x7 == (n7 as nat) * p7,
            m0 as nat == n0 as nat,
            m1 as nat == 16 * (n1 as nat),
            m2 as nat == 256 * (n2 as nat),
            m3 as nat == 4096 * (n3 as nat),
            m4 as nat == 65536 * (n4 as nat),
            m5 as nat == 1048576 * (n5 as nat),
            m6 as nat == 16777216 * (n6 as nat),
            m7 as nat == 268435456 * (n7 as nat),
    ;

    let a0 = bit_comb(x0, basis, 32);
    let a1 = bit_comb(x1, basis, 32);
    let a2 = bit_comb(x2, basis, 32);
    let a3 = bit_comb(x3, basis, 32);
    let a4 = bit_comb(x4, basis, 32);
    let a5 = bit_comb(x5, basis, 32);
    let a6 = bit_comb(x6, basis, 32);
    let a7 = bit_comb(x7, basis, 32);

    table_byte(tbl, basis, 32, 8, 0, j, n0);
    table_byte(tbl, basis, 32, 8, 1, j, n1);
    table_byte(tbl, basis, 32, 8, 2, j, n2);
    table_byte(tbl, basis, 32, 8, 3, j, n3);
    table_byte(tbl, basis, 32, 8, 4, j, n4);
    table_byte(tbl, basis, 32, 8, 5, j, n5);
    table_byte(tbl, basis, 32, 8, 6, j, n6);
    table_byte(tbl, basis, 32, 8, 7, j, n7);

    pair_byte(t0, t1, a0, a1, j);
    pair_byte(t2, t3, a2, a3, j);
    pair_byte(t4, t5, a4, a5, j);
    pair_byte(t6, t7, a6, a7, j);
    pair_byte(t0 ^ t1, t2 ^ t3, xor(a0, a1), xor(a2, a3), j);
    pair_byte(t4 ^ t5, t6 ^ t7, xor(a4, a5), xor(a6, a7), j);
    pair_byte(
        (t0 ^ t1) ^ (t2 ^ t3),
        (t4 ^ t5) ^ (t6 ^ t7),
        xor(xor(a0, a1), xor(a2, a3)),
        xor(xor(a4, a5), xor(a6, a7)),
        j,
    );

    bit_comb_additive(x0, x1, basis, 32);
    bit_comb_additive(x2, x3, basis, 32);
    bit_comb_additive(x4, x5, basis, 32);
    bit_comb_additive(x6, x7, basis, 32);
    bit_comb_additive(xor(x0, x1), xor(x2, x3), basis, 32);
    bit_comb_additive(xor(x4, x5), xor(x6, x7), basis, 32);
    bit_comb_additive(xor(xor(x0, x1), xor(x2, x3)), xor(xor(x4, x5), xor(x6, x7)), basis, 32);

    xor32_reflect(m0, m1);
    xor32_reflect(m2, m3);
    xor32_reflect(m4, m5);
    xor32_reflect(m6, m7);
    xor32_reflect(m0 ^ m1, m2 ^ m3);
    xor32_reflect(m4 ^ m5, m6 ^ m7);
    xor32_reflect((m0 ^ m1) ^ (m2 ^ m3), (m4 ^ m5) ^ (m6 ^ m7));
}

// ============================================================
// Byte j of the lift of a Block64 value: sixteen table bytes
// ============================================================

pub open spec fn plane_byte_64(tbl: Seq<Seq<Seq<u8>>>, v: u64, j: int) -> u8 {
    let b0 = (v >> 0u64) as u8;
    let b1 = (v >> 8u64) as u8;
    let b2 = (v >> 16u64) as u8;
    let b3 = (v >> 24u64) as u8;
    let b4 = (v >> 32u64) as u8;
    let b5 = (v >> 40u64) as u8;
    let b6 = (v >> 48u64) as u8;
    let b7 = (v >> 56u64) as u8;

    (((tbl[0][j][(b0 & 0x0F) as int] ^ tbl[1][j][(b0 >> 4) as int])
        ^ (tbl[2][j][(b1 & 0x0F) as int] ^ tbl[3][j][(b1 >> 4) as int]))
        ^ ((tbl[4][j][(b2 & 0x0F) as int] ^ tbl[5][j][(b2 >> 4) as int])
            ^ (tbl[6][j][(b3 & 0x0F) as int] ^ tbl[7][j][(b3 >> 4) as int])))
        ^ (((tbl[8][j][(b4 & 0x0F) as int] ^ tbl[9][j][(b4 >> 4) as int])
            ^ (tbl[10][j][(b5 & 0x0F) as int] ^ tbl[11][j][(b5 >> 4) as int]))
            ^ ((tbl[12][j][(b6 & 0x0F) as int] ^ tbl[13][j][(b6 >> 4) as int])
                ^ (tbl[14][j][(b7 & 0x0F) as int] ^ tbl[15][j][(b7 >> 4) as int])))
}

pub proof fn plane_byte_64_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, v: u64, j: int)
    requires
        nibble_tables(tbl, basis, 64, 16),
        0 <= j < 16,
    ensures plane_byte_64(tbl, v, j) as nat == byte_at(bit_comb(v as nat, basis, 64), j)
{
    let b0 = (v >> 0u64) as u8;
    let b1 = (v >> 8u64) as u8;
    let b2 = (v >> 16u64) as u8;
    let b3 = (v >> 24u64) as u8;
    let b4 = (v >> 32u64) as u8;
    let b5 = (v >> 40u64) as u8;
    let b6 = (v >> 48u64) as u8;
    let b7 = (v >> 56u64) as u8;

    let n0 = b0 & 0x0F;
    let n1 = b0 >> 4;
    let n2 = b1 & 0x0F;
    let n3 = b1 >> 4;
    let n4 = b2 & 0x0F;
    let n5 = b2 >> 4;
    let n6 = b3 & 0x0F;
    let n7 = b3 >> 4;
    let n8 = b4 & 0x0F;
    let n9 = b4 >> 4;
    let n10 = b5 & 0x0F;
    let n11 = b5 >> 4;
    let n12 = b6 & 0x0F;
    let n13 = b6 >> 4;
    let n14 = b7 & 0x0F;
    let n15 = b7 >> 4;

    let m0 = n0 as u64;
    let m1 = (n1 as u64) << 4;
    let m2 = (n2 as u64) << 8;
    let m3 = (n3 as u64) << 12;
    let m4 = (n4 as u64) << 16;
    let m5 = (n5 as u64) << 20;
    let m6 = (n6 as u64) << 24;
    let m7 = (n7 as u64) << 28;
    let m8 = (n8 as u64) << 32;
    let m9 = (n9 as u64) << 36;
    let m10 = (n10 as u64) << 40;
    let m11 = (n11 as u64) << 44;
    let m12 = (n12 as u64) << 48;
    let m13 = (n13 as u64) << 52;
    let m14 = (n14 as u64) << 56;
    let m15 = (n15 as u64) << 60;

    assert(n0 < 16 && n1 < 16 && n2 < 16 && n3 < 16 && n4 < 16 && n5 < 16 && n6 < 16 && n7 < 16 && n8
        < 16 && n9 < 16 && n10 < 16 && n11 < 16 && n12 < 16 && n13 < 16 && n14 < 16 && n15 < 16 && m1
        == 0x10 * (n1 as u64) && m2 == 0x100 * (n2 as u64) && m3 == 0x1000 * (n3 as u64) && m4
        == 0x10000 * (n4 as u64) && m5 == 0x100000 * (n5 as u64) && m6 == 0x1000000 * (n6 as u64)
        && m7 == 0x10000000 * (n7 as u64) && m8 == 0x100000000 * (n8 as u64) && m9
        == 0x1000000000 * (n9 as u64) && m10 == 0x10000000000 * (n10 as u64) && m11
        == 0x100000000000 * (n11 as u64) && m12 == 0x1000000000000 * (n12 as u64) && m13
        == 0x10000000000000 * (n13 as u64) && m14 == 0x100000000000000 * (n14 as u64) && m15
        == 0x1000000000000000 * (n15 as u64) && v == (((m0 ^ m1) ^ (m2 ^ m3)) ^ ((m4 ^ m5) ^ (m6
        ^ m7))) ^ (((m8 ^ m9) ^ (m10 ^ m11)) ^ ((m12 ^ m13) ^ (m14 ^ m15)))) by (bit_vector)
        requires
            b0 == (v >> 0u64) as u8,
            b1 == (v >> 8u64) as u8,
            b2 == (v >> 16u64) as u8,
            b3 == (v >> 24u64) as u8,
            b4 == (v >> 32u64) as u8,
            b5 == (v >> 40u64) as u8,
            b6 == (v >> 48u64) as u8,
            b7 == (v >> 56u64) as u8,
            n0 == b0 & 0x0F,
            n1 == b0 >> 4,
            n2 == b1 & 0x0F,
            n3 == b1 >> 4,
            n4 == b2 & 0x0F,
            n5 == b2 >> 4,
            n6 == b3 & 0x0F,
            n7 == b3 >> 4,
            n8 == b4 & 0x0F,
            n9 == b4 >> 4,
            n10 == b5 & 0x0F,
            n11 == b5 >> 4,
            n12 == b6 & 0x0F,
            n13 == b6 >> 4,
            n14 == b7 & 0x0F,
            n15 == b7 >> 4,
            m0 == n0 as u64,
            m1 == (n1 as u64) << 4,
            m2 == (n2 as u64) << 8,
            m3 == (n3 as u64) << 12,
            m4 == (n4 as u64) << 16,
            m5 == (n5 as u64) << 20,
            m6 == (n6 as u64) << 24,
            m7 == (n7 as u64) << 28,
            m8 == (n8 as u64) << 32,
            m9 == (n9 as u64) << 36,
            m10 == (n10 as u64) << 40,
            m11 == (n11 as u64) << 44,
            m12 == (n12 as u64) << 48,
            m13 == (n13 as u64) << 52,
            m14 == (n14 as u64) << 56,
            m15 == (n15 as u64) << 60,
    ;

    assert(pow2((4 * 0) as nat) == 0x1 && pow2((4 * 1) as nat) == 0x10 && pow2((4 * 2) as nat)
        == 0x100 && pow2((4 * 3) as nat) == 0x1000 && pow2((4 * 4) as nat) == 0x10000 && pow2((4
        * 5) as nat) == 0x100000 && pow2((4 * 6) as nat) == 0x1000000 && pow2((4 * 7) as nat)
        == 0x10000000 && pow2((4 * 8) as nat) == 0x100000000 && pow2((4 * 9) as nat)
        == 0x1000000000 && pow2((4 * 10) as nat) == 0x10000000000 && pow2((4 * 11) as nat)
        == 0x100000000000 && pow2((4 * 12) as nat) == 0x1000000000000 && pow2((4 * 13) as nat)
        == 0x10000000000000 && pow2((4 * 14) as nat) == 0x100000000000000 && pow2((4 * 15) as nat)
        == 0x1000000000000000) by (compute);

    let x0 = (n0 as nat) * pow2((4 * 0) as nat);
    let x1 = (n1 as nat) * pow2((4 * 1) as nat);
    let x2 = (n2 as nat) * pow2((4 * 2) as nat);
    let x3 = (n3 as nat) * pow2((4 * 3) as nat);
    let x4 = (n4 as nat) * pow2((4 * 4) as nat);
    let x5 = (n5 as nat) * pow2((4 * 5) as nat);
    let x6 = (n6 as nat) * pow2((4 * 6) as nat);
    let x7 = (n7 as nat) * pow2((4 * 7) as nat);
    let x8 = (n8 as nat) * pow2((4 * 8) as nat);
    let x9 = (n9 as nat) * pow2((4 * 9) as nat);
    let x10 = (n10 as nat) * pow2((4 * 10) as nat);
    let x11 = (n11 as nat) * pow2((4 * 11) as nat);
    let x12 = (n12 as nat) * pow2((4 * 12) as nat);
    let x13 = (n13 as nat) * pow2((4 * 13) as nat);
    let x14 = (n14 as nat) * pow2((4 * 14) as nat);
    let x15 = (n15 as nat) * pow2((4 * 15) as nat);

    assert(x0 == m0 as nat && x1 == m1 as nat && x2 == m2 as nat && x3 == m3 as nat && x4 == m4
        as nat && x5 == m5 as nat && x6 == m6 as nat && x7 == m7 as nat && x8 == m8 as nat && x9
        == m9 as nat && x10 == m10 as nat && x11 == m11 as nat && x12 == m12 as nat && x13 == m13
        as nat && x14 == m14 as nat && x15 == m15 as nat) by (nonlinear_arith)
        requires
            pow2((4 * 0) as nat) == 0x1,
            pow2((4 * 1) as nat) == 0x10,
            pow2((4 * 2) as nat) == 0x100,
            pow2((4 * 3) as nat) == 0x1000,
            pow2((4 * 4) as nat) == 0x10000,
            pow2((4 * 5) as nat) == 0x100000,
            pow2((4 * 6) as nat) == 0x1000000,
            pow2((4 * 7) as nat) == 0x10000000,
            pow2((4 * 8) as nat) == 0x100000000,
            pow2((4 * 9) as nat) == 0x1000000000,
            pow2((4 * 10) as nat) == 0x10000000000,
            pow2((4 * 11) as nat) == 0x100000000000,
            pow2((4 * 12) as nat) == 0x1000000000000,
            pow2((4 * 13) as nat) == 0x10000000000000,
            pow2((4 * 14) as nat) == 0x100000000000000,
            pow2((4 * 15) as nat) == 0x1000000000000000,
            x0 == (n0 as nat) * pow2((4 * 0) as nat),
            x1 == (n1 as nat) * pow2((4 * 1) as nat),
            x2 == (n2 as nat) * pow2((4 * 2) as nat),
            x3 == (n3 as nat) * pow2((4 * 3) as nat),
            x4 == (n4 as nat) * pow2((4 * 4) as nat),
            x5 == (n5 as nat) * pow2((4 * 5) as nat),
            x6 == (n6 as nat) * pow2((4 * 6) as nat),
            x7 == (n7 as nat) * pow2((4 * 7) as nat),
            x8 == (n8 as nat) * pow2((4 * 8) as nat),
            x9 == (n9 as nat) * pow2((4 * 9) as nat),
            x10 == (n10 as nat) * pow2((4 * 10) as nat),
            x11 == (n11 as nat) * pow2((4 * 11) as nat),
            x12 == (n12 as nat) * pow2((4 * 12) as nat),
            x13 == (n13 as nat) * pow2((4 * 13) as nat),
            x14 == (n14 as nat) * pow2((4 * 14) as nat),
            x15 == (n15 as nat) * pow2((4 * 15) as nat),
            m0 as nat == n0 as nat,
            m1 as nat == 0x10 * (n1 as nat),
            m2 as nat == 0x100 * (n2 as nat),
            m3 as nat == 0x1000 * (n3 as nat),
            m4 as nat == 0x10000 * (n4 as nat),
            m5 as nat == 0x100000 * (n5 as nat),
            m6 as nat == 0x1000000 * (n6 as nat),
            m7 as nat == 0x10000000 * (n7 as nat),
            m8 as nat == 0x100000000 * (n8 as nat),
            m9 as nat == 0x1000000000 * (n9 as nat),
            m10 as nat == 0x10000000000 * (n10 as nat),
            m11 as nat == 0x100000000000 * (n11 as nat),
            m12 as nat == 0x1000000000000 * (n12 as nat),
            m13 as nat == 0x10000000000000 * (n13 as nat),
            m14 as nat == 0x100000000000000 * (n14 as nat),
            m15 as nat == 0x1000000000000000 * (n15 as nat),
    ;

    let a0 = bit_comb(x0, basis, 64);
    let a1 = bit_comb(x1, basis, 64);
    let a2 = bit_comb(x2, basis, 64);
    let a3 = bit_comb(x3, basis, 64);
    let a4 = bit_comb(x4, basis, 64);
    let a5 = bit_comb(x5, basis, 64);
    let a6 = bit_comb(x6, basis, 64);
    let a7 = bit_comb(x7, basis, 64);
    let a8 = bit_comb(x8, basis, 64);
    let a9 = bit_comb(x9, basis, 64);
    let a10 = bit_comb(x10, basis, 64);
    let a11 = bit_comb(x11, basis, 64);
    let a12 = bit_comb(x12, basis, 64);
    let a13 = bit_comb(x13, basis, 64);
    let a14 = bit_comb(x14, basis, 64);
    let a15 = bit_comb(x15, basis, 64);

    let t0 = tbl[0][j][n0 as int];
    let t1 = tbl[1][j][n1 as int];
    let t2 = tbl[2][j][n2 as int];
    let t3 = tbl[3][j][n3 as int];
    let t4 = tbl[4][j][n4 as int];
    let t5 = tbl[5][j][n5 as int];
    let t6 = tbl[6][j][n6 as int];
    let t7 = tbl[7][j][n7 as int];
    let t8 = tbl[8][j][n8 as int];
    let t9 = tbl[9][j][n9 as int];
    let t10 = tbl[10][j][n10 as int];
    let t11 = tbl[11][j][n11 as int];
    let t12 = tbl[12][j][n12 as int];
    let t13 = tbl[13][j][n13 as int];
    let t14 = tbl[14][j][n14 as int];
    let t15 = tbl[15][j][n15 as int];

    table_byte(tbl, basis, 64, 16, 0, j, n0);
    table_byte(tbl, basis, 64, 16, 1, j, n1);
    table_byte(tbl, basis, 64, 16, 2, j, n2);
    table_byte(tbl, basis, 64, 16, 3, j, n3);
    table_byte(tbl, basis, 64, 16, 4, j, n4);
    table_byte(tbl, basis, 64, 16, 5, j, n5);
    table_byte(tbl, basis, 64, 16, 6, j, n6);
    table_byte(tbl, basis, 64, 16, 7, j, n7);
    table_byte(tbl, basis, 64, 16, 8, j, n8);
    table_byte(tbl, basis, 64, 16, 9, j, n9);
    table_byte(tbl, basis, 64, 16, 10, j, n10);
    table_byte(tbl, basis, 64, 16, 11, j, n11);
    table_byte(tbl, basis, 64, 16, 12, j, n12);
    table_byte(tbl, basis, 64, 16, 13, j, n13);
    table_byte(tbl, basis, 64, 16, 14, j, n14);
    table_byte(tbl, basis, 64, 16, 15, j, n15);

    pair_byte(t0, t1, a0, a1, j);
    pair_byte(t2, t3, a2, a3, j);
    pair_byte(t4, t5, a4, a5, j);
    pair_byte(t6, t7, a6, a7, j);
    pair_byte(t8, t9, a8, a9, j);
    pair_byte(t10, t11, a10, a11, j);
    pair_byte(t12, t13, a12, a13, j);
    pair_byte(t14, t15, a14, a15, j);
    pair_byte(t0 ^ t1, t2 ^ t3, xor(a0, a1), xor(a2, a3), j);
    pair_byte(t4 ^ t5, t6 ^ t7, xor(a4, a5), xor(a6, a7), j);
    pair_byte(t8 ^ t9, t10 ^ t11, xor(a8, a9), xor(a10, a11), j);
    pair_byte(t12 ^ t13, t14 ^ t15, xor(a12, a13), xor(a14, a15), j);
    pair_byte(
        (t0 ^ t1) ^ (t2 ^ t3),
        (t4 ^ t5) ^ (t6 ^ t7),
        xor(xor(a0, a1), xor(a2, a3)),
        xor(xor(a4, a5), xor(a6, a7)),
        j,
    );
    pair_byte(
        (t8 ^ t9) ^ (t10 ^ t11),
        (t12 ^ t13) ^ (t14 ^ t15),
        xor(xor(a8, a9), xor(a10, a11)),
        xor(xor(a12, a13), xor(a14, a15)),
        j,
    );
    pair_byte(
        ((t0 ^ t1) ^ (t2 ^ t3)) ^ ((t4 ^ t5) ^ (t6 ^ t7)),
        ((t8 ^ t9) ^ (t10 ^ t11)) ^ ((t12 ^ t13) ^ (t14 ^ t15)),
        xor(xor(xor(a0, a1), xor(a2, a3)), xor(xor(a4, a5), xor(a6, a7))),
        xor(xor(xor(a8, a9), xor(a10, a11)), xor(xor(a12, a13), xor(a14, a15))),
        j,
    );

    bit_comb_additive(x0, x1, basis, 64);
    bit_comb_additive(x2, x3, basis, 64);
    bit_comb_additive(x4, x5, basis, 64);
    bit_comb_additive(x6, x7, basis, 64);
    bit_comb_additive(x8, x9, basis, 64);
    bit_comb_additive(x10, x11, basis, 64);
    bit_comb_additive(x12, x13, basis, 64);
    bit_comb_additive(x14, x15, basis, 64);
    bit_comb_additive(xor(x0, x1), xor(x2, x3), basis, 64);
    bit_comb_additive(xor(x4, x5), xor(x6, x7), basis, 64);
    bit_comb_additive(xor(x8, x9), xor(x10, x11), basis, 64);
    bit_comb_additive(xor(x12, x13), xor(x14, x15), basis, 64);
    bit_comb_additive(xor(xor(x0, x1), xor(x2, x3)), xor(xor(x4, x5), xor(x6, x7)), basis, 64);
    bit_comb_additive(xor(xor(x8, x9), xor(x10, x11)), xor(xor(x12, x13), xor(x14, x15)), basis, 64);
    bit_comb_additive(
        xor(xor(xor(x0, x1), xor(x2, x3)), xor(xor(x4, x5), xor(x6, x7))),
        xor(xor(xor(x8, x9), xor(x10, x11)), xor(xor(x12, x13), xor(x14, x15))),
        basis,
        64,
    );

    xor64_reflect(m0, m1);
    xor64_reflect(m2, m3);
    xor64_reflect(m4, m5);
    xor64_reflect(m6, m7);
    xor64_reflect(m8, m9);
    xor64_reflect(m10, m11);
    xor64_reflect(m12, m13);
    xor64_reflect(m14, m15);
    xor64_reflect(m0 ^ m1, m2 ^ m3);
    xor64_reflect(m4 ^ m5, m6 ^ m7);
    xor64_reflect(m8 ^ m9, m10 ^ m11);
    xor64_reflect(m12 ^ m13, m14 ^ m15);
    xor64_reflect((m0 ^ m1) ^ (m2 ^ m3), (m4 ^ m5) ^ (m6 ^ m7));
    xor64_reflect((m8 ^ m9) ^ (m10 ^ m11), (m12 ^ m13) ^ (m14 ^ m15));
    xor64_reflect(
        ((m0 ^ m1) ^ (m2 ^ m3)) ^ ((m4 ^ m5) ^ (m6 ^ m7)),
        ((m8 ^ m9) ^ (m10 ^ m11)) ^ ((m12 ^ m13) ^ (m14 ^ m15)),
    );
}

}
