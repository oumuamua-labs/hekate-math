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

//! Twins of the x86_64 batch promotes `promote_batch_{8,16,32,64}_to_128`
//! (block128.rs) and of the unpack transpose they end in
//! (`src/x86_64/transpose.rs`), over the instruction model.

use vstd::prelude::*;

use super::sse_t::{
    byte, bytes, dword, hi64, lo64, pand_m, pshufb_lane, pshufb_m, psrlw_m, punpckhbw_m,
    punpckhdq_m, punpckhqdq_m, punpckhwd_m, punpcklbw_m, punpckldq_m, punpcklqdq_m, punpcklwd_m,
    pxor_m, word,
};
use super::views::{
    byte_bytes, byte_dword, byte_qwords, byte_word, byte_xor, bytes_ext, high_nibbles, low_nibbles,
    pshufb_lanes, pshufb_picks, punpckhbw_bytes, punpckhdq_bytes, punpckhqdq_bytes,
    punpckhwd_bytes, punpcklbw_bytes, punpckldq_bytes, punpcklqdq_bytes, punpcklwd_bytes,
};

use crate::bridge::gf_model::bit_comb;
use crate::convert::u128_shr_div;
use crate::planes::{
    byte_at, nibble_tables, plane_byte_8, plane_byte_8_correct, plane_byte_16,
    plane_byte_16_correct, plane_byte_32, plane_byte_32_correct, plane_byte_64,
    plane_byte_64_correct,
};

verus! {

// ============================================================
// Byte j of a register as byte j of its value
// ============================================================

proof fn reg_byte(x: u128, j: int)
    requires 0 <= j < 16
    ensures byte(x, j) as nat == byte_at(x as nat, j)
{
    let s = (8 * j) as u128;
    let y = x >> s;

    u128_shr_div(x, s);

    assert(x >> 0u128 == x) by (bit_vector);
    assert(byte(x, j) == y as u8);
    assert((y as u8) as u128 == y % 256) by (bit_vector);
}

proof fn reg_value(r: u128, x: u128)
    requires forall|j: int| 0 <= j < 16 ==> (#[trigger] byte(r, j)) as nat == byte_at(x as nat, j)
    ensures r == x
{
    assert forall|j: int| 0 <= j < 16 implies #[trigger] byte(r, j) == byte(x, j) by {
        reg_byte(x, j);
    }

    bytes_ext(r, x);
}

// ============================================================
// Grouped registers: byte i of x is byte p0 + i / n of
// element e0 + i % n, f(e, p) being byte p of element e. An
// unpack at lane width n joins two of them into 2n elements
// ============================================================

pub open spec fn grouped(x: u128, f: spec_fn(int, int) -> u8, e0: int, n: int, p0: int) -> bool {
    forall|i: int| 0 <= i < 16 ==> #[trigger] byte(x, i) == f(e0 + i % n, p0 + i / n)
}

proof fn gather_1(x: u128, y: u128, f: spec_fn(int, int) -> u8, e0: int, p0: int)
    requires
        grouped(x, f, e0, 1, p0),
        grouped(y, f, e0 + 1, 1, p0),
    ensures
        grouped(punpcklbw_m(x, y), f, e0, 2, p0),
        grouped(punpckhbw_m(x, y), f, e0, 2, p0 + 8),
{
    hide(byte);

    punpcklbw_bytes(x, y);
    punpckhbw_bytes(x, y);
}

proof fn gather_2(x: u128, y: u128, f: spec_fn(int, int) -> u8, e0: int, p0: int)
    requires
        grouped(x, f, e0, 2, p0),
        grouped(y, f, e0 + 2, 2, p0),
    ensures
        grouped(punpcklwd_m(x, y), f, e0, 4, p0),
        grouped(punpckhwd_m(x, y), f, e0, 4, p0 + 4),
{
    hide(byte);

    punpcklwd_bytes(x, y);
    punpckhwd_bytes(x, y);
}

proof fn gather_4(x: u128, y: u128, f: spec_fn(int, int) -> u8, e0: int, p0: int)
    requires
        grouped(x, f, e0, 4, p0),
        grouped(y, f, e0 + 4, 4, p0),
    ensures
        grouped(punpckldq_m(x, y), f, e0, 8, p0),
        grouped(punpckhdq_m(x, y), f, e0, 8, p0 + 2),
{
    hide(byte);

    punpckldq_bytes(x, y);
    punpckhdq_bytes(x, y);
}

proof fn gather_8(x: u128, y: u128, f: spec_fn(int, int) -> u8, e0: int, p0: int)
    requires
        grouped(x, f, e0, 8, p0),
        grouped(y, f, e0 + 8, 8, p0),
    ensures
        grouped(punpcklqdq_m(x, y), f, e0, 16, p0),
        grouped(punpckhqdq_m(x, y), f, e0, 16, p0 + 1),
{
    hide(byte);

    punpcklqdq_bytes(x, y);
    punpckhqdq_bytes(x, y);
}

// ============================================================
// transpose_16x16, src/x86_64/transpose.rs: the model phases
// ============================================================

pub open spec fn phase1_m(r: Seq<u128>) -> Seq<u128> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = (j / 2) * 2;

                if j % 2 == 0 {
                    punpcklbw_m(r[lo], r[lo + 1])
                } else {
                    punpckhbw_m(r[lo], r[lo + 1])
                }
            },
    )
}

pub open spec fn phase2_m(a: Seq<u128>) -> Seq<u128> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = (j / 4) * 4 + (j % 4) / 2;

                if j % 2 == 0 {
                    punpcklwd_m(a[lo], a[lo + 2])
                } else {
                    punpckhwd_m(a[lo], a[lo + 2])
                }
            },
    )
}

pub open spec fn phase4_m(b: Seq<u128>) -> Seq<u128> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = (j / 8) * 8 + (j % 8) / 2;

                if j % 2 == 0 {
                    punpckldq_m(b[lo], b[lo + 4])
                } else {
                    punpckhdq_m(b[lo], b[lo + 4])
                }
            },
    )
}

pub open spec fn phase8_m(c: Seq<u128>) -> Seq<u128> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = j / 2;

                if j % 2 == 0 {
                    punpcklqdq_m(c[lo], c[lo + 8])
                } else {
                    punpckhqdq_m(c[lo], c[lo + 8])
                }
            },
    )
}

pub open spec fn transpose_16x16_twin(r: Seq<u128>) -> Seq<u128> {
    phase8_m(phase4_m(phase2_m(phase1_m(r))))
}

// ============================================================
// The 16×16 byte transpose: the elements are the rows
// of r, each phase doubles the rows per register s
// and halves the bytes per row t
// ============================================================

pub open spec fn rows(r: Seq<u128>) -> spec_fn(int, int) -> u8 {
    |e: int, p: int| byte(r[e], p)
}

pub open spec fn blocked(out: Seq<u128>, r: Seq<u128>, s: int, t: int) -> bool {
    forall|j: int| 0 <= j < 16 ==> grouped(#[trigger] out[j], rows(r), (j / s) * s, s, (j % s) * t)
}

proof fn phase_step_1(r: Seq<u128>)
    ensures blocked(phase1_m(r), r, 2, 8)
{
    hide(byte);

    let f = rows(r);

    assert forall|j: int| 0 <= j < 16 implies grouped(
        #[trigger] phase1_m(r)[j],
        f,
        (j / 2) * 2,
        2,
        (j % 2) * 8,
    ) by {
        let lo = (j / 2) * 2;

        assert(grouped(r[lo], f, lo, 1, 0));
        assert(grouped(r[lo + 1], f, lo + 1, 1, 0));
        gather_1(r[lo], r[lo + 1], f, lo, 0);
    }
}

proof fn phase_step_2(r: Seq<u128>, a: Seq<u128>)
    requires blocked(a, r, 2, 8)
    ensures blocked(phase2_m(a), r, 4, 4)
{
    hide(byte);
    hide(grouped);

    let f = rows(r);

    assert forall|j: int| 0 <= j < 16 implies grouped(
        #[trigger] phase2_m(a)[j],
        f,
        (j / 4) * 4,
        4,
        (j % 4) * 4,
    ) by {
        let lo = (j / 4) * 4 + (j % 4) / 2;
        let e0 = (j / 4) * 4;
        let p0 = ((j % 4) / 2) * 8;

        assert(grouped(a[lo], f, e0, 2, p0));
        assert(grouped(a[lo + 2], f, e0 + 2, 2, p0));
        gather_2(a[lo], a[lo + 2], f, e0, p0);
    }
}

proof fn phase_step_4(r: Seq<u128>, b: Seq<u128>)
    requires blocked(b, r, 4, 4)
    ensures blocked(phase4_m(b), r, 8, 2)
{
    hide(byte);
    hide(grouped);

    let f = rows(r);

    assert forall|j: int| 0 <= j < 16 implies grouped(
        #[trigger] phase4_m(b)[j],
        f,
        (j / 8) * 8,
        8,
        (j % 8) * 2,
    ) by {
        let lo = (j / 8) * 8 + (j % 8) / 2;
        let e0 = (j / 8) * 8;
        let p0 = ((j % 8) / 2) * 4;

        assert(grouped(b[lo], f, e0, 4, p0));
        assert(grouped(b[lo + 4], f, e0 + 4, 4, p0));
        gather_4(b[lo], b[lo + 4], f, e0, p0);
    }
}

proof fn phase_step_8(r: Seq<u128>, c: Seq<u128>)
    requires blocked(c, r, 8, 2)
    ensures blocked(phase8_m(c), r, 16, 1)
{
    hide(byte);
    hide(grouped);

    let f = rows(r);

    assert forall|j: int| 0 <= j < 16 implies grouped(#[trigger] phase8_m(c)[j], f, 0, 16, j) by {
        let lo = j / 2;
        let p0 = (j / 2) * 2;

        assert(grouped(c[lo], f, 0, 8, p0));
        assert(grouped(c[lo + 8], f, 8, 8, p0));
        gather_8(c[lo], c[lo + 8], f, 0, p0);
    }
}

pub proof fn transpose_correct(r: Seq<u128>)
    requires r.len() == 16
    ensures forall|j: int, i: int| 0 <= j < 16 && 0 <= i < 16
        ==> #[trigger] byte(transpose_16x16_twin(r)[j], i) == byte(r[i], j)
{
    hide(phase1_m);
    hide(phase2_m);
    hide(phase4_m);
    hide(phase8_m);

    let a = phase1_m(r);
    let b = phase2_m(a);
    let c = phase4_m(b);
    let d = phase8_m(c);

    phase_step_1(r);
    phase_step_2(r, a);
    phase_step_4(r, b);
    phase_step_8(r, c);

    assert forall|j: int, i: int| 0 <= j < 16 && 0 <= i < 16 implies #[trigger] byte(d[j], i)
        == byte(r[i], j) by {
        assert(grouped(d[j], rows(r), 0, 16, j));
    }
}

// ============================================================
// The two nibbles of each byte lane
// ============================================================

pub open spec fn lo_nib(v: u128) -> u128 {
    pand_m(v, 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128)
}

pub open spec fn hi_nib(v: u128) -> u128 {
    pand_m(psrlw_m(v, 4), 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128)
}

// ============================================================
// One byte plane through its two nibble tables: each table
// row is a register, PSHUFB picks by nibble, PXOR joins
// ============================================================

pub open spec fn reg(t: Seq<u8>) -> u128 {
    bytes(
        t[0],
        t[1],
        t[2],
        t[3],
        t[4],
        t[5],
        t[6],
        t[7],
        t[8],
        t[9],
        t[10],
        t[11],
        t[12],
        t[13],
        t[14],
        t[15],
    )
}

pub open spec fn pair(t_lo: Seq<u8>, t_hi: Seq<u8>, plane: u128) -> u128 {
    pxor_m(pshufb_m(reg(t_lo), lo_nib(plane)), pshufb_m(reg(t_hi), hi_nib(plane)))
}

proof fn table_lane(t: Seq<u8>, idx: u128, l: int, n: u8)
    requires
        0 <= l < 16,
        n < 16,
        byte(idx, l) == n,
    ensures byte(pshufb_m(reg(t), idx), l) == t[n as int]
{
    pshufb_lanes(reg(t), idx);
    pshufb_picks(reg(t));
    byte_bytes(
        t[0],
        t[1],
        t[2],
        t[3],
        t[4],
        t[5],
        t[6],
        t[7],
        t[8],
        t[9],
        t[10],
        t[11],
        t[12],
        t[13],
        t[14],
        t[15],
    );
}

proof fn pair_lane(t_lo: Seq<u8>, t_hi: Seq<u8>, plane: u128, l: int)
    requires 0 <= l < 16
    ensures byte(pair(t_lo, t_hi, plane), l) == t_lo[(byte(plane, l) & 0x0F) as int] ^ t_hi[(byte(
        plane,
        l,
    ) >> 4) as int]
{
    let b = byte(plane, l);

    assert(b & 0x0F < 16 && b >> 4 < 16) by (bit_vector);

    low_nibbles(plane);
    high_nibbles(plane);
    table_lane(t_lo, lo_nib(plane), l, b & 0x0F);
    table_lane(t_hi, hi_nib(plane), l, b >> 4);
    byte_xor(pshufb_m(reg(t_lo), lo_nib(plane)), pshufb_m(reg(t_hi), hi_nib(plane)));
}

// ============================================================
// promote_batch_8_to_128, block128.rs
// ============================================================

pub open spec fn planes_8(tbl: Seq<Seq<Seq<u8>>>, vals: u128) -> Seq<u128> {
    Seq::new(16, |j: int| pair(tbl[0][j], tbl[1][j], vals))
}

pub open spec fn promote_batch_8_twin(tbl: Seq<Seq<Seq<u8>>>, vals: u128) -> Seq<u128> {
    transpose_16x16_twin(planes_8(tbl, vals))
}

proof fn plane_8_lane(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, vals: u128, l: int, j: int)
    requires
        nibble_tables(tbl, basis, 8, 2),
        0 <= l < 16,
        0 <= j < 16,
    ensures byte(planes_8(tbl, vals)[j], l) as nat == byte_at(
        bit_comb(byte(vals, l) as nat, basis, 8),
        j,
    )
{
    hide(byte);
    hide(pair);

    let v = byte(vals, l);

    pair_lane(tbl[0][j], tbl[1][j], vals, l);

    assert(byte(planes_8(tbl, vals)[j], l) == plane_byte_8(tbl, v, j));

    plane_byte_8_correct(tbl, basis, v, j);
}

pub proof fn promote_batch_8_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, vals: u128)
    requires nibble_tables(tbl, basis, 8, 2)
    ensures forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16
        ==> (#[trigger] byte(promote_batch_8_twin(tbl, vals)[l], j)) as nat == byte_at(
            bit_comb(byte(vals, l) as nat, basis, 8),
            j,
        )
{
    hide(byte);
    hide(pair);

    transpose_correct(planes_8(tbl, vals));

    assert forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16 implies (#[trigger] byte(
        promote_batch_8_twin(tbl, vals)[l],
        j,
    )) as nat == byte_at(bit_comb(byte(vals, l) as nat, basis, 8), j) by {
        plane_8_lane(tbl, basis, vals, l, j);
    }
}

pub proof fn promote_batch_8_lane(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    vals: u128,
    l: int,
    x: u128,
)
    requires
        nibble_tables(tbl, basis, 8, 2),
        0 <= l < 16,
        x as nat == bit_comb(byte(vals, l) as nat, basis, 8),
    ensures promote_batch_8_twin(tbl, vals)[l] == x
{
    promote_batch_8_correct(tbl, basis, vals);
    reg_value(promote_batch_8_twin(tbl, vals)[l], x);
}

// ============================================================
// promote_batch_16_to_128, block128.rs: PSHUFB and one
// unpack split the lanes into their low and high bytes,
// which feed four nibble planes
// ============================================================

pub open spec fn elem_16(raw: Seq<u128>, l: int) -> u16 {
    word(raw[l / 8], l % 8)
}

pub open spec fn by_byte_16() -> u128 {
    bytes(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15)
}

pub open spec fn split_16(x: u128) -> u128 {
    pshufb_m(x, by_byte_16())
}

pub open spec fn lo_bytes_16(raw: Seq<u128>) -> u128 {
    punpcklqdq_m(split_16(raw[0]), split_16(raw[1]))
}

pub open spec fn hi_bytes_16(raw: Seq<u128>) -> u128 {
    punpckhqdq_m(split_16(raw[0]), split_16(raw[1]))
}

pub open spec fn bytes_16(raw: Seq<u128>) -> spec_fn(int, int) -> u8 {
    |e: int, p: int| byte(raw[e / 8], (e % 8) * 2 + p)
}

proof fn split_16_reg(raw: Seq<u128>, k: int)
    ensures grouped(split_16(raw[k]), bytes_16(raw), 8 * k, 8, 0)
{
    hide(pshufb_m);
    hide(pshufb_lane);

    byte_bytes(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15);
    pshufb_lanes(raw[k], by_byte_16());
    pshufb_picks(raw[k]);
}

proof fn split_16_bytes(raw: Seq<u128>)
    ensures
        grouped(lo_bytes_16(raw), bytes_16(raw), 0, 16, 0),
        grouped(hi_bytes_16(raw), bytes_16(raw), 0, 16, 1),
{
    hide(grouped);
    hide(split_16);

    split_16_reg(raw, 0);
    split_16_reg(raw, 1);
    gather_8(split_16(raw[0]), split_16(raw[1]), bytes_16(raw), 0, 0);
}

proof fn elem_16_bytes(raw: Seq<u128>, l: int)
    requires 0 <= l < 16
    ensures
        bytes_16(raw)(l, 0) == elem_16(raw, l) as u8,
        bytes_16(raw)(l, 1) == (elem_16(raw, l) >> 8) as u8,
{
    byte_word(raw[l / 8]);
}

pub open spec fn planes_16(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>) -> Seq<u128> {
    let lo = lo_bytes_16(raw);
    let hi = hi_bytes_16(raw);

    Seq::new(16, |j: int| pxor_m(pair(tbl[0][j], tbl[1][j], lo), pair(tbl[2][j], tbl[3][j], hi)))
}

pub open spec fn promote_batch_16_twin(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>) -> Seq<u128> {
    transpose_16x16_twin(planes_16(tbl, raw))
}

proof fn plane_16_lane(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, raw: Seq<u128>, l: int, j: int)
    requires
        nibble_tables(tbl, basis, 16, 4),
        0 <= l < 16,
        0 <= j < 16,
    ensures byte(planes_16(tbl, raw)[j], l) as nat == byte_at(
        bit_comb(elem_16(raw, l) as nat, basis, 16),
        j,
    )
{
    hide(byte);
    hide(pair);
    hide(lo_bytes_16);
    hide(hi_bytes_16);

    let v = elem_16(raw, l);
    let lo = lo_bytes_16(raw);
    let hi = hi_bytes_16(raw);

    split_16_bytes(raw);
    elem_16_bytes(raw, l);

    assert(byte(lo, l) == v as u8);
    assert(byte(hi, l) == (v >> 8) as u8);

    pair_lane(tbl[0][j], tbl[1][j], lo, l);
    pair_lane(tbl[2][j], tbl[3][j], hi, l);
    byte_xor(pair(tbl[0][j], tbl[1][j], lo), pair(tbl[2][j], tbl[3][j], hi));

    assert(byte(planes_16(tbl, raw)[j], l) == plane_byte_16(tbl, v, j));

    plane_byte_16_correct(tbl, basis, v, j);
}

pub proof fn promote_batch_16_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, raw: Seq<u128>)
    requires
        raw.len() == 2,
        nibble_tables(tbl, basis, 16, 4),
    ensures forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16
        ==> (#[trigger] byte(promote_batch_16_twin(tbl, raw)[l], j)) as nat == byte_at(
            bit_comb(elem_16(raw, l) as nat, basis, 16),
            j,
        )
{
    hide(byte);
    hide(pair);

    transpose_correct(planes_16(tbl, raw));

    assert forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16 implies (#[trigger] byte(
        promote_batch_16_twin(tbl, raw)[l],
        j,
    )) as nat == byte_at(bit_comb(elem_16(raw, l) as nat, basis, 16), j) by {
        plane_16_lane(tbl, basis, raw, l, j);
    }
}

pub proof fn promote_batch_16_lane(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    raw: Seq<u128>,
    l: int,
    x: u128,
)
    requires
        raw.len() == 2,
        nibble_tables(tbl, basis, 16, 4),
        0 <= l < 16,
        x as nat == bit_comb(elem_16(raw, l) as nat, basis, 16),
    ensures promote_batch_16_twin(tbl, raw)[l] == x
{
    promote_batch_16_correct(tbl, basis, raw);
    reg_value(promote_batch_16_twin(tbl, raw)[l], x);
}

// ============================================================
// promote_batch_32_to_128, block128.rs: PSHUFB and two
// unpack stages split the lanes into their four bytes,
// which feed eight nibble planes
// ============================================================

pub open spec fn elem_32(raw: Seq<u128>, l: int) -> u32 {
    dword(raw[l / 4], l % 4)
}

pub open spec fn by_byte_32() -> u128 {
    bytes(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
}

pub open spec fn split_32(x: u128) -> u128 {
    pshufb_m(x, by_byte_32())
}

pub open spec fn byte_plane_32(raw: Seq<u128>, k: int) -> u128 {
    let a01 = punpckldq_m(split_32(raw[0]), split_32(raw[1]));
    let a23 = punpckhdq_m(split_32(raw[0]), split_32(raw[1]));
    let b01 = punpckldq_m(split_32(raw[2]), split_32(raw[3]));
    let b23 = punpckhdq_m(split_32(raw[2]), split_32(raw[3]));

    if k == 0 {
        punpcklqdq_m(a01, b01)
    } else if k == 1 {
        punpckhqdq_m(a01, b01)
    } else if k == 2 {
        punpcklqdq_m(a23, b23)
    } else {
        punpckhqdq_m(a23, b23)
    }
}

pub open spec fn bytes_32(raw: Seq<u128>) -> spec_fn(int, int) -> u8 {
    |e: int, p: int| byte(raw[e / 4], (e % 4) * 4 + p)
}

proof fn split_32_reg(raw: Seq<u128>, k: int)
    ensures grouped(split_32(raw[k]), bytes_32(raw), 4 * k, 4, 0)
{
    hide(pshufb_m);
    hide(pshufb_lane);

    byte_bytes(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15);
    pshufb_lanes(raw[k], by_byte_32());
    pshufb_picks(raw[k]);
}

proof fn split_32_bytes(raw: Seq<u128>)
    ensures forall|k: int| 0 <= k < 4 ==> grouped(
        #[trigger] byte_plane_32(raw, k),
        bytes_32(raw),
        0,
        16,
        k,
    )
{
    hide(grouped);
    hide(split_32);

    let f = bytes_32(raw);
    let s0 = split_32(raw[0]);
    let s1 = split_32(raw[1]);
    let s2 = split_32(raw[2]);
    let s3 = split_32(raw[3]);
    let a01 = punpckldq_m(s0, s1);
    let a23 = punpckhdq_m(s0, s1);
    let b01 = punpckldq_m(s2, s3);
    let b23 = punpckhdq_m(s2, s3);

    split_32_reg(raw, 0);
    split_32_reg(raw, 1);
    split_32_reg(raw, 2);
    split_32_reg(raw, 3);
    gather_4(s0, s1, f, 0, 0);
    gather_4(s2, s3, f, 8, 0);
    gather_8(a01, b01, f, 0, 0);
    gather_8(a23, b23, f, 0, 2);
}

proof fn elem_32_bytes(raw: Seq<u128>, l: int)
    requires 0 <= l < 16
    ensures
        bytes_32(raw)(l, 0) == (elem_32(raw, l) >> 0u32) as u8,
        bytes_32(raw)(l, 1) == (elem_32(raw, l) >> 8u32) as u8,
        bytes_32(raw)(l, 2) == (elem_32(raw, l) >> 16u32) as u8,
        bytes_32(raw)(l, 3) == (elem_32(raw, l) >> 24u32) as u8,
{
    let v = elem_32(raw, l);

    byte_dword(raw[l / 4]);

    assert(v >> 0u32 == v) by (bit_vector);
}

pub open spec fn pair_32(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>, k: int, j: int) -> u128 {
    pair(tbl[2 * k][j], tbl[2 * k + 1][j], byte_plane_32(raw, k))
}

pub open spec fn planes_32(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>) -> Seq<u128> {
    Seq::new(
        16,
        |j: int|
            pxor_m(
                pxor_m(pair_32(tbl, raw, 0, j), pair_32(tbl, raw, 1, j)),
                pxor_m(pair_32(tbl, raw, 2, j), pair_32(tbl, raw, 3, j)),
            ),
    )
}

pub open spec fn promote_batch_32_twin(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>) -> Seq<u128> {
    transpose_16x16_twin(planes_32(tbl, raw))
}

proof fn plane_32_lane(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, raw: Seq<u128>, l: int, j: int)
    requires
        nibble_tables(tbl, basis, 32, 8),
        0 <= l < 16,
        0 <= j < 16,
    ensures byte(planes_32(tbl, raw)[j], l) as nat == byte_at(
        bit_comb(elem_32(raw, l) as nat, basis, 32),
        j,
    )
{
    hide(byte);
    hide(pair);
    hide(byte_plane_32);

    let v = elem_32(raw, l);

    let p0 = pair_32(tbl, raw, 0, j);
    let p1 = pair_32(tbl, raw, 1, j);
    let p2 = pair_32(tbl, raw, 2, j);
    let p3 = pair_32(tbl, raw, 3, j);

    split_32_bytes(raw);
    elem_32_bytes(raw, l);

    assert(byte(byte_plane_32(raw, 0), l) == (v >> 0u32) as u8);
    assert(byte(byte_plane_32(raw, 1), l) == (v >> 8u32) as u8);
    assert(byte(byte_plane_32(raw, 2), l) == (v >> 16u32) as u8);
    assert(byte(byte_plane_32(raw, 3), l) == (v >> 24u32) as u8);

    pair_lane(tbl[0][j], tbl[1][j], byte_plane_32(raw, 0), l);
    pair_lane(tbl[2][j], tbl[3][j], byte_plane_32(raw, 1), l);
    pair_lane(tbl[4][j], tbl[5][j], byte_plane_32(raw, 2), l);
    pair_lane(tbl[6][j], tbl[7][j], byte_plane_32(raw, 3), l);
    byte_xor(p0, p1);
    byte_xor(p2, p3);
    byte_xor(pxor_m(p0, p1), pxor_m(p2, p3));

    assert(byte(planes_32(tbl, raw)[j], l) == plane_byte_32(tbl, v, j));

    plane_byte_32_correct(tbl, basis, v, j);
}

pub proof fn promote_batch_32_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, raw: Seq<u128>)
    requires
        raw.len() == 4,
        nibble_tables(tbl, basis, 32, 8),
    ensures forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16
        ==> (#[trigger] byte(promote_batch_32_twin(tbl, raw)[l], j)) as nat == byte_at(
            bit_comb(elem_32(raw, l) as nat, basis, 32),
            j,
        )
{
    hide(byte);
    hide(pair_32);

    transpose_correct(planes_32(tbl, raw));

    assert forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16 implies (#[trigger] byte(
        promote_batch_32_twin(tbl, raw)[l],
        j,
    )) as nat == byte_at(bit_comb(elem_32(raw, l) as nat, basis, 32), j) by {
        plane_32_lane(tbl, basis, raw, l, j);
    }
}

pub proof fn promote_batch_32_lane(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    raw: Seq<u128>,
    l: int,
    x: u128,
)
    requires
        raw.len() == 4,
        nibble_tables(tbl, basis, 32, 8),
        0 <= l < 16,
        x as nat == bit_comb(elem_32(raw, l) as nat, basis, 32),
    ensures promote_batch_32_twin(tbl, raw)[l] == x
{
    promote_batch_32_correct(tbl, basis, raw);
    reg_value(promote_batch_32_twin(tbl, raw)[l], x);
}

// ============================================================
// promote_batch_64_to_128, block128.rs: PSHUFB and three
// unpack stages split the lanes into their eight bytes,
// which feed sixteen nibble planes
// ============================================================

pub open spec fn elem_64(raw: Seq<u128>, l: int) -> u64 {
    if l % 2 == 0 {
        lo64(raw[l / 2])
    } else {
        hi64(raw[l / 2])
    }
}

pub open spec fn by_byte_64() -> u128 {
    bytes(0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15)
}

pub open spec fn split_64(x: u128) -> u128 {
    pshufb_m(x, by_byte_64())
}

pub open spec fn low_64(raw: Seq<u128>, k: int) -> u128 {
    punpcklwd_m(split_64(raw[k]), split_64(raw[k + 1]))
}

pub open spec fn high_64(raw: Seq<u128>, k: int) -> u128 {
    punpckhwd_m(split_64(raw[k]), split_64(raw[k + 1]))
}

pub open spec fn byte_plane_64(raw: Seq<u128>, k: int) -> u128 {
    let ab01 = punpckldq_m(low_64(raw, 0), low_64(raw, 2));
    let ab23 = punpckhdq_m(low_64(raw, 0), low_64(raw, 2));
    let ab45 = punpckldq_m(high_64(raw, 0), high_64(raw, 2));
    let ab67 = punpckhdq_m(high_64(raw, 0), high_64(raw, 2));
    let cd01 = punpckldq_m(low_64(raw, 4), low_64(raw, 6));
    let cd23 = punpckhdq_m(low_64(raw, 4), low_64(raw, 6));
    let cd45 = punpckldq_m(high_64(raw, 4), high_64(raw, 6));
    let cd67 = punpckhdq_m(high_64(raw, 4), high_64(raw, 6));

    if k == 0 {
        punpcklqdq_m(ab01, cd01)
    } else if k == 1 {
        punpckhqdq_m(ab01, cd01)
    } else if k == 2 {
        punpcklqdq_m(ab23, cd23)
    } else if k == 3 {
        punpckhqdq_m(ab23, cd23)
    } else if k == 4 {
        punpcklqdq_m(ab45, cd45)
    } else if k == 5 {
        punpckhqdq_m(ab45, cd45)
    } else if k == 6 {
        punpcklqdq_m(ab67, cd67)
    } else {
        punpckhqdq_m(ab67, cd67)
    }
}

pub open spec fn bytes_64(raw: Seq<u128>) -> spec_fn(int, int) -> u8 {
    |e: int, p: int| byte(raw[e / 2], (e % 2) * 8 + p)
}

proof fn split_64_reg(raw: Seq<u128>, k: int)
    ensures grouped(split_64(raw[k]), bytes_64(raw), 2 * k, 2, 0)
{
    hide(pshufb_m);
    hide(pshufb_lane);

    byte_bytes(0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15);
    pshufb_lanes(raw[k], by_byte_64());
    pshufb_picks(raw[k]);
}

proof fn split_64_bytes(raw: Seq<u128>)
    ensures forall|k: int| 0 <= k < 8 ==> grouped(
        #[trigger] byte_plane_64(raw, k),
        bytes_64(raw),
        0,
        16,
        k,
    )
{
    hide(grouped);
    hide(split_64);

    let f = bytes_64(raw);
    let ab01 = punpckldq_m(low_64(raw, 0), low_64(raw, 2));
    let ab23 = punpckhdq_m(low_64(raw, 0), low_64(raw, 2));
    let ab45 = punpckldq_m(high_64(raw, 0), high_64(raw, 2));
    let ab67 = punpckhdq_m(high_64(raw, 0), high_64(raw, 2));
    let cd01 = punpckldq_m(low_64(raw, 4), low_64(raw, 6));
    let cd23 = punpckhdq_m(low_64(raw, 4), low_64(raw, 6));
    let cd45 = punpckldq_m(high_64(raw, 4), high_64(raw, 6));
    let cd67 = punpckhdq_m(high_64(raw, 4), high_64(raw, 6));

    split_64_reg(raw, 0);
    split_64_reg(raw, 1);
    split_64_reg(raw, 2);
    split_64_reg(raw, 3);
    split_64_reg(raw, 4);
    split_64_reg(raw, 5);
    split_64_reg(raw, 6);
    split_64_reg(raw, 7);
    gather_2(split_64(raw[0]), split_64(raw[1]), f, 0, 0);
    gather_2(split_64(raw[2]), split_64(raw[3]), f, 4, 0);
    gather_2(split_64(raw[4]), split_64(raw[5]), f, 8, 0);
    gather_2(split_64(raw[6]), split_64(raw[7]), f, 12, 0);
    gather_4(low_64(raw, 0), low_64(raw, 2), f, 0, 0);
    gather_4(high_64(raw, 0), high_64(raw, 2), f, 0, 4);
    gather_4(low_64(raw, 4), low_64(raw, 6), f, 8, 0);
    gather_4(high_64(raw, 4), high_64(raw, 6), f, 8, 4);
    gather_8(ab01, cd01, f, 0, 0);
    gather_8(ab23, cd23, f, 0, 2);
    gather_8(ab45, cd45, f, 0, 4);
    gather_8(ab67, cd67, f, 0, 6);
}

proof fn elem_64_bytes(raw: Seq<u128>, l: int)
    requires 0 <= l < 16
    ensures
        bytes_64(raw)(l, 0) == (elem_64(raw, l) >> 0u64) as u8,
        bytes_64(raw)(l, 1) == (elem_64(raw, l) >> 8u64) as u8,
        bytes_64(raw)(l, 2) == (elem_64(raw, l) >> 16u64) as u8,
        bytes_64(raw)(l, 3) == (elem_64(raw, l) >> 24u64) as u8,
        bytes_64(raw)(l, 4) == (elem_64(raw, l) >> 32u64) as u8,
        bytes_64(raw)(l, 5) == (elem_64(raw, l) >> 40u64) as u8,
        bytes_64(raw)(l, 6) == (elem_64(raw, l) >> 48u64) as u8,
        bytes_64(raw)(l, 7) == (elem_64(raw, l) >> 56u64) as u8,
{
    let v = elem_64(raw, l);

    byte_qwords(raw[l / 2]);

    assert(v >> 0u64 == v) by (bit_vector);
}

pub open spec fn pair_64(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>, k: int, j: int) -> u128 {
    pair(tbl[2 * k][j], tbl[2 * k + 1][j], byte_plane_64(raw, k))
}

pub open spec fn planes_64(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>) -> Seq<u128> {
    Seq::new(
        16,
        |j: int|
            pxor_m(
                pxor_m(
                    pxor_m(pair_64(tbl, raw, 0, j), pair_64(tbl, raw, 1, j)),
                    pxor_m(pair_64(tbl, raw, 2, j), pair_64(tbl, raw, 3, j)),
                ),
                pxor_m(
                    pxor_m(pair_64(tbl, raw, 4, j), pair_64(tbl, raw, 5, j)),
                    pxor_m(pair_64(tbl, raw, 6, j), pair_64(tbl, raw, 7, j)),
                ),
            ),
    )
}

pub open spec fn promote_batch_64_twin(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<u128>) -> Seq<u128> {
    transpose_16x16_twin(planes_64(tbl, raw))
}

proof fn plane_64_lane(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, raw: Seq<u128>, l: int, j: int)
    requires
        nibble_tables(tbl, basis, 64, 16),
        0 <= l < 16,
        0 <= j < 16,
    ensures byte(planes_64(tbl, raw)[j], l) as nat == byte_at(
        bit_comb(elem_64(raw, l) as nat, basis, 64),
        j,
    )
{
    hide(byte);
    hide(pair);
    hide(byte_plane_64);

    let v = elem_64(raw, l);

    let p0 = pair_64(tbl, raw, 0, j);
    let p1 = pair_64(tbl, raw, 1, j);
    let p2 = pair_64(tbl, raw, 2, j);
    let p3 = pair_64(tbl, raw, 3, j);
    let p4 = pair_64(tbl, raw, 4, j);
    let p5 = pair_64(tbl, raw, 5, j);
    let p6 = pair_64(tbl, raw, 6, j);
    let p7 = pair_64(tbl, raw, 7, j);

    split_64_bytes(raw);
    elem_64_bytes(raw, l);

    assert(byte(byte_plane_64(raw, 0), l) == (v >> 0u64) as u8);
    assert(byte(byte_plane_64(raw, 1), l) == (v >> 8u64) as u8);
    assert(byte(byte_plane_64(raw, 2), l) == (v >> 16u64) as u8);
    assert(byte(byte_plane_64(raw, 3), l) == (v >> 24u64) as u8);
    assert(byte(byte_plane_64(raw, 4), l) == (v >> 32u64) as u8);
    assert(byte(byte_plane_64(raw, 5), l) == (v >> 40u64) as u8);
    assert(byte(byte_plane_64(raw, 6), l) == (v >> 48u64) as u8);
    assert(byte(byte_plane_64(raw, 7), l) == (v >> 56u64) as u8);

    pair_lane(tbl[0][j], tbl[1][j], byte_plane_64(raw, 0), l);
    pair_lane(tbl[2][j], tbl[3][j], byte_plane_64(raw, 1), l);
    pair_lane(tbl[4][j], tbl[5][j], byte_plane_64(raw, 2), l);
    pair_lane(tbl[6][j], tbl[7][j], byte_plane_64(raw, 3), l);
    pair_lane(tbl[8][j], tbl[9][j], byte_plane_64(raw, 4), l);
    pair_lane(tbl[10][j], tbl[11][j], byte_plane_64(raw, 5), l);
    pair_lane(tbl[12][j], tbl[13][j], byte_plane_64(raw, 6), l);
    pair_lane(tbl[14][j], tbl[15][j], byte_plane_64(raw, 7), l);
    byte_xor(p0, p1);
    byte_xor(p2, p3);
    byte_xor(p4, p5);
    byte_xor(p6, p7);
    byte_xor(pxor_m(p0, p1), pxor_m(p2, p3));
    byte_xor(pxor_m(p4, p5), pxor_m(p6, p7));
    byte_xor(pxor_m(pxor_m(p0, p1), pxor_m(p2, p3)), pxor_m(pxor_m(p4, p5), pxor_m(p6, p7)));

    assert(byte(planes_64(tbl, raw)[j], l) == plane_byte_64(tbl, v, j));

    plane_byte_64_correct(tbl, basis, v, j);
}

pub proof fn promote_batch_64_correct(tbl: Seq<Seq<Seq<u8>>>, basis: Seq<nat>, raw: Seq<u128>)
    requires
        raw.len() == 8,
        nibble_tables(tbl, basis, 64, 16),
    ensures forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16
        ==> (#[trigger] byte(promote_batch_64_twin(tbl, raw)[l], j)) as nat == byte_at(
            bit_comb(elem_64(raw, l) as nat, basis, 64),
            j,
        )
{
    hide(byte);
    hide(pair_64);

    transpose_correct(planes_64(tbl, raw));

    assert forall|l: int, j: int| 0 <= l < 16 && 0 <= j < 16 implies (#[trigger] byte(
        promote_batch_64_twin(tbl, raw)[l],
        j,
    )) as nat == byte_at(bit_comb(elem_64(raw, l) as nat, basis, 64), j) by {
        plane_64_lane(tbl, basis, raw, l, j);
    }
}

pub proof fn promote_batch_64_lane(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    raw: Seq<u128>,
    l: int,
    x: u128,
)
    requires
        raw.len() == 8,
        nibble_tables(tbl, basis, 64, 16),
        0 <= l < 16,
        x as nat == bit_comb(elem_64(raw, l) as nat, basis, 64),
    ensures promote_batch_64_twin(tbl, raw)[l] == x
{
    promote_batch_64_correct(tbl, basis, raw);
    reg_value(promote_batch_64_twin(tbl, raw)[l], x);
}

}
