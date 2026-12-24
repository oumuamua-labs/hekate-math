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

//! Twins of the 64-element promote kernels of `cfg(avx512)` builds
//! (`mod x86` in src/towers/block128.rs, src/x86_64/transpose.rs):
//! each 128-bit lane proven equal to the 16-element twin of `promote.rs`.

use vstd::prelude::*;

use super::avx512_t::{
    vpand_zmm_m, vpshufb_zmm_m, vpsrlw_zmm_m, vpunpckhbw_zmm_m, vpunpckhdq_zmm_m,
    vpunpckhqdq_zmm_m, vpunpckhwd_zmm_m, vpunpcklbw_zmm_m, vpunpckldq_zmm_m, vpunpcklqdq_zmm_m,
    vpunpcklwd_zmm_m, vpxor_zmm_m,
};
use super::promote::{
    by_byte_16, by_byte_32, by_byte_64, byte_plane_32, byte_plane_64, hi_bytes_16, high_64,
    lo_bytes_16, low_64, pair, phase1_m, phase2_m, phase4_m, phase8_m, planes_8, planes_16,
    planes_32, planes_64, promote_batch_8_lane, promote_batch_8_twin, promote_batch_16_lane,
    promote_batch_16_twin, promote_batch_32_lane, promote_batch_32_twin, promote_batch_64_lane,
    promote_batch_64_twin, reg, transpose_16x16_twin,
};
use super::sse_t::{
    byte, dword, hi64, lo64, pshufb_m, punpckhbw_m, punpckhdq_m, punpckhqdq_m, punpckhwd_m,
    punpcklbw_m, punpckldq_m, punpcklqdq_m, punpcklwd_m, word,
};

use crate::bridge::gf_model::bit_comb;
use crate::planes::nibble_tables;
#[cfg(verus_keep_ghost)]
use vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse;

verus! {

// ============================================================
// Lane l of every register of a sequence,
// one value in the four lanes of a register
// ============================================================

pub open spec fn lanes(r: Seq<[u128; 4]>, l: int) -> Seq<u128> {
    Seq::new(r.len(), |k: int| r[k][l])
}

pub open spec fn x4(v: u128) -> [u128; 4] {
    [v, v, v, v]
}

// ============================================================
// transpose_16x16x4, src/x86_64/transpose.rs: the model phases
// ============================================================

pub open spec fn phase1x4_m(r: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = (j / 2) * 2;

                if j % 2 == 0 {
                    vpunpcklbw_zmm_m(r[lo], r[lo + 1])
                } else {
                    vpunpckhbw_zmm_m(r[lo], r[lo + 1])
                }
            },
    )
}

pub open spec fn phase2x4_m(a: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = (j / 4) * 4 + (j % 4) / 2;

                if j % 2 == 0 {
                    vpunpcklwd_zmm_m(a[lo], a[lo + 2])
                } else {
                    vpunpckhwd_zmm_m(a[lo], a[lo + 2])
                }
            },
    )
}

pub open spec fn phase4x4_m(b: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = (j / 8) * 8 + (j % 8) / 2;

                if j % 2 == 0 {
                    vpunpckldq_zmm_m(b[lo], b[lo + 4])
                } else {
                    vpunpckhdq_zmm_m(b[lo], b[lo + 4])
                }
            },
    )
}

pub open spec fn phase8x4_m(c: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    Seq::new(
        16,
        |j: int|
            {
                let lo = j / 2;

                if j % 2 == 0 {
                    vpunpcklqdq_zmm_m(c[lo], c[lo + 8])
                } else {
                    vpunpckhqdq_zmm_m(c[lo], c[lo + 8])
                }
            },
    )
}

pub open spec fn transpose_16x16x4_twin(r: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    phase8x4_m(phase4x4_m(phase2x4_m(phase1x4_m(r))))
}

proof fn phase1x4_lanes(r: Seq<[u128; 4]>, l: int)
    requires
        r.len() == 16,
        0 <= l < 4,
    ensures lanes(phase1x4_m(r), l) == phase1_m(lanes(r, l))
{
    hide(punpcklbw_m);
    hide(punpckhbw_m);

    assert(lanes(phase1x4_m(r), l) =~= phase1_m(lanes(r, l)));
}

proof fn phase2x4_lanes(a: Seq<[u128; 4]>, l: int)
    requires
        a.len() == 16,
        0 <= l < 4,
    ensures lanes(phase2x4_m(a), l) == phase2_m(lanes(a, l))
{
    hide(punpcklwd_m);
    hide(punpckhwd_m);

    assert(lanes(phase2x4_m(a), l) =~= phase2_m(lanes(a, l)));
}

proof fn phase4x4_lanes(b: Seq<[u128; 4]>, l: int)
    requires
        b.len() == 16,
        0 <= l < 4,
    ensures lanes(phase4x4_m(b), l) == phase4_m(lanes(b, l))
{
    hide(punpckldq_m);
    hide(punpckhdq_m);

    assert(lanes(phase4x4_m(b), l) =~= phase4_m(lanes(b, l)));
}

proof fn phase8x4_lanes(c: Seq<[u128; 4]>, l: int)
    requires
        c.len() == 16,
        0 <= l < 4,
    ensures lanes(phase8x4_m(c), l) == phase8_m(lanes(c, l))
{
    hide(punpcklqdq_m);
    hide(punpckhqdq_m);

    assert(lanes(phase8x4_m(c), l) =~= phase8_m(lanes(c, l)));
}

pub proof fn transpose_x4_lanes(r: Seq<[u128; 4]>, l: int)
    requires
        r.len() == 16,
        0 <= l < 4,
    ensures
        transpose_16x16x4_twin(r).len() == 16,
        lanes(transpose_16x16x4_twin(r), l) == transpose_16x16_twin(lanes(r, l)),
{
    let a = phase1x4_m(r);
    let b = phase2x4_m(a);
    let c = phase4x4_m(b);

    phase1x4_lanes(r, l);
    phase2x4_lanes(a, l);
    phase4x4_lanes(b, l);
    phase8x4_lanes(c, l);
}

// ============================================================
// One byte plane through its two nibble tables, in every lane
// ============================================================

pub open spec fn lo_nib_x4(v: [u128; 4]) -> [u128; 4] {
    vpand_zmm_m(v, x4(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128))
}

pub open spec fn hi_nib_x4(v: [u128; 4]) -> [u128; 4] {
    vpand_zmm_m(vpsrlw_zmm_m(v, 4), x4(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128))
}

pub open spec fn pair_x4(t_lo: Seq<u8>, t_hi: Seq<u8>, plane: [u128; 4]) -> [u128; 4] {
    vpxor_zmm_m(
        vpshufb_zmm_m(x4(reg(t_lo)), lo_nib_x4(plane)),
        vpshufb_zmm_m(x4(reg(t_hi)), hi_nib_x4(plane)),
    )
}

proof fn pair_x4_lanes(t_lo: Seq<u8>, t_hi: Seq<u8>, plane: [u128; 4])
    ensures forall|l: int| 0 <= l < 4 ==> #[trigger] pair_x4(t_lo, t_hi, plane)[l]
        == pair(t_lo, t_hi, plane[l])
{
    hide(pshufb_m);
    hide(reg);
}

// ============================================================
// store_lanes, block128.rs: lane l of register per * k + s
// lands on element per * (4k + l) + s, slot s of the 16-byte
// block that lane l of input register k was loaded from
// ============================================================

pub open spec fn store_index(per: int, i: int, l: int) -> int {
    4 * per * (i / per) + i % per + per * l
}

proof fn store_index_linear(i: int, l: int)
    ensures
        store_index(16, i, l) == 64 * (i / 16) + i % 16 + 16 * l,
        store_index(8, i, l) == 32 * (i / 8) + i % 8 + 8 * l,
        store_index(4, i, l) == 16 * (i / 4) + i % 4 + 4 * l,
        store_index(2, i, l) == 8 * (i / 2) + i % 2 + 2 * l,
{
}

pub proof fn store_index_block(k: int, l: int, s: int)
    requires 0 <= s
    ensures
        s < 16 ==> store_index(16, 16 * k + s, l) == 16 * (4 * k + l) + s,
        s < 8 ==> store_index(8, 8 * k + s, l) == 8 * (4 * k + l) + s,
        s < 4 ==> store_index(4, 4 * k + s, l) == 4 * (4 * k + l) + s,
        s < 2 ==> store_index(2, 2 * k + s, l) == 2 * (4 * k + l) + s,
{
    store_index_linear(16 * k + s, l);
    store_index_linear(8 * k + s, l);
    store_index_linear(4 * k + s, l);
    store_index_linear(2 * k + s, l);

    if s < 16 {
        lemma_fundamental_div_mod_converse(16 * k + s, 16, k, s);
    }
    if s < 8 {
        lemma_fundamental_div_mod_converse(8 * k + s, 8, k, s);
    }
    if s < 4 {
        lemma_fundamental_div_mod_converse(4 * k + s, 4, k, s);
    }
    if s < 2 {
        lemma_fundamental_div_mod_converse(2 * k + s, 2, k, s);
    }
}

pub proof fn store_index_onto(g: int)
    requires 0 <= g < 64
    ensures
        store_index(16, g % 16, g / 16) == g,
        store_index(8, 8 * ((g / 8) / 4) + g % 8, (g / 8) % 4) == g,
        store_index(4, 4 * ((g / 4) / 4) + g % 4, (g / 4) % 4) == g,
        store_index(2, 2 * ((g / 2) / 4) + g % 2, (g / 2) % 4) == g,
{
    store_index_block(0, g / 16, g % 16);
    store_index_block((g / 8) / 4, (g / 8) % 4, g % 8);
    store_index_block((g / 4) / 4, (g / 4) % 4, g % 4);
    store_index_block((g / 2) / 4, (g / 2) % 4, g % 2);
}

// ============================================================
// promote_batch_8_to_128x4, block128.rs: register lane l holds
// bytes 16l to 16l + 15 of the input
// ============================================================

pub open spec fn planes_8_x4(tbl: Seq<Seq<Seq<u8>>>, vals: [u128; 4]) -> Seq<[u128; 4]> {
    Seq::new(16, |j: int| pair_x4(tbl[0][j], tbl[1][j], vals))
}

pub open spec fn promote_batch_8_x4_twin(tbl: Seq<Seq<Seq<u8>>>, vals: [u128; 4]) -> Seq<
    [u128; 4],
> {
    transpose_16x16x4_twin(planes_8_x4(tbl, vals))
}

pub proof fn promote_batch_8_x4_lanes(tbl: Seq<Seq<Seq<u8>>>, vals: [u128; 4], l: int)
    requires 0 <= l < 4
    ensures
        promote_batch_8_x4_twin(tbl, vals).len() == 16,
        lanes(promote_batch_8_x4_twin(tbl, vals), l) == promote_batch_8_twin(tbl, vals[l]),
{
    hide(pair_x4);
    hide(pair);

    transpose_x4_lanes(planes_8_x4(tbl, vals), l);

    assert forall|j: int| 0 <= j < 16 implies #[trigger] lanes(planes_8_x4(tbl, vals), l)[j]
        == planes_8(tbl, vals[l])[j] by {
        pair_x4_lanes(tbl[0][j], tbl[1][j], vals);
    }

    assert(lanes(planes_8_x4(tbl, vals), l) =~= planes_8(tbl, vals[l]));
}

pub proof fn promote_batch_8_x4_correct(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    vals: [u128; 4],
    l: int,
    s: int,
    x: u128,
)
    requires
        nibble_tables(tbl, basis, 8, 2),
        0 <= l < 4,
        0 <= s < 16,
        x as nat == bit_comb(byte(vals[l], s) as nat, basis, 8),
    ensures promote_batch_8_x4_twin(tbl, vals)[s][l] == x
{
    hide(promote_batch_8_x4_twin);
    hide(promote_batch_8_twin);

    promote_batch_8_x4_lanes(tbl, vals, l);
    promote_batch_8_lane(tbl, basis, vals[l], s, x);

    assert(lanes(promote_batch_8_x4_twin(tbl, vals), l)[s] == promote_batch_8_x4_twin(
        tbl,
        vals,
    )[s][l]);
}

// ============================================================
// promote_batch_16_to_128x4, block128.rs: register k holds
// elements 32k to 32k + 31, eight per lane
// ============================================================

pub open spec fn split_16_x4(x: [u128; 4]) -> [u128; 4] {
    vpshufb_zmm_m(x, x4(by_byte_16()))
}

pub open spec fn lo_bytes_16_x4(raw: Seq<[u128; 4]>) -> [u128; 4] {
    vpunpcklqdq_zmm_m(split_16_x4(raw[0]), split_16_x4(raw[1]))
}

pub open spec fn hi_bytes_16_x4(raw: Seq<[u128; 4]>) -> [u128; 4] {
    vpunpckhqdq_zmm_m(split_16_x4(raw[0]), split_16_x4(raw[1]))
}

pub open spec fn planes_16_x4(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    let lo = lo_bytes_16_x4(raw);
    let hi = hi_bytes_16_x4(raw);

    Seq::new(
        16,
        |j: int| vpxor_zmm_m(pair_x4(tbl[0][j], tbl[1][j], lo), pair_x4(tbl[2][j], tbl[3][j], hi)),
    )
}

pub open spec fn promote_batch_16_x4_twin(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>) -> Seq<
    [u128; 4],
> {
    transpose_16x16x4_twin(planes_16_x4(tbl, raw))
}

proof fn bytes_16_x4_lanes(raw: Seq<[u128; 4]>, l: int)
    requires
        raw.len() == 2,
        0 <= l < 4,
    ensures
        lo_bytes_16_x4(raw)[l] == lo_bytes_16(lanes(raw, l)),
        hi_bytes_16_x4(raw)[l] == hi_bytes_16(lanes(raw, l)),
{
    hide(pshufb_m);
    hide(punpcklqdq_m);
    hide(punpckhqdq_m);
}

pub proof fn promote_batch_16_x4_lanes(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>, l: int)
    requires
        raw.len() == 2,
        0 <= l < 4,
    ensures
        promote_batch_16_x4_twin(tbl, raw).len() == 16,
        lanes(promote_batch_16_x4_twin(tbl, raw), l) == promote_batch_16_twin(tbl, lanes(raw, l)),
{
    hide(pair_x4);
    hide(pair);
    hide(lo_bytes_16_x4);
    hide(hi_bytes_16_x4);
    hide(lo_bytes_16);
    hide(hi_bytes_16);

    let lo = lo_bytes_16_x4(raw);
    let hi = hi_bytes_16_x4(raw);

    transpose_x4_lanes(planes_16_x4(tbl, raw), l);
    bytes_16_x4_lanes(raw, l);

    assert forall|j: int| 0 <= j < 16 implies #[trigger] lanes(planes_16_x4(tbl, raw), l)[j]
        == planes_16(tbl, lanes(raw, l))[j] by {
        pair_x4_lanes(tbl[0][j], tbl[1][j], lo);
        pair_x4_lanes(tbl[2][j], tbl[3][j], hi);
    }

    assert(lanes(planes_16_x4(tbl, raw), l) =~= planes_16(tbl, lanes(raw, l)));
}

pub proof fn promote_batch_16_x4_correct(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    raw: Seq<[u128; 4]>,
    k: int,
    l: int,
    s: int,
    x: u128,
)
    requires
        raw.len() == 2,
        nibble_tables(tbl, basis, 16, 4),
        0 <= k < 2,
        0 <= l < 4,
        0 <= s < 8,
        x as nat == bit_comb(word(raw[k][l], s) as nat, basis, 16),
    ensures promote_batch_16_x4_twin(tbl, raw)[8 * k + s][l] == x
{
    hide(promote_batch_16_x4_twin);
    hide(promote_batch_16_twin);

    let i = 8 * k + s;

    lemma_fundamental_div_mod_converse(i, 8, k, s);
    promote_batch_16_x4_lanes(tbl, raw, l);
    promote_batch_16_lane(tbl, basis, lanes(raw, l), i, x);

    assert(lanes(promote_batch_16_x4_twin(tbl, raw), l)[i] == promote_batch_16_x4_twin(
        tbl,
        raw,
    )[i][l]);
}

// ============================================================
// promote_batch_32_to_128x4, block128.rs: register k holds
// elements 16k to 16k + 15, four per lane
// ============================================================

pub open spec fn split_32_x4(x: [u128; 4]) -> [u128; 4] {
    vpshufb_zmm_m(x, x4(by_byte_32()))
}

pub open spec fn byte_plane_32_x4(raw: Seq<[u128; 4]>, k: int) -> [u128; 4] {
    let a01 = vpunpckldq_zmm_m(split_32_x4(raw[0]), split_32_x4(raw[1]));
    let a23 = vpunpckhdq_zmm_m(split_32_x4(raw[0]), split_32_x4(raw[1]));
    let b01 = vpunpckldq_zmm_m(split_32_x4(raw[2]), split_32_x4(raw[3]));
    let b23 = vpunpckhdq_zmm_m(split_32_x4(raw[2]), split_32_x4(raw[3]));

    if k == 0 {
        vpunpcklqdq_zmm_m(a01, b01)
    } else if k == 1 {
        vpunpckhqdq_zmm_m(a01, b01)
    } else if k == 2 {
        vpunpcklqdq_zmm_m(a23, b23)
    } else {
        vpunpckhqdq_zmm_m(a23, b23)
    }
}

pub open spec fn pair_32_x4(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>, k: int, j: int) -> [u128; 4] {
    pair_x4(tbl[2 * k][j], tbl[2 * k + 1][j], byte_plane_32_x4(raw, k))
}

pub open spec fn planes_32_x4(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    Seq::new(
        16,
        |j: int|
            vpxor_zmm_m(
                vpxor_zmm_m(pair_32_x4(tbl, raw, 0, j), pair_32_x4(tbl, raw, 1, j)),
                vpxor_zmm_m(pair_32_x4(tbl, raw, 2, j), pair_32_x4(tbl, raw, 3, j)),
            ),
    )
}

pub open spec fn promote_batch_32_x4_twin(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>) -> Seq<
    [u128; 4],
> {
    transpose_16x16x4_twin(planes_32_x4(tbl, raw))
}

proof fn byte_plane_32_x4_lanes(raw: Seq<[u128; 4]>, k: int, l: int)
    requires
        raw.len() == 4,
        0 <= l < 4,
    ensures byte_plane_32_x4(raw, k)[l] == byte_plane_32(lanes(raw, l), k)
{
    hide(pshufb_m);
    hide(punpckldq_m);
    hide(punpckhdq_m);
    hide(punpcklqdq_m);
    hide(punpckhqdq_m);
}

pub proof fn promote_batch_32_x4_lanes(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>, l: int)
    requires
        raw.len() == 4,
        0 <= l < 4,
    ensures
        promote_batch_32_x4_twin(tbl, raw).len() == 16,
        lanes(promote_batch_32_x4_twin(tbl, raw), l) == promote_batch_32_twin(tbl, lanes(raw, l)),
{
    hide(pair_x4);
    hide(pair);
    hide(byte_plane_32_x4);
    hide(byte_plane_32);

    transpose_x4_lanes(planes_32_x4(tbl, raw), l);

    byte_plane_32_x4_lanes(raw, 0, l);
    byte_plane_32_x4_lanes(raw, 1, l);
    byte_plane_32_x4_lanes(raw, 2, l);
    byte_plane_32_x4_lanes(raw, 3, l);

    assert forall|j: int| 0 <= j < 16 implies #[trigger] lanes(planes_32_x4(tbl, raw), l)[j]
        == planes_32(tbl, lanes(raw, l))[j] by {
        pair_x4_lanes(tbl[0][j], tbl[1][j], byte_plane_32_x4(raw, 0));
        pair_x4_lanes(tbl[2][j], tbl[3][j], byte_plane_32_x4(raw, 1));
        pair_x4_lanes(tbl[4][j], tbl[5][j], byte_plane_32_x4(raw, 2));
        pair_x4_lanes(tbl[6][j], tbl[7][j], byte_plane_32_x4(raw, 3));
    }

    assert(lanes(planes_32_x4(tbl, raw), l) =~= planes_32(tbl, lanes(raw, l)));
}

pub proof fn promote_batch_32_x4_correct(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    raw: Seq<[u128; 4]>,
    k: int,
    l: int,
    s: int,
    x: u128,
)
    requires
        raw.len() == 4,
        nibble_tables(tbl, basis, 32, 8),
        0 <= k < 4,
        0 <= l < 4,
        0 <= s < 4,
        x as nat == bit_comb(dword(raw[k][l], s) as nat, basis, 32),
    ensures promote_batch_32_x4_twin(tbl, raw)[4 * k + s][l] == x
{
    hide(promote_batch_32_x4_twin);
    hide(promote_batch_32_twin);

    let i = 4 * k + s;

    lemma_fundamental_div_mod_converse(i, 4, k, s);
    promote_batch_32_x4_lanes(tbl, raw, l);
    promote_batch_32_lane(tbl, basis, lanes(raw, l), i, x);

    assert(lanes(promote_batch_32_x4_twin(tbl, raw), l)[i] == promote_batch_32_x4_twin(
        tbl,
        raw,
    )[i][l]);
}

// ============================================================
// promote_batch_64_to_128x4, block128.rs: register k holds
// elements 8k to 8k + 7, two per lane
// ============================================================

pub open spec fn qword(lane: u128, s: int) -> u64 {
    if s == 0 {
        lo64(lane)
    } else {
        hi64(lane)
    }
}

pub open spec fn split_64_x4(x: [u128; 4]) -> [u128; 4] {
    vpshufb_zmm_m(x, x4(by_byte_64()))
}

pub open spec fn low_64_x4(raw: Seq<[u128; 4]>, k: int) -> [u128; 4] {
    vpunpcklwd_zmm_m(split_64_x4(raw[k]), split_64_x4(raw[k + 1]))
}

pub open spec fn high_64_x4(raw: Seq<[u128; 4]>, k: int) -> [u128; 4] {
    vpunpckhwd_zmm_m(split_64_x4(raw[k]), split_64_x4(raw[k + 1]))
}

pub open spec fn byte_plane_64_x4(raw: Seq<[u128; 4]>, k: int) -> [u128; 4] {
    let ab01 = vpunpckldq_zmm_m(low_64_x4(raw, 0), low_64_x4(raw, 2));
    let ab23 = vpunpckhdq_zmm_m(low_64_x4(raw, 0), low_64_x4(raw, 2));
    let ab45 = vpunpckldq_zmm_m(high_64_x4(raw, 0), high_64_x4(raw, 2));
    let ab67 = vpunpckhdq_zmm_m(high_64_x4(raw, 0), high_64_x4(raw, 2));
    let cd01 = vpunpckldq_zmm_m(low_64_x4(raw, 4), low_64_x4(raw, 6));
    let cd23 = vpunpckhdq_zmm_m(low_64_x4(raw, 4), low_64_x4(raw, 6));
    let cd45 = vpunpckldq_zmm_m(high_64_x4(raw, 4), high_64_x4(raw, 6));
    let cd67 = vpunpckhdq_zmm_m(high_64_x4(raw, 4), high_64_x4(raw, 6));

    if k == 0 {
        vpunpcklqdq_zmm_m(ab01, cd01)
    } else if k == 1 {
        vpunpckhqdq_zmm_m(ab01, cd01)
    } else if k == 2 {
        vpunpcklqdq_zmm_m(ab23, cd23)
    } else if k == 3 {
        vpunpckhqdq_zmm_m(ab23, cd23)
    } else if k == 4 {
        vpunpcklqdq_zmm_m(ab45, cd45)
    } else if k == 5 {
        vpunpckhqdq_zmm_m(ab45, cd45)
    } else if k == 6 {
        vpunpcklqdq_zmm_m(ab67, cd67)
    } else {
        vpunpckhqdq_zmm_m(ab67, cd67)
    }
}

pub open spec fn pair_64_x4(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>, k: int, j: int) -> [u128; 4] {
    pair_x4(tbl[2 * k][j], tbl[2 * k + 1][j], byte_plane_64_x4(raw, k))
}

pub open spec fn planes_64_x4(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>) -> Seq<[u128; 4]> {
    Seq::new(
        16,
        |j: int|
            vpxor_zmm_m(
                vpxor_zmm_m(
                    vpxor_zmm_m(pair_64_x4(tbl, raw, 0, j), pair_64_x4(tbl, raw, 1, j)),
                    vpxor_zmm_m(pair_64_x4(tbl, raw, 2, j), pair_64_x4(tbl, raw, 3, j)),
                ),
                vpxor_zmm_m(
                    vpxor_zmm_m(pair_64_x4(tbl, raw, 4, j), pair_64_x4(tbl, raw, 5, j)),
                    vpxor_zmm_m(pair_64_x4(tbl, raw, 6, j), pair_64_x4(tbl, raw, 7, j)),
                ),
            ),
    )
}

pub open spec fn promote_batch_64_x4_twin(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>) -> Seq<
    [u128; 4],
> {
    transpose_16x16x4_twin(planes_64_x4(tbl, raw))
}

proof fn halves_64_x4_lanes(raw: Seq<[u128; 4]>, k: int, l: int)
    requires
        raw.len() == 8,
        0 <= k < 7,
        0 <= l < 4,
    ensures
        low_64_x4(raw, k)[l] == low_64(lanes(raw, l), k),
        high_64_x4(raw, k)[l] == high_64(lanes(raw, l), k),
{
    hide(pshufb_m);
    hide(punpcklwd_m);
    hide(punpckhwd_m);
}

proof fn byte_plane_64_x4_lanes(raw: Seq<[u128; 4]>, k: int, l: int)
    requires
        raw.len() == 8,
        0 <= l < 4,
    ensures byte_plane_64_x4(raw, k)[l] == byte_plane_64(lanes(raw, l), k)
{
    hide(low_64_x4);
    hide(high_64_x4);
    hide(low_64);
    hide(high_64);
    hide(punpckldq_m);
    hide(punpckhdq_m);
    hide(punpcklqdq_m);
    hide(punpckhqdq_m);

    halves_64_x4_lanes(raw, 0, l);
    halves_64_x4_lanes(raw, 2, l);
    halves_64_x4_lanes(raw, 4, l);
    halves_64_x4_lanes(raw, 6, l);
}

pub proof fn promote_batch_64_x4_lanes(tbl: Seq<Seq<Seq<u8>>>, raw: Seq<[u128; 4]>, l: int)
    requires
        raw.len() == 8,
        0 <= l < 4,
    ensures
        promote_batch_64_x4_twin(tbl, raw).len() == 16,
        lanes(promote_batch_64_x4_twin(tbl, raw), l) == promote_batch_64_twin(tbl, lanes(raw, l)),
{
    hide(pair_x4);
    hide(pair);
    hide(byte_plane_64_x4);
    hide(byte_plane_64);

    transpose_x4_lanes(planes_64_x4(tbl, raw), l);

    byte_plane_64_x4_lanes(raw, 0, l);
    byte_plane_64_x4_lanes(raw, 1, l);
    byte_plane_64_x4_lanes(raw, 2, l);
    byte_plane_64_x4_lanes(raw, 3, l);
    byte_plane_64_x4_lanes(raw, 4, l);
    byte_plane_64_x4_lanes(raw, 5, l);
    byte_plane_64_x4_lanes(raw, 6, l);
    byte_plane_64_x4_lanes(raw, 7, l);

    assert forall|j: int| 0 <= j < 16 implies #[trigger] lanes(planes_64_x4(tbl, raw), l)[j]
        == planes_64(tbl, lanes(raw, l))[j] by {
        pair_x4_lanes(tbl[0][j], tbl[1][j], byte_plane_64_x4(raw, 0));
        pair_x4_lanes(tbl[2][j], tbl[3][j], byte_plane_64_x4(raw, 1));
        pair_x4_lanes(tbl[4][j], tbl[5][j], byte_plane_64_x4(raw, 2));
        pair_x4_lanes(tbl[6][j], tbl[7][j], byte_plane_64_x4(raw, 3));
        pair_x4_lanes(tbl[8][j], tbl[9][j], byte_plane_64_x4(raw, 4));
        pair_x4_lanes(tbl[10][j], tbl[11][j], byte_plane_64_x4(raw, 5));
        pair_x4_lanes(tbl[12][j], tbl[13][j], byte_plane_64_x4(raw, 6));
        pair_x4_lanes(tbl[14][j], tbl[15][j], byte_plane_64_x4(raw, 7));
    }

    assert(lanes(planes_64_x4(tbl, raw), l) =~= planes_64(tbl, lanes(raw, l)));
}

pub proof fn promote_batch_64_x4_correct(
    tbl: Seq<Seq<Seq<u8>>>,
    basis: Seq<nat>,
    raw: Seq<[u128; 4]>,
    k: int,
    l: int,
    s: int,
    x: u128,
)
    requires
        raw.len() == 8,
        nibble_tables(tbl, basis, 64, 16),
        0 <= k < 8,
        0 <= l < 4,
        0 <= s < 2,
        x as nat == bit_comb(qword(raw[k][l], s) as nat, basis, 64),
    ensures promote_batch_64_x4_twin(tbl, raw)[2 * k + s][l] == x
{
    hide(promote_batch_64_x4_twin);
    hide(promote_batch_64_twin);

    let i = 2 * k + s;

    lemma_fundamental_div_mod_converse(i, 2, k, s);
    promote_batch_64_x4_lanes(tbl, raw, l);
    promote_batch_64_lane(tbl, basis, lanes(raw, l), i, x);

    assert(lanes(promote_batch_64_x4_twin(tbl, raw), l)[i] == promote_batch_64_x4_twin(
        tbl,
        raw,
    )[i][l]);
}

}
