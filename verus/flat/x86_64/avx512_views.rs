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

//! Lane views of the `avx512_t` registers: the 128-bit lanes the
//! permutes and blends of the kernels leave.

use vstd::prelude::*;

use super::avx512_t::{blendd_lane, vpblendd_ymm_m, vpblendmd_zmm_m, vpermq_ymm_m, vpermq_zmm_m};
use super::views::{dwords_join, qwords_join};

verus! {

// ============================================================
// VPERMQ: 0x4e swaps the lanes of a 256-bit half,
// 0xee copies its high lane to both
// ============================================================

pub proof fn vpermq_ymm_lanes(a: [u128; 2])
    ensures
        vpermq_ymm_m(a, 0x4e)[0] == a[1],
        vpermq_ymm_m(a, 0x4e)[1] == a[0],
        vpermq_ymm_m(a, 0xee)[0] == a[1],
        vpermq_ymm_m(a, 0xee)[1] == a[1],
{
    assert(0x4eu8 & 3 == 2 && (0x4eu8 >> 2) & 3 == 3) by (bit_vector);
    assert((0x4eu8 >> 4) & 3 == 0 && (0x4eu8 >> 6) & 3 == 1) by (bit_vector);
    assert(0xeeu8 & 3 == 2 && (0xeeu8 >> 2) & 3 == 3) by (bit_vector);
    assert((0xeeu8 >> 4) & 3 == 2 && (0xeeu8 >> 6) & 3 == 3) by (bit_vector);

    qwords_join(a[0]);
    qwords_join(a[1]);
}

pub proof fn vpermq_zmm_lanes(a: [u128; 4])
    ensures
        vpermq_zmm_m(a, 0x4e)[0] == a[1],
        vpermq_zmm_m(a, 0x4e)[1] == a[0],
        vpermq_zmm_m(a, 0x4e)[2] == a[3],
        vpermq_zmm_m(a, 0x4e)[3] == a[2],
        vpermq_zmm_m(a, 0xee)[0] == a[1],
        vpermq_zmm_m(a, 0xee)[1] == a[1],
        vpermq_zmm_m(a, 0xee)[2] == a[3],
        vpermq_zmm_m(a, 0xee)[3] == a[3],
{
    vpermq_ymm_lanes([a[0], a[1]]);
    vpermq_ymm_lanes([a[2], a[3]]);
}

// ============================================================
// Blends: a clear select nibble keeps the first source's lane,
// a full one takes the second's
// ============================================================

pub proof fn blendd_lane_ends(a: u128, b: u128, sel: u8)
    ensures
        sel & 0xf == 0 ==> blendd_lane(a, b, sel) == a,
        sel & 0xf == 0xf ==> blendd_lane(a, b, sel) == b,
{
    assert(sel & 0xf == 0 ==> sel & 0x1 == 0 && sel & 0x2 == 0 && sel & 0x4 == 0 && sel & 0x8
        == 0) by (bit_vector);
    assert(sel & 0xf == 0xf ==> sel & 0x1 != 0 && sel & 0x2 != 0 && sel & 0x4 != 0 && sel & 0x8
        != 0) by (bit_vector);

    dwords_join(a);
    dwords_join(b);
}

pub proof fn vpblendd_ymm_halves(a: [u128; 2], b: [u128; 2])
    ensures
        vpblendd_ymm_m(a, b, 0xf0)[0] == a[0],
        vpblendd_ymm_m(a, b, 0xf0)[1] == b[1],
{
    assert(0xf0u8 & 0xf == 0 && (0xf0u8 >> 4) & 0xf == 0xf) by (bit_vector);

    blendd_lane_ends(a[0], b[0], 0xf0);
    blendd_lane_ends(a[1], b[1], 0xf0u8 >> 4);
}

pub proof fn vpblendmd_zmm_halves(a: [u128; 4], b: [u128; 4])
    ensures
        vpblendmd_zmm_m(0xf0f0, a, b)[0] == a[0],
        vpblendmd_zmm_m(0xf0f0, a, b)[1] == b[1],
        vpblendmd_zmm_m(0xf0f0, a, b)[2] == a[2],
        vpblendmd_zmm_m(0xf0f0, a, b)[3] == b[3],
{
    assert((0xf0f0u16 as u8) & 0xf == 0 && ((0xf0f0u16 >> 4) as u8) & 0xf == 0xf)
        by (bit_vector);
    assert(((0xf0f0u16 >> 8) as u8) & 0xf == 0 && ((0xf0f0u16 >> 12) as u8) & 0xf == 0xf)
        by (bit_vector);

    blendd_lane_ends(a[0], b[0], 0xf0f0u16 as u8);
    blendd_lane_ends(a[1], b[1], (0xf0f0u16 >> 4) as u8);
    blendd_lane_ends(a[2], b[2], (0xf0f0u16 >> 8) as u8);
    blendd_lane_ends(a[3], b[3], (0xf0f0u16 >> 12) as u8);
}

}
