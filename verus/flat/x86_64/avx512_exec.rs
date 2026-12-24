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

//! Executable twins of the `avx512_t.rs` rows, each
//! proven equal to its row; `verus/exec/rows_x86_64.rs`
//! runs them against the intrinsics.

use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::avx512_t::{
    blendd_lane, qword_ymm, vpand_zmm_m, vpblendd_ymm_m, vpblendmd_zmm_m, vpclmulqdq_ymm_m,
    vpclmulqdq_zmm_m, vpermq_ymm_m, vpermq_zmm_m, vpshufb_zmm_m, vpshufd_ymm_m, vpshufd_zmm_m,
    vpsrlw_zmm_m, vpunpckhbw_zmm_m, vpunpckhdq_zmm_m, vpunpckhqdq_zmm_m, vpunpckhwd_zmm_m,
    vpunpcklbw_zmm_m, vpunpckldq_zmm_m, vpunpcklqdq_zmm_m, vpunpcklwd_zmm_m, vpxor_ymm_m,
    vpxor_zmm_m,
};
use super::sse_exec::{
    dword_x, dwords_x, hi64_x, lo64_x, pand_x, pclmulqdq_x, pshufb_x, pshufd_x, psrlw_x,
    punpckhbw_x, punpckhdq_x, punpckhqdq_x, punpckhwd_x, punpcklbw_x, punpckldq_x, punpcklqdq_x,
    punpcklwd_x, pxor_x, qwords_x,
};

verus! {

// ============================================================
// Lane-local rows
// ============================================================

pub fn vpclmulqdq_ymm_x(a: [u128; 2], b: [u128; 2], imm: u8) -> (r: [u128; 2])
    ensures r == vpclmulqdq_ymm_m(a, b, imm)
{
    [pclmulqdq_x(a[0], b[0], imm), pclmulqdq_x(a[1], b[1], imm)]
}

pub fn vpxor_ymm_x(a: [u128; 2], b: [u128; 2]) -> (r: [u128; 2])
    ensures r == vpxor_ymm_m(a, b)
{
    [pxor_x(a[0], b[0]), pxor_x(a[1], b[1])]
}

pub fn vpshufd_ymm_x(a: [u128; 2], imm: u8) -> (r: [u128; 2])
    ensures r == vpshufd_ymm_m(a, imm)
{
    [pshufd_x(a[0], imm), pshufd_x(a[1], imm)]
}

pub fn vpclmulqdq_zmm_x(a: [u128; 4], b: [u128; 4], imm: u8) -> (r: [u128; 4])
    ensures r == vpclmulqdq_zmm_m(a, b, imm)
{
    [
        pclmulqdq_x(a[0], b[0], imm),
        pclmulqdq_x(a[1], b[1], imm),
        pclmulqdq_x(a[2], b[2], imm),
        pclmulqdq_x(a[3], b[3], imm),
    ]
}

pub fn vpxor_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpxor_zmm_m(a, b)
{
    [pxor_x(a[0], b[0]), pxor_x(a[1], b[1]), pxor_x(a[2], b[2]), pxor_x(a[3], b[3])]
}

pub fn vpshufd_zmm_x(a: [u128; 4], imm: u8) -> (r: [u128; 4])
    ensures r == vpshufd_zmm_m(a, imm)
{
    [pshufd_x(a[0], imm), pshufd_x(a[1], imm), pshufd_x(a[2], imm), pshufd_x(a[3], imm)]
}

pub fn vpand_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpand_zmm_m(a, b)
{
    [pand_x(a[0], b[0]), pand_x(a[1], b[1]), pand_x(a[2], b[2]), pand_x(a[3], b[3])]
}

pub fn vpsrlw_zmm_x(a: [u128; 4], count: u8) -> (r: [u128; 4])
    ensures r == vpsrlw_zmm_m(a, count as nat)
{
    [psrlw_x(a[0], count), psrlw_x(a[1], count), psrlw_x(a[2], count), psrlw_x(a[3], count)]
}

pub fn vpshufb_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpshufb_zmm_m(a, b)
{
    [pshufb_x(a[0], b[0]), pshufb_x(a[1], b[1]), pshufb_x(a[2], b[2]), pshufb_x(a[3], b[3])]
}

pub fn vpunpcklbw_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpcklbw_zmm_m(a, b)
{
    [
        punpcklbw_x(a[0], b[0]),
        punpcklbw_x(a[1], b[1]),
        punpcklbw_x(a[2], b[2]),
        punpcklbw_x(a[3], b[3]),
    ]
}

pub fn vpunpckhbw_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpckhbw_zmm_m(a, b)
{
    [
        punpckhbw_x(a[0], b[0]),
        punpckhbw_x(a[1], b[1]),
        punpckhbw_x(a[2], b[2]),
        punpckhbw_x(a[3], b[3]),
    ]
}

pub fn vpunpcklwd_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpcklwd_zmm_m(a, b)
{
    [
        punpcklwd_x(a[0], b[0]),
        punpcklwd_x(a[1], b[1]),
        punpcklwd_x(a[2], b[2]),
        punpcklwd_x(a[3], b[3]),
    ]
}

pub fn vpunpckhwd_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpckhwd_zmm_m(a, b)
{
    [
        punpckhwd_x(a[0], b[0]),
        punpckhwd_x(a[1], b[1]),
        punpckhwd_x(a[2], b[2]),
        punpckhwd_x(a[3], b[3]),
    ]
}

pub fn vpunpckldq_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpckldq_zmm_m(a, b)
{
    [
        punpckldq_x(a[0], b[0]),
        punpckldq_x(a[1], b[1]),
        punpckldq_x(a[2], b[2]),
        punpckldq_x(a[3], b[3]),
    ]
}

pub fn vpunpckhdq_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpckhdq_zmm_m(a, b)
{
    [
        punpckhdq_x(a[0], b[0]),
        punpckhdq_x(a[1], b[1]),
        punpckhdq_x(a[2], b[2]),
        punpckhdq_x(a[3], b[3]),
    ]
}

pub fn vpunpcklqdq_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpcklqdq_zmm_m(a, b)
{
    [
        punpcklqdq_x(a[0], b[0]),
        punpcklqdq_x(a[1], b[1]),
        punpcklqdq_x(a[2], b[2]),
        punpcklqdq_x(a[3], b[3]),
    ]
}

pub fn vpunpckhqdq_zmm_x(a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpunpckhqdq_zmm_m(a, b)
{
    [
        punpckhqdq_x(a[0], b[0]),
        punpckhqdq_x(a[1], b[1]),
        punpckhqdq_x(a[2], b[2]),
        punpckhqdq_x(a[3], b[3]),
    ]
}

// ============================================================
// VPERMQ imm8
// ============================================================

pub fn qword_ymm_x(a: [u128; 2], i: u8) -> (r: u64)
    requires i < 4
    ensures r == qword_ymm(a, i as int)
{
    if i == 0 {
        lo64_x(a[0])
    } else if i == 1 {
        hi64_x(a[0])
    } else if i == 2 {
        lo64_x(a[1])
    } else {
        hi64_x(a[1])
    }
}

pub fn vpermq_ymm_x(a: [u128; 2], imm: u8) -> (r: [u128; 2])
    ensures r == vpermq_ymm_m(a, imm)
{
    assert(imm & 3 < 4 && (imm >> 2) & 3 < 4 && (imm >> 4) & 3 < 4 && (imm >> 6) & 3 < 4)
        by (bit_vector);

    [
        qwords_x(qword_ymm_x(a, imm & 3), qword_ymm_x(a, (imm >> 2) & 3)),
        qwords_x(qword_ymm_x(a, (imm >> 4) & 3), qword_ymm_x(a, (imm >> 6) & 3)),
    ]
}

pub fn vpermq_zmm_x(a: [u128; 4], imm: u8) -> (r: [u128; 4])
    ensures r == vpermq_zmm_m(a, imm)
{
    let lo = vpermq_ymm_x([a[0], a[1]], imm);
    let hi = vpermq_ymm_x([a[2], a[3]], imm);

    [lo[0], lo[1], hi[0], hi[1]]
}

// ============================================================
// VPBLENDD imm8 and VPBLENDMD under a mask
// ============================================================

pub fn blendd_lane_x(a: u128, b: u128, sel: u8) -> (r: u128)
    ensures r == blendd_lane(a, b, sel)
{
    dwords_x(
        if sel & 0x1 == 0 { dword_x(a, 0) } else { dword_x(b, 0) },
        if sel & 0x2 == 0 { dword_x(a, 1) } else { dword_x(b, 1) },
        if sel & 0x4 == 0 { dword_x(a, 2) } else { dword_x(b, 2) },
        if sel & 0x8 == 0 { dword_x(a, 3) } else { dword_x(b, 3) },
    )
}

pub fn vpblendd_ymm_x(a: [u128; 2], b: [u128; 2], imm: u8) -> (r: [u128; 2])
    ensures r == vpblendd_ymm_m(a, b, imm)
{
    [blendd_lane_x(a[0], b[0], imm), blendd_lane_x(a[1], b[1], imm >> 4)]
}

pub fn vpblendmd_zmm_x(k: u16, a: [u128; 4], b: [u128; 4]) -> (r: [u128; 4])
    ensures r == vpblendmd_zmm_m(k, a, b)
{
    [
        blendd_lane_x(a[0], b[0], k as u8),
        blendd_lane_x(a[1], b[1], (k >> 4) as u8),
        blendd_lane_x(a[2], b[2], (k >> 8) as u8),
        blendd_lane_x(a[3], b[3], (k >> 12) as u8),
    ]
}

}
