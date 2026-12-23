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

//! Per-instruction model of the 256- and 512-bit surface of
//! `cfg(avx512)` builds, a register as its 128-bit lanes, low first,
//! per the Intel SDM Vol. 2 (325383, December 2023). Rows are trusted,
//! per TRUSTED_AXIOMS.md, and run against Intel SDE's emulation alone.

use vstd::prelude::*;

use super::sse_t::{
    dword, dwords, hi64, lo64, pand_m, pclmulqdq_m, pshufb_m, pshufd_m, psrlw_m, punpckhbw_m,
    punpckhdq_m, punpckhqdq_m, punpckhwd_m, punpcklbw_m, punpckldq_m, punpcklqdq_m, punpcklwd_m,
    pxor_m, qwords,
};

verus! {

// ============================================================
// Lane-local rows: the SSE row in every 128-bit lane
// ============================================================

pub open spec fn vpclmulqdq_ymm_m(a: [u128; 2], b: [u128; 2], imm: u8) -> [u128; 2] {
    [pclmulqdq_m(a[0], b[0], imm), pclmulqdq_m(a[1], b[1], imm)]
}

pub open spec fn vpxor_ymm_m(a: [u128; 2], b: [u128; 2]) -> [u128; 2] {
    [pxor_m(a[0], b[0]), pxor_m(a[1], b[1])]
}

pub open spec fn vpshufd_ymm_m(a: [u128; 2], imm: u8) -> [u128; 2] {
    [pshufd_m(a[0], imm), pshufd_m(a[1], imm)]
}

pub open spec fn vpclmulqdq_zmm_m(a: [u128; 4], b: [u128; 4], imm: u8) -> [u128; 4] {
    [
        pclmulqdq_m(a[0], b[0], imm),
        pclmulqdq_m(a[1], b[1], imm),
        pclmulqdq_m(a[2], b[2], imm),
        pclmulqdq_m(a[3], b[3], imm),
    ]
}

pub open spec fn vpxor_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [pxor_m(a[0], b[0]), pxor_m(a[1], b[1]), pxor_m(a[2], b[2]), pxor_m(a[3], b[3])]
}

pub open spec fn vpshufd_zmm_m(a: [u128; 4], imm: u8) -> [u128; 4] {
    [pshufd_m(a[0], imm), pshufd_m(a[1], imm), pshufd_m(a[2], imm), pshufd_m(a[3], imm)]
}

pub open spec fn vpand_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [pand_m(a[0], b[0]), pand_m(a[1], b[1]), pand_m(a[2], b[2]), pand_m(a[3], b[3])]
}

pub open spec fn vpsrlw_zmm_m(a: [u128; 4], count: nat) -> [u128; 4] {
    [psrlw_m(a[0], count), psrlw_m(a[1], count), psrlw_m(a[2], count), psrlw_m(a[3], count)]
}

pub open spec fn vpshufb_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [pshufb_m(a[0], b[0]), pshufb_m(a[1], b[1]), pshufb_m(a[2], b[2]), pshufb_m(a[3], b[3])]
}

pub open spec fn vpunpcklbw_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpcklbw_m(a[0], b[0]),
        punpcklbw_m(a[1], b[1]),
        punpcklbw_m(a[2], b[2]),
        punpcklbw_m(a[3], b[3]),
    ]
}

pub open spec fn vpunpckhbw_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpckhbw_m(a[0], b[0]),
        punpckhbw_m(a[1], b[1]),
        punpckhbw_m(a[2], b[2]),
        punpckhbw_m(a[3], b[3]),
    ]
}

pub open spec fn vpunpcklwd_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpcklwd_m(a[0], b[0]),
        punpcklwd_m(a[1], b[1]),
        punpcklwd_m(a[2], b[2]),
        punpcklwd_m(a[3], b[3]),
    ]
}

pub open spec fn vpunpckhwd_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpckhwd_m(a[0], b[0]),
        punpckhwd_m(a[1], b[1]),
        punpckhwd_m(a[2], b[2]),
        punpckhwd_m(a[3], b[3]),
    ]
}

pub open spec fn vpunpckldq_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpckldq_m(a[0], b[0]),
        punpckldq_m(a[1], b[1]),
        punpckldq_m(a[2], b[2]),
        punpckldq_m(a[3], b[3]),
    ]
}

pub open spec fn vpunpckhdq_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpckhdq_m(a[0], b[0]),
        punpckhdq_m(a[1], b[1]),
        punpckhdq_m(a[2], b[2]),
        punpckhdq_m(a[3], b[3]),
    ]
}

pub open spec fn vpunpcklqdq_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpcklqdq_m(a[0], b[0]),
        punpcklqdq_m(a[1], b[1]),
        punpcklqdq_m(a[2], b[2]),
        punpcklqdq_m(a[3], b[3]),
    ]
}

pub open spec fn vpunpckhqdq_zmm_m(a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        punpckhqdq_m(a[0], b[0]),
        punpckhqdq_m(a[1], b[1]),
        punpckhqdq_m(a[2], b[2]),
        punpckhqdq_m(a[3], b[3]),
    ]
}

// ============================================================
// VPERMQ imm8: each quadword of a 256-bit half is the
// quadword of that half its 2-bit field of imm names
// ============================================================

pub open spec fn qword_ymm(a: [u128; 2], i: int) -> u64 {
    if i == 0 {
        lo64(a[0])
    } else if i == 1 {
        hi64(a[0])
    } else if i == 2 {
        lo64(a[1])
    } else {
        hi64(a[1])
    }
}

pub open spec fn vpermq_ymm_m(a: [u128; 2], imm: u8) -> [u128; 2] {
    [
        qwords(qword_ymm(a, (imm & 3) as int), qword_ymm(a, ((imm >> 2) & 3) as int)),
        qwords(qword_ymm(a, ((imm >> 4) & 3) as int), qword_ymm(a, ((imm >> 6) & 3) as int)),
    ]
}

pub open spec fn vpermq_zmm_m(a: [u128; 4], imm: u8) -> [u128; 4] {
    let lo = vpermq_ymm_m([a[0], a[1]], imm);
    let hi = vpermq_ymm_m([a[2], a[3]], imm);

    [lo[0], lo[1], hi[0], hi[1]]
}

// ============================================================
// VPBLENDD imm8 and VPBLENDMD under a mask: doubleword i is
// the second source's where bit i is set, the first's elsewhere
// ============================================================

pub open spec fn blendd_lane(a: u128, b: u128, sel: u8) -> u128 {
    dwords(
        if sel & 0x1 == 0 { dword(a, 0) } else { dword(b, 0) },
        if sel & 0x2 == 0 { dword(a, 1) } else { dword(b, 1) },
        if sel & 0x4 == 0 { dword(a, 2) } else { dword(b, 2) },
        if sel & 0x8 == 0 { dword(a, 3) } else { dword(b, 3) },
    )
}

pub open spec fn vpblendd_ymm_m(a: [u128; 2], b: [u128; 2], imm: u8) -> [u128; 2] {
    [blendd_lane(a[0], b[0], imm), blendd_lane(a[1], b[1], imm >> 4)]
}

pub open spec fn vpblendmd_zmm_m(k: u16, a: [u128; 4], b: [u128; 4]) -> [u128; 4] {
    [
        blendd_lane(a[0], b[0], k as u8),
        blendd_lane(a[1], b[1], (k >> 4) as u8),
        blendd_lane(a[2], b[2], (k >> 8) as u8),
        blendd_lane(a[3], b[3], (k >> 12) as u8),
    ]
}

}
