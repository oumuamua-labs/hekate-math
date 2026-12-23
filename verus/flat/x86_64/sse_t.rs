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

//! Per-instruction model of the x86_64 SSE surface the flat path
//! uses. A row transcribes the Operation section of its instruction
//! in the Intel SDM Vol. 2 (325383, December 2023) and is trusted, per
//! TRUSTED_AXIOMS.md. `verus/exec/rows_x86_64.rs` runs each row's exec
//! copy against its intrinsic on the CI runners, GF2P8MULB in Intel SDE.

use vstd::prelude::*;

verus! {

// ============================================================
// PCLMULQDQ: carry-less multiplication quadword
// ============================================================

pub open spec fn bit64(x: u64, i: int) -> bool {
    0 <= i < 64 && (x >> (i as u64)) & 1 == 1
}

/// Folds `TEMP1[j] and TEMP2[i - j]` by xor over
/// `lo <= j < hi`: `TmpB[i]` after the inner loop of the
/// Operation section (PCLMULQDQ, SDM Vol. 2B).
pub open spec fn pclmul_tmp(t1: u64, t2: u64, i: int, lo: int, hi: int) -> bool
    decreases hi - lo
{
    if hi <= lo {
        false
    } else {
        pclmul_tmp(t1, t2, i, lo, hi - 1) != (bit64(t1, hi - 1) && bit64(t2, i - (hi - 1)))
    }
}

/// Gives `DEST[i]`: `j` runs 0 to `i` for `i` up to 63 (the
/// first term is the loop's initial value), `i - 63` to 63 for
/// `i` up to 126, and `DEST[127] := 0`.
pub open spec fn pclmul_dest_bit(t1: u64, t2: u64, i: int) -> bool {
    if i < 64 {
        pclmul_tmp(t1, t2, i, 0, i + 1)
    } else if i < 127 {
        pclmul_tmp(t1, t2, i, i - 63, 64)
    } else {
        false
    }
}

pub open spec fn pclmul_dest(t1: u64, t2: u64, n: int) -> u128
    decreases n
{
    if n <= 0 {
        0
    } else if pclmul_dest_bit(t1, t2, n - 1) {
        pclmul_dest(t1, t2, n - 1) | (1u128 << ((n - 1) as u128))
    } else {
        pclmul_dest(t1, t2, n - 1)
    }
}

pub open spec fn pclmulqdq_m(a: u128, b: u128, imm: u8) -> u128 {
    let t1 = if imm & 0x01 == 0 { lo64(a) } else { hi64(a) };
    let t2 = if imm & 0x10 == 0 { lo64(b) } else { hi64(b) };

    pclmul_dest(t1, t2, 128)
}

// ============================================================
// Logic and shifts
// ============================================================

pub open spec fn pxor_m(a: u128, b: u128) -> u128 {
    a ^ b
}

pub open spec fn pand_m(a: u128, b: u128) -> u128 {
    a & b
}

pub open spec fn psrldq_m(a: u128, count: nat) -> u128 {
    if count > 15 {
        0
    } else {
        a >> ((8 * count) as u128)
    }
}

pub open spec fn psrlq_m(a: u128, count: nat) -> u128 {
    if count > 63 {
        0
    } else {
        qwords(lo64(a) >> (count as u64), hi64(a) >> (count as u64))
    }
}

pub open spec fn psrld_m(a: u128, count: nat) -> u128 {
    if count > 31 {
        0
    } else {
        dwords(
            dword(a, 0) >> (count as u32),
            dword(a, 1) >> (count as u32),
            dword(a, 2) >> (count as u32),
            dword(a, 3) >> (count as u32),
        )
    }
}

pub open spec fn pslld_m(a: u128, count: nat) -> u128 {
    if count > 31 {
        0
    } else {
        dwords(
            dword(a, 0) << (count as u32),
            dword(a, 1) << (count as u32),
            dword(a, 2) << (count as u32),
            dword(a, 3) << (count as u32),
        )
    }
}

pub open spec fn psrlw_m(a: u128, count: nat) -> u128 {
    if count > 15 {
        0
    } else {
        words(
            word(a, 0) >> (count as u16),
            word(a, 1) >> (count as u16),
            word(a, 2) >> (count as u16),
            word(a, 3) >> (count as u16),
            word(a, 4) >> (count as u16),
            word(a, 5) >> (count as u16),
            word(a, 6) >> (count as u16),
            word(a, 7) >> (count as u16),
        )
    }
}

pub open spec fn psllw_m(a: u128, count: nat) -> u128 {
    if count > 15 {
        0
    } else {
        words(
            word(a, 0) << (count as u16),
            word(a, 1) << (count as u16),
            word(a, 2) << (count as u16),
            word(a, 3) << (count as u16),
            word(a, 4) << (count as u16),
            word(a, 5) << (count as u16),
            word(a, 6) << (count as u16),
            word(a, 7) << (count as u16),
        )
    }
}

// ============================================================
// MOVQ and MOVD by destination
// ============================================================

pub open spec fn movq_xmm_m(x: u64) -> u128 {
    x as u128
}

pub open spec fn movq_r64_m(a: u128) -> u64 {
    lo64(a)
}

pub open spec fn movd_xmm_m(x: u32) -> u128 {
    x as u128
}

pub open spec fn movd_r32_m(a: u128) -> u32 {
    dword(a, 0)
}

// ============================================================
// Lane rearrangement
// ============================================================

pub open spec fn punpcklbw_m(a: u128, b: u128) -> u128 {
    bytes(
        byte(a, 0),
        byte(b, 0),
        byte(a, 1),
        byte(b, 1),
        byte(a, 2),
        byte(b, 2),
        byte(a, 3),
        byte(b, 3),
        byte(a, 4),
        byte(b, 4),
        byte(a, 5),
        byte(b, 5),
        byte(a, 6),
        byte(b, 6),
        byte(a, 7),
        byte(b, 7),
    )
}

pub open spec fn punpckhbw_m(a: u128, b: u128) -> u128 {
    bytes(
        byte(a, 8),
        byte(b, 8),
        byte(a, 9),
        byte(b, 9),
        byte(a, 10),
        byte(b, 10),
        byte(a, 11),
        byte(b, 11),
        byte(a, 12),
        byte(b, 12),
        byte(a, 13),
        byte(b, 13),
        byte(a, 14),
        byte(b, 14),
        byte(a, 15),
        byte(b, 15),
    )
}

pub open spec fn punpcklwd_m(a: u128, b: u128) -> u128 {
    words(
        word(a, 0),
        word(b, 0),
        word(a, 1),
        word(b, 1),
        word(a, 2),
        word(b, 2),
        word(a, 3),
        word(b, 3),
    )
}

pub open spec fn punpckhwd_m(a: u128, b: u128) -> u128 {
    words(
        word(a, 4),
        word(b, 4),
        word(a, 5),
        word(b, 5),
        word(a, 6),
        word(b, 6),
        word(a, 7),
        word(b, 7),
    )
}

pub open spec fn punpckldq_m(a: u128, b: u128) -> u128 {
    dwords(dword(a, 0), dword(b, 0), dword(a, 1), dword(b, 1))
}

pub open spec fn punpckhdq_m(a: u128, b: u128) -> u128 {
    dwords(dword(a, 2), dword(b, 2), dword(a, 3), dword(b, 3))
}

pub open spec fn punpcklqdq_m(a: u128, b: u128) -> u128 {
    qwords(lo64(a), lo64(b))
}

pub open spec fn punpckhqdq_m(a: u128, b: u128) -> u128 {
    qwords(hi64(a), hi64(b))
}

pub open spec fn shufps_m(a: u128, b: u128, imm: u8) -> u128 {
    dwords(
        dword(a, (imm & 3) as int),
        dword(a, ((imm >> 2) & 3) as int),
        dword(b, ((imm >> 4) & 3) as int),
        dword(b, ((imm >> 6) & 3) as int),
    )
}

pub open spec fn pshufd_m(a: u128, imm: u8) -> u128 {
    dwords(
        dword(a, (imm & 3) as int),
        dword(a, ((imm >> 2) & 3) as int),
        dword(a, ((imm >> 4) & 3) as int),
        dword(a, ((imm >> 6) & 3) as int),
    )
}

pub open spec fn pblendw_m(a: u128, b: u128, imm: u8) -> u128 {
    words(
        if imm & 0x01 == 0 { word(a, 0) } else { word(b, 0) },
        if imm & 0x02 == 0 { word(a, 1) } else { word(b, 1) },
        if imm & 0x04 == 0 { word(a, 2) } else { word(b, 2) },
        if imm & 0x08 == 0 { word(a, 3) } else { word(b, 3) },
        if imm & 0x10 == 0 { word(a, 4) } else { word(b, 4) },
        if imm & 0x20 == 0 { word(a, 5) } else { word(b, 5) },
        if imm & 0x40 == 0 { word(a, 6) } else { word(b, 6) },
        if imm & 0x80 == 0 { word(a, 7) } else { word(b, 7) },
    )
}

pub open spec fn pshufb_lane(a: u128, sel: u8) -> u8 {
    if sel & 0x80 != 0 {
        0
    } else {
        byte(a, (sel & 0x0f) as int)
    }
}

pub open spec fn pshufb_m(a: u128, b: u128) -> u128 {
    bytes(
        pshufb_lane(a, byte(b, 0)),
        pshufb_lane(a, byte(b, 1)),
        pshufb_lane(a, byte(b, 2)),
        pshufb_lane(a, byte(b, 3)),
        pshufb_lane(a, byte(b, 4)),
        pshufb_lane(a, byte(b, 5)),
        pshufb_lane(a, byte(b, 6)),
        pshufb_lane(a, byte(b, 7)),
        pshufb_lane(a, byte(b, 8)),
        pshufb_lane(a, byte(b, 9)),
        pshufb_lane(a, byte(b, 10)),
        pshufb_lane(a, byte(b, 11)),
        pshufb_lane(a, byte(b, 12)),
        pshufb_lane(a, byte(b, 13)),
        pshufb_lane(a, byte(b, 14)),
        pshufb_lane(a, byte(b, 15)),
    )
}

// ============================================================
// GF2P8MULB: each byte is the product of the sources' bytes
// in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, the two loops
// of gf2p8mul_byte in its Operation section unrolled
// ============================================================

pub open spec fn gf2p8_tword(x: u8, y: u8) -> u16 {
    let s = x as u16;

    let t = 0u16;
    let t = if y & 0x01 != 0 { t ^ s } else { t };
    let t = if y & 0x02 != 0 { t ^ (s << 1) } else { t };
    let t = if y & 0x04 != 0 { t ^ (s << 2) } else { t };
    let t = if y & 0x08 != 0 { t ^ (s << 3) } else { t };
    let t = if y & 0x10 != 0 { t ^ (s << 4) } else { t };
    let t = if y & 0x20 != 0 { t ^ (s << 5) } else { t };
    let t = if y & 0x40 != 0 { t ^ (s << 6) } else { t };

    if y & 0x80 != 0 { t ^ (s << 7) } else { t }
}

pub open spec fn gf2p8_reduce(t: u16) -> u16 {
    let t = if t & 0x4000 != 0 { t ^ (0x11bu16 << 6) } else { t };
    let t = if t & 0x2000 != 0 { t ^ (0x11bu16 << 5) } else { t };
    let t = if t & 0x1000 != 0 { t ^ (0x11bu16 << 4) } else { t };
    let t = if t & 0x0800 != 0 { t ^ (0x11bu16 << 3) } else { t };
    let t = if t & 0x0400 != 0 { t ^ (0x11bu16 << 2) } else { t };
    let t = if t & 0x0200 != 0 { t ^ (0x11bu16 << 1) } else { t };

    if t & 0x0100 != 0 { t ^ 0x11bu16 } else { t }
}

pub open spec fn gf2p8mul_byte(x: u8, y: u8) -> u8 {
    gf2p8_reduce(gf2p8_tword(x, y)) as u8
}

pub open spec fn gf2p8mulb_m(a: u128, b: u128) -> u128 {
    bytes(
        gf2p8mul_byte(byte(a, 0), byte(b, 0)),
        gf2p8mul_byte(byte(a, 1), byte(b, 1)),
        gf2p8mul_byte(byte(a, 2), byte(b, 2)),
        gf2p8mul_byte(byte(a, 3), byte(b, 3)),
        gf2p8mul_byte(byte(a, 4), byte(b, 4)),
        gf2p8mul_byte(byte(a, 5), byte(b, 5)),
        gf2p8mul_byte(byte(a, 6), byte(b, 6)),
        gf2p8mul_byte(byte(a, 7), byte(b, 7)),
        gf2p8mul_byte(byte(a, 8), byte(b, 8)),
        gf2p8mul_byte(byte(a, 9), byte(b, 9)),
        gf2p8mul_byte(byte(a, 10), byte(b, 10)),
        gf2p8mul_byte(byte(a, 11), byte(b, 11)),
        gf2p8mul_byte(byte(a, 12), byte(b, 12)),
        gf2p8mul_byte(byte(a, 13), byte(b, 13)),
        gf2p8mul_byte(byte(a, 14), byte(b, 14)),
        gf2p8mul_byte(byte(a, 15), byte(b, 15)),
    )
}

// ============================================================
// Packs with unsigned saturation:
// the source lane compares as a signed integer
// ============================================================

pub open spec fn sat_u16(d: u32) -> u16 {
    if d >= 0x8000_0000 {
        0
    } else if d > 0xffff {
        0xffff
    } else {
        d as u16
    }
}

pub open spec fn packusdw_m(a: u128, b: u128) -> u128 {
    words(
        sat_u16(dword(a, 0)),
        sat_u16(dword(a, 1)),
        sat_u16(dword(a, 2)),
        sat_u16(dword(a, 3)),
        sat_u16(dword(b, 0)),
        sat_u16(dword(b, 1)),
        sat_u16(dword(b, 2)),
        sat_u16(dword(b, 3)),
    )
}

pub open spec fn sat_u8(w: u16) -> u8 {
    if w >= 0x8000 {
        0
    } else if w > 0xff {
        0xff
    } else {
        w as u8
    }
}

pub open spec fn packuswb_m(a: u128, b: u128) -> u128 {
    bytes(
        sat_u8(word(a, 0)),
        sat_u8(word(a, 1)),
        sat_u8(word(a, 2)),
        sat_u8(word(a, 3)),
        sat_u8(word(a, 4)),
        sat_u8(word(a, 5)),
        sat_u8(word(a, 6)),
        sat_u8(word(a, 7)),
        sat_u8(word(b, 0)),
        sat_u8(word(b, 1)),
        sat_u8(word(b, 2)),
        sat_u8(word(b, 3)),
        sat_u8(word(b, 4)),
        sat_u8(word(b, 5)),
        sat_u8(word(b, 6)),
        sat_u8(word(b, 7)),
    )
}

// ============================================================
// The register view: a u128, quadword 0 in bits 63:0
// ============================================================

pub open spec fn lo64(x: u128) -> u64 {
    x as u64
}

pub open spec fn hi64(x: u128) -> u64 {
    (x >> 64) as u64
}

pub open spec fn qwords(lo: u64, hi: u64) -> u128 {
    (lo as u128) | ((hi as u128) << 64)
}

pub open spec fn dword(a: u128, i: int) -> u32 {
    if i == 0 {
        a as u32
    } else if i == 1 {
        (a >> 32) as u32
    } else if i == 2 {
        (a >> 64) as u32
    } else {
        (a >> 96) as u32
    }
}

pub open spec fn dwords(d0: u32, d1: u32, d2: u32, d3: u32) -> u128 {
    qwords((d0 as u64) | ((d1 as u64) << 32), (d2 as u64) | ((d3 as u64) << 32))
}

pub open spec fn word(a: u128, i: int) -> u16 {
    if i == 0 {
        a as u16
    } else if i == 1 {
        (a >> 16) as u16
    } else if i == 2 {
        (a >> 32) as u16
    } else if i == 3 {
        (a >> 48) as u16
    } else if i == 4 {
        (a >> 64) as u16
    } else if i == 5 {
        (a >> 80) as u16
    } else if i == 6 {
        (a >> 96) as u16
    } else {
        (a >> 112) as u16
    }
}

pub open spec fn words(
    w0: u16,
    w1: u16,
    w2: u16,
    w3: u16,
    w4: u16,
    w5: u16,
    w6: u16,
    w7: u16,
) -> u128 {
    dwords(
        (w0 as u32) | ((w1 as u32) << 16),
        (w2 as u32) | ((w3 as u32) << 16),
        (w4 as u32) | ((w5 as u32) << 16),
        (w6 as u32) | ((w7 as u32) << 16),
    )
}

pub open spec fn byte(a: u128, i: int) -> u8 {
    if i == 0 {
        a as u8
    } else if i == 1 {
        (a >> 8) as u8
    } else if i == 2 {
        (a >> 16) as u8
    } else if i == 3 {
        (a >> 24) as u8
    } else if i == 4 {
        (a >> 32) as u8
    } else if i == 5 {
        (a >> 40) as u8
    } else if i == 6 {
        (a >> 48) as u8
    } else if i == 7 {
        (a >> 56) as u8
    } else if i == 8 {
        (a >> 64) as u8
    } else if i == 9 {
        (a >> 72) as u8
    } else if i == 10 {
        (a >> 80) as u8
    } else if i == 11 {
        (a >> 88) as u8
    } else if i == 12 {
        (a >> 96) as u8
    } else if i == 13 {
        (a >> 104) as u8
    } else if i == 14 {
        (a >> 112) as u8
    } else {
        (a >> 120) as u8
    }
}

pub open spec fn bytes(
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    b4: u8,
    b5: u8,
    b6: u8,
    b7: u8,
    b8: u8,
    b9: u8,
    b10: u8,
    b11: u8,
    b12: u8,
    b13: u8,
    b14: u8,
    b15: u8,
) -> u128 {
    words(
        (b0 as u16) | ((b1 as u16) << 8),
        (b2 as u16) | ((b3 as u16) << 8),
        (b4 as u16) | ((b5 as u16) << 8),
        (b6 as u16) | ((b7 as u16) << 8),
        (b8 as u16) | ((b9 as u16) << 8),
        (b10 as u16) | ((b11 as u16) << 8),
        (b12 as u16) | ((b13 as u16) << 8),
        (b14 as u16) | ((b15 as u16) << 8),
    )
}

}
