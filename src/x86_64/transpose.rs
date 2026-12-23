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

//! Lane transposes.

use core::arch::x86_64::*;

/// Transposes a 16×16 byte matrix through four unpack phases.
#[inline(always)]
pub(crate) fn transpose_16x16(r: &[__m128i; 16]) -> [__m128i; 16] {
    // SAFETY:
    // SSE2 is baseline on x86_64;
    // the unpacks permute lanes only.
    unsafe {
        // Phase 1:
        // unpack u8, two rows per register
        let a0 = _mm_unpacklo_epi8(r[0], r[1]);
        let a1 = _mm_unpackhi_epi8(r[0], r[1]);
        let a2 = _mm_unpacklo_epi8(r[2], r[3]);
        let a3 = _mm_unpackhi_epi8(r[2], r[3]);
        let a4 = _mm_unpacklo_epi8(r[4], r[5]);
        let a5 = _mm_unpackhi_epi8(r[4], r[5]);
        let a6 = _mm_unpacklo_epi8(r[6], r[7]);
        let a7 = _mm_unpackhi_epi8(r[6], r[7]);
        let a8 = _mm_unpacklo_epi8(r[8], r[9]);
        let a9 = _mm_unpackhi_epi8(r[8], r[9]);
        let a10 = _mm_unpacklo_epi8(r[10], r[11]);
        let a11 = _mm_unpackhi_epi8(r[10], r[11]);
        let a12 = _mm_unpacklo_epi8(r[12], r[13]);
        let a13 = _mm_unpackhi_epi8(r[12], r[13]);
        let a14 = _mm_unpacklo_epi8(r[14], r[15]);
        let a15 = _mm_unpackhi_epi8(r[14], r[15]);

        // Phase 2:
        // unpack u16, four rows per register
        let b0 = _mm_unpacklo_epi16(a0, a2);
        let b1 = _mm_unpackhi_epi16(a0, a2);
        let b2 = _mm_unpacklo_epi16(a1, a3);
        let b3 = _mm_unpackhi_epi16(a1, a3);
        let b4 = _mm_unpacklo_epi16(a4, a6);
        let b5 = _mm_unpackhi_epi16(a4, a6);
        let b6 = _mm_unpacklo_epi16(a5, a7);
        let b7 = _mm_unpackhi_epi16(a5, a7);
        let b8 = _mm_unpacklo_epi16(a8, a10);
        let b9 = _mm_unpackhi_epi16(a8, a10);
        let b10 = _mm_unpacklo_epi16(a9, a11);
        let b11 = _mm_unpackhi_epi16(a9, a11);
        let b12 = _mm_unpacklo_epi16(a12, a14);
        let b13 = _mm_unpackhi_epi16(a12, a14);
        let b14 = _mm_unpacklo_epi16(a13, a15);
        let b15 = _mm_unpackhi_epi16(a13, a15);

        // Phase 3:
        // unpack u32, eight rows per register
        let c0 = _mm_unpacklo_epi32(b0, b4);
        let c1 = _mm_unpackhi_epi32(b0, b4);
        let c2 = _mm_unpacklo_epi32(b1, b5);
        let c3 = _mm_unpackhi_epi32(b1, b5);
        let c4 = _mm_unpacklo_epi32(b2, b6);
        let c5 = _mm_unpackhi_epi32(b2, b6);
        let c6 = _mm_unpacklo_epi32(b3, b7);
        let c7 = _mm_unpackhi_epi32(b3, b7);
        let c8 = _mm_unpacklo_epi32(b8, b12);
        let c9 = _mm_unpackhi_epi32(b8, b12);
        let c10 = _mm_unpacklo_epi32(b9, b13);
        let c11 = _mm_unpackhi_epi32(b9, b13);
        let c12 = _mm_unpacklo_epi32(b10, b14);
        let c13 = _mm_unpackhi_epi32(b10, b14);
        let c14 = _mm_unpacklo_epi32(b11, b15);
        let c15 = _mm_unpackhi_epi32(b11, b15);

        // Phase 4:
        // unpack u64, one column per register
        [
            _mm_unpacklo_epi64(c0, c8),
            _mm_unpackhi_epi64(c0, c8),
            _mm_unpacklo_epi64(c1, c9),
            _mm_unpackhi_epi64(c1, c9),
            _mm_unpacklo_epi64(c2, c10),
            _mm_unpackhi_epi64(c2, c10),
            _mm_unpacklo_epi64(c3, c11),
            _mm_unpackhi_epi64(c3, c11),
            _mm_unpacklo_epi64(c4, c12),
            _mm_unpackhi_epi64(c4, c12),
            _mm_unpacklo_epi64(c5, c13),
            _mm_unpackhi_epi64(c5, c13),
            _mm_unpacklo_epi64(c6, c14),
            _mm_unpackhi_epi64(c6, c14),
            _mm_unpacklo_epi64(c7, c15),
            _mm_unpackhi_epi64(c7, c15),
        ]
    }
}

/// Transposes a 16×16 byte matrix in each 128-bit lane
/// through four unpack phases.
#[cfg(all(avx512, not(feature = "table-math")))]
#[inline(always)]
pub(crate) fn transpose_16x16x4(r: &[__m512i; 16]) -> [__m512i; 16] {
    // SAFETY:
    // cfg(avx512) builds enable avx512f and avx512bw;
    // the unpacks permute lanes only.
    unsafe {
        // Phase 1:
        // unpack u8, two rows per register
        let a0 = _mm512_unpacklo_epi8(r[0], r[1]);
        let a1 = _mm512_unpackhi_epi8(r[0], r[1]);
        let a2 = _mm512_unpacklo_epi8(r[2], r[3]);
        let a3 = _mm512_unpackhi_epi8(r[2], r[3]);
        let a4 = _mm512_unpacklo_epi8(r[4], r[5]);
        let a5 = _mm512_unpackhi_epi8(r[4], r[5]);
        let a6 = _mm512_unpacklo_epi8(r[6], r[7]);
        let a7 = _mm512_unpackhi_epi8(r[6], r[7]);
        let a8 = _mm512_unpacklo_epi8(r[8], r[9]);
        let a9 = _mm512_unpackhi_epi8(r[8], r[9]);
        let a10 = _mm512_unpacklo_epi8(r[10], r[11]);
        let a11 = _mm512_unpackhi_epi8(r[10], r[11]);
        let a12 = _mm512_unpacklo_epi8(r[12], r[13]);
        let a13 = _mm512_unpackhi_epi8(r[12], r[13]);
        let a14 = _mm512_unpacklo_epi8(r[14], r[15]);
        let a15 = _mm512_unpackhi_epi8(r[14], r[15]);

        // Phase 2:
        // unpack u16, four rows per register
        let b0 = _mm512_unpacklo_epi16(a0, a2);
        let b1 = _mm512_unpackhi_epi16(a0, a2);
        let b2 = _mm512_unpacklo_epi16(a1, a3);
        let b3 = _mm512_unpackhi_epi16(a1, a3);
        let b4 = _mm512_unpacklo_epi16(a4, a6);
        let b5 = _mm512_unpackhi_epi16(a4, a6);
        let b6 = _mm512_unpacklo_epi16(a5, a7);
        let b7 = _mm512_unpackhi_epi16(a5, a7);
        let b8 = _mm512_unpacklo_epi16(a8, a10);
        let b9 = _mm512_unpackhi_epi16(a8, a10);
        let b10 = _mm512_unpacklo_epi16(a9, a11);
        let b11 = _mm512_unpackhi_epi16(a9, a11);
        let b12 = _mm512_unpacklo_epi16(a12, a14);
        let b13 = _mm512_unpackhi_epi16(a12, a14);
        let b14 = _mm512_unpacklo_epi16(a13, a15);
        let b15 = _mm512_unpackhi_epi16(a13, a15);

        // Phase 3:
        // unpack u32, eight rows per register
        let c0 = _mm512_unpacklo_epi32(b0, b4);
        let c1 = _mm512_unpackhi_epi32(b0, b4);
        let c2 = _mm512_unpacklo_epi32(b1, b5);
        let c3 = _mm512_unpackhi_epi32(b1, b5);
        let c4 = _mm512_unpacklo_epi32(b2, b6);
        let c5 = _mm512_unpackhi_epi32(b2, b6);
        let c6 = _mm512_unpacklo_epi32(b3, b7);
        let c7 = _mm512_unpackhi_epi32(b3, b7);
        let c8 = _mm512_unpacklo_epi32(b8, b12);
        let c9 = _mm512_unpackhi_epi32(b8, b12);
        let c10 = _mm512_unpacklo_epi32(b9, b13);
        let c11 = _mm512_unpackhi_epi32(b9, b13);
        let c12 = _mm512_unpacklo_epi32(b10, b14);
        let c13 = _mm512_unpackhi_epi32(b10, b14);
        let c14 = _mm512_unpacklo_epi32(b11, b15);
        let c15 = _mm512_unpackhi_epi32(b11, b15);

        // Phase 4:
        // unpack u64, one column per register
        [
            _mm512_unpacklo_epi64(c0, c8),
            _mm512_unpackhi_epi64(c0, c8),
            _mm512_unpacklo_epi64(c1, c9),
            _mm512_unpackhi_epi64(c1, c9),
            _mm512_unpacklo_epi64(c2, c10),
            _mm512_unpackhi_epi64(c2, c10),
            _mm512_unpacklo_epi64(c3, c11),
            _mm512_unpackhi_epi64(c3, c11),
            _mm512_unpacklo_epi64(c4, c12),
            _mm512_unpackhi_epi64(c4, c12),
            _mm512_unpacklo_epi64(c5, c13),
            _mm512_unpackhi_epi64(c5, c13),
            _mm512_unpacklo_epi64(c6, c14),
            _mm512_unpackhi_epi64(c6, c14),
            _mm512_unpacklo_epi64(c7, c15),
            _mm512_unpackhi_epi64(c7, c15),
        ]
    }
}
