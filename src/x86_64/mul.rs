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

//! Flat GF(2^128) multiplies across 128-bit lanes: schoolbook and the
//! 0x86 fold. Karatsuba saves a product and adds two shuffles, and on
//! Intel a zmm shuffle needs port 5 as the multiply does.

use crate::constants;
use core::arch::x86_64::*;
use core::mem::transmute;

const _: () = assert!(constants::POLY_128 == 0x87, "verus twins hardcode R = 0x87");

/// Multiplies each 128-bit lane of `a` by the same lane of `b` in flat GF(2^128).
#[inline(always)]
pub(crate) fn mul_flat_128x2(a: __m256i, b: __m256i) -> __m256i {
    // SAFETY:
    // cfg(avx512) builds enable avx2 and vpclmulqdq;
    // [u128; 2] and __m256i are 32 bytes, every pattern valid.
    unsafe {
        let k: __m256i = transmute([constants::POLY_128 ^ 1; 2]);

        let d0 = _mm256_clmulepi64_epi128::<0x00>(a, b);
        let d2 = _mm256_clmulepi64_epi128::<0x11>(a, b);
        let x0 = _mm256_clmulepi64_epi128::<0x10>(a, b);
        let x1 = _mm256_clmulepi64_epi128::<0x01>(a, b);

        let top = _mm256_clmulepi64_epi128::<0x01>(d2, k);
        let u = _mm256_xor_si256(_mm256_xor_si256(x0, x1), top);

        let v = _mm256_xor_si256(d2, _mm256_shuffle_epi32::<0x4e>(u));
        let low = _mm256_clmulepi64_epi128::<0x00>(v, k);

        _mm256_xor_si256(_mm256_xor_si256(d0, v), low)
    }
}

/// Multiplies each 128-bit lane of `a` by the same lane of `b` in flat GF(2^128).
#[inline(always)]
pub(crate) fn mul_flat_128x4(a: __m512i, b: __m512i) -> __m512i {
    // SAFETY:
    // cfg(avx512) builds enable avx512f and vpclmulqdq;
    // [u128; 4] and __m512i are 64 bytes, every pattern valid.
    unsafe {
        let k: __m512i = transmute([constants::POLY_128 ^ 1; 4]);

        let d0 = _mm512_clmulepi64_epi128::<0x00>(a, b);
        let d2 = _mm512_clmulepi64_epi128::<0x11>(a, b);
        let x0 = _mm512_clmulepi64_epi128::<0x10>(a, b);
        let x1 = _mm512_clmulepi64_epi128::<0x01>(a, b);

        let top = _mm512_clmulepi64_epi128::<0x01>(d2, k);
        let u = _mm512_xor_si512(_mm512_xor_si512(x0, x1), top);

        let v = _mm512_xor_si512(d2, _mm512_shuffle_epi32::<0x4e>(u));
        let low = _mm512_clmulepi64_epi128::<0x00>(v, k);

        _mm512_xor_si512(_mm512_xor_si512(d0, v), low)
    }
}
