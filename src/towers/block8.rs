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

//! GF(2^8), the AES field modulo x^8 + x^4 + x^3 + x + 1
//! in both bases, and the aarch64 and x86_64 kernels.

use crate::constants::FLAT_TO_TOWER_BIT_MASKS_8;
use crate::hardware::lanes_from_bits;
#[cfg(any(target_arch = "aarch64", pclmul))]
use crate::packable::scatter_lanes;
use crate::towers::bit::Bit;
use crate::{
    BinaryFieldExtras, CanonicalDeserialize, CanonicalSerialize, Flat, HardwareField,
    PackableField, PackedFlat, TowerField, constants,
};
use core::ops::{Add, AddAssign, BitXor, Mul, MulAssign, Sub, SubAssign};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[cfg(not(feature = "table-math"))]
#[repr(align(64))]
struct CtConvertBasisU8<const N: usize>([u8; N]);

#[cfg(not(feature = "table-math"))]
static TOWER_TO_FLAT_BASIS_8: CtConvertBasisU8<8> =
    CtConvertBasisU8(constants::RAW_TOWER_TO_FLAT_8);

#[cfg(not(feature = "table-math"))]
static FLAT_TO_TOWER_BASIS_8: CtConvertBasisU8<8> =
    CtConvertBasisU8(constants::RAW_FLAT_TO_TOWER_8);

// ============================================================
// Precomputed Lookup Tables for GF(2^8) arithmetic.
// Polynomial: x^8 + x^4 + x^3 + x + 1 (0x11B) [AES Standard]
// Generator: 3 (x + 1)
// ============================================================

/// Exponentiation Table: g^i
/// Maps index i -> value inside the field.
/// Range: [0..255].
/// `EXP_TABLE[0]` == 1 and `EXP_TABLE[255]` == 1.
#[cfg(feature = "table-math")]
const EXP_TABLE: [u8; 256] = generate_exp_table();

/// Logarithm Table: log_g(x)
/// Maps value x -> power i such that g^i = x.
/// Range: LOG_TABLE[1..=255] contain values 0..254.
/// `LOG_TABLE[0]` is 0 (undefined).
#[cfg(feature = "table-math")]
const LOG_TABLE: [u8; 256] = generate_log_table();

#[cfg(feature = "table-math")]
const TAU_TABLE: [u8; 256] = generate_tau_table();

/// GF(2^8) in the tower basis: bit i is the coefficient of x^i
/// modulo x^8 + x^4 + x^3 + x + 1, as in AES (FIPS-197 §4.2).
/// The flat basis has the same modulus, and φ(a) = a^32.
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize, Zeroize)]
#[repr(transparent)]
pub struct Block8(pub u8);

impl Block8 {
    /// Builds the element from its tower-basis byte `val`.
    pub const fn new(val: u8) -> Self {
        Self(val)
    }

    /// Returns `self^2`; squaring is additive in characteristic 2.
    #[inline(always)]
    pub fn square(self) -> Self {
        #[cfg(feature = "table-math")]
        {
            if self.0 == 0 {
                return Self::ZERO;
            }

            let k = (LOG_TABLE[self.0 as usize] as usize) << 1;
            let idx = if k >= 255 { k - 255 } else { k };

            Self(EXP_TABLE[idx])
        }

        #[cfg(not(feature = "table-math"))]
        {
            // Carryless square (bit spread), then fold the
            // high half twice by 0x1b (= x^4 + x^3 + x + 1).
            let mut s = self.0 as u16;
            s = (s | (s << 4)) & 0x0f0f;
            s = (s | (s << 2)) & 0x3333;
            s = (s | (s << 1)) & 0x5555;

            let hi = s >> 8;
            let s = (s & 0x00ff) ^ (hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4));

            let hi = s >> 8;

            Block8(((s & 0x00ff) ^ (hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4))) as u8)
        }
    }

    #[inline(always)]
    pub(crate) fn mul_tau(self) -> Self {
        #[cfg(feature = "table-math")]
        {
            Block8(TAU_TABLE[self.0 as usize])
        }

        #[cfg(not(feature = "table-math"))]
        {
            Block8(mul_tau_fold(self.0))
        }
    }
}

impl TowerField for Block8 {
    const BITS: usize = 8;
    const ZERO: Self = Block8(0);
    const ONE: Self = Block8(1);

    const EXTENSION_TAU: Self = Block8(0x20);

    fn invert(&self) -> Self {
        #[cfg(feature = "table-math")]
        {
            if self.0 == 0 {
                return Self::ZERO;
            }

            let i = LOG_TABLE[self.0 as usize] as usize;
            Block8(EXP_TABLE[255 - i])
        }

        #[cfg(not(feature = "table-math"))]
        {
            // Fermat's Little Theorem:
            // a^-1 = a^254 in GF(2^8)
            // Constant-time, no branching.
            let x = *self;
            let x2 = x * x;
            let x4 = x2 * x2;
            let x8 = x4 * x4;
            let x16 = x8 * x8;
            let x32 = x16 * x16;
            let x64 = x32 * x32;
            let x128 = x64 * x64;

            // 254 = 128 + 64 + 32 + 16 + 8 + 4 + 2
            x128 * x64 * x32 * x16 * x8 * x4 * x2
        }
    }

    fn from_uniform_bytes(bytes: &[u8; 32]) -> Self {
        Self(bytes[0])
    }
}

/// Add (XOR)
impl Add for Block8 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0.bitxor(rhs.0))
    }
}

impl Sub for Block8 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self.add(rhs)
    }
}

/// Mul (Galois Field Multiplication)
impl Mul for Block8 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Self) -> Self::Output {
        #[cfg(feature = "table-math")]
        {
            // Handle zero explicitly (log(0) is undefined)
            if self.0 == 0 || rhs.0 == 0 {
                return Self::ZERO;
            }

            // Lookup Logarithms
            // Math:
            // a * b = g^(log(a) + log(b))
            let i = LOG_TABLE[self.0 as usize] as usize;
            let j = LOG_TABLE[rhs.0 as usize] as usize;

            // Add exponents modulo 255
            // Since max(i) = 254, max(i+j) = 508.
            // Check if sum >= 255 and subtract.
            let k = i + j;
            let idx = if k >= 255 { k - 255 } else { k };

            // Lookup Exponent result
            Self(EXP_TABLE[idx])
        }

        #[cfg(not(feature = "table-math"))]
        {
            #[cfg(target_arch = "aarch64")]
            {
                neon::mul_8(self, rhs)
            }

            #[cfg(pclmul)]
            {
                x86::mul_8(self, rhs)
            }

            #[cfg(not(any(target_arch = "aarch64", pclmul)))]
            {
                let mut a = self.0;
                let mut b = rhs.0;
                let mut res = 0u8;

                // Constant-time shift-and-add
                // over GF(2^8) with poly 0x11B.
                for _ in 0..8 {
                    let bit = b & 1;
                    let mask = 0u8.wrapping_sub(bit);
                    res ^= a & mask;

                    let high_bit = a >> 7;
                    let overflow_mask = 0u8.wrapping_sub(high_bit);
                    a = (a << 1) ^ (0x1B & overflow_mask);

                    b >>= 1;
                }

                Self(res)
            }
        }
    }
}

impl AddAssign for Block8 {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl SubAssign for Block8 {
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl MulAssign for Block8 {
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl CanonicalSerialize for Block8 {
    #[inline]
    fn serialized_size(&self) -> usize {
        1
    }

    #[inline]
    fn serialize(&self, writer: &mut [u8]) -> Result<(), ()> {
        if writer.is_empty() {
            return Err(());
        }

        writer[0] = self.0;

        Ok(())
    }
}

impl CanonicalDeserialize for Block8 {
    fn deserialize(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.is_empty() {
            return Err(());
        }

        Ok(Self(bytes[0]))
    }
}

impl From<u8> for Block8 {
    #[inline]
    fn from(val: u8) -> Self {
        Self::new(val)
    }
}

impl From<u32> for Block8 {
    #[inline]
    fn from(val: u32) -> Self {
        Self(val as u8)
    }
}

impl From<u64> for Block8 {
    #[inline]
    fn from(val: u64) -> Self {
        Self(val as u8)
    }
}

impl From<u128> for Block8 {
    #[inline]
    fn from(val: u128) -> Self {
        Self(val as u8)
    }
}

// ========================================
// FIELD LIFTING
// ========================================

impl From<Bit> for Block8 {
    #[inline(always)]
    fn from(val: Bit) -> Self {
        Self(val.get())
    }
}

// ===================================
// PACKED BLOCK 8 (Width = 16)
// ===================================

/// Lanes in [`PackedBlock8`].
// 128 bits / 8 = 16 elements
pub const PACKED_WIDTH_8: usize = 16;

/// 16 [`Block8`] lanes; operators act lane by lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C, align(16))]
pub struct PackedBlock8(pub [Block8; PACKED_WIDTH_8]);

impl PackedBlock8 {
    /// Returns the packed value with every lane zero.
    #[inline(always)]
    pub fn zero() -> Self {
        Self([Block8::ZERO; PACKED_WIDTH_8])
    }
}

impl PackableField for Block8 {
    type Packed = PackedBlock8;

    const WIDTH: usize = PACKED_WIDTH_8;

    #[inline(always)]
    fn pack(chunk: &[Self]) -> Self::Packed {
        assert!(
            chunk.len() >= PACKED_WIDTH_8,
            "PackableField::pack: input slice too short",
        );

        let mut arr = [Self::ZERO; PACKED_WIDTH_8];
        arr.copy_from_slice(&chunk[..PACKED_WIDTH_8]);

        PackedBlock8(arr)
    }

    #[inline(always)]
    fn unpack(packed: Self::Packed, output: &mut [Self]) {
        assert!(
            output.len() >= PACKED_WIDTH_8,
            "PackableField::unpack: output slice too short",
        );

        output[..PACKED_WIDTH_8].copy_from_slice(&packed.0);
    }

    #[cfg(any(target_arch = "aarch64", pclmul))]
    #[inline(always)]
    fn unpack_transposed(packed: &[Self::Packed], output: &mut [Self], lane_stride: usize) {
        assert!(
            lane_stride >= packed.len(),
            "PackableField::unpack_transposed: lanes overlap"
        );

        let (tiles, rest) = packed.as_chunks::<PACKED_WIDTH_8>();

        for (k, tile) in tiles.iter().enumerate() {
            #[cfg(target_arch = "aarch64")]
            neon::store_transposed_8(tile, &mut output[k * PACKED_WIDTH_8..], lane_stride);

            #[cfg(pclmul)]
            x86::store_transposed_8(tile, &mut output[k * PACKED_WIDTH_8..], lane_stride);
        }

        scatter_lanes::<Self, PACKED_WIDTH_8>(
            rest,
            &mut output[tiles.len() * PACKED_WIDTH_8..],
            lane_stride,
        );
    }
}

impl Add for PackedBlock8 {
    type Output = Self;

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        let mut res = [Block8::ZERO; PACKED_WIDTH_8];
        for ((out, l), r) in res.iter_mut().zip(self.0.iter()).zip(rhs.0.iter()) {
            *out = *l + *r;
        }

        Self(res)
    }
}

impl AddAssign for PackedBlock8 {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        for (l, r) in self.0.iter_mut().zip(rhs.0.iter()) {
            *l += *r;
        }
    }
}

impl Sub for PackedBlock8 {
    type Output = Self;

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        self.add(rhs)
    }
}

impl SubAssign for PackedBlock8 {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        self.add_assign(rhs);
    }
}

impl Mul for PackedBlock8 {
    type Output = Self;

    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            let mut res = [Block8::ZERO; PACKED_WIDTH_8];
            for ((out, l), r) in res.iter_mut().zip(self.0.iter()).zip(rhs.0.iter()) {
                *out = mul_iso_8(*l, *r);
            }

            Self(res)
        }

        #[cfg(not(target_arch = "aarch64"))]
        {
            let mut res = [Block8::ZERO; PACKED_WIDTH_8];
            for ((out, l), r) in res.iter_mut().zip(self.0.iter()).zip(rhs.0.iter()) {
                *out = *l * *r;
            }

            Self(res)
        }
    }
}

impl MulAssign for PackedBlock8 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Mul<Block8> for PackedBlock8 {
    type Output = Self;

    #[inline(always)]
    fn mul(self, rhs: Block8) -> Self {
        let mut res = [Block8::ZERO; PACKED_WIDTH_8];
        for (out, v) in res.iter_mut().zip(self.0.iter()) {
            *out = *v * rhs;
        }

        Self(res)
    }
}

// ===================================
// Hardware Field
// ===================================

impl HardwareField for Block8 {
    #[inline(always)]
    fn to_hardware(self) -> Flat<Self> {
        #[cfg(feature = "table-math")]
        {
            Flat::from_raw(apply_matrix_8(self, &constants::TOWER_TO_FLAT_8))
        }

        #[cfg(not(feature = "table-math"))]
        {
            Flat::from_raw(Block8(map_ct_8(self.0, &TOWER_TO_FLAT_BASIS_8.0)))
        }
    }

    #[inline(always)]
    fn from_hardware(value: Flat<Self>) -> Self {
        let value = value.into_raw();

        #[cfg(feature = "table-math")]
        {
            apply_matrix_8(value, &constants::FLAT_TO_TOWER_8)
        }

        #[cfg(not(feature = "table-math"))]
        {
            Block8(map_ct_8(value.0, &FLAT_TO_TOWER_BASIS_8.0))
        }
    }

    #[inline(always)]
    fn from_bits(bits: u64) -> PackedFlat<Self> {
        PackedFlat::from_raw(PackedBlock8(lanes_from_bits(bits)))
    }

    #[inline(always)]
    fn splat(x: Flat<Self>) -> PackedFlat<Self> {
        PackedFlat::from_raw(PackedBlock8([x.into_raw(); PACKED_WIDTH_8]))
    }

    #[inline(always)]
    fn add_hardware(lhs: Flat<Self>, rhs: Flat<Self>) -> Flat<Self> {
        Flat::from_raw(lhs.into_raw() + rhs.into_raw())
    }

    #[inline(always)]
    fn add_hardware_packed(lhs: PackedFlat<Self>, rhs: PackedFlat<Self>) -> PackedFlat<Self> {
        let lhs = lhs.into_raw();
        let rhs = rhs.into_raw();

        #[cfg(target_arch = "aarch64")]
        {
            PackedFlat::from_raw(neon::add_packed_8(lhs, rhs))
        }

        #[cfg(not(target_arch = "aarch64"))]
        {
            PackedFlat::from_raw(lhs + rhs)
        }
    }

    #[inline(always)]
    fn mul_hardware(lhs: Flat<Self>, rhs: Flat<Self>) -> Flat<Self> {
        let lhs = lhs.into_raw();
        let rhs = rhs.into_raw();

        #[cfg(target_arch = "aarch64")]
        {
            Flat::from_raw(neon::mul_8(lhs, rhs))
        }

        #[cfg(pclmul)]
        {
            Flat::from_raw(x86::mul_8(lhs, rhs))
        }

        #[cfg(not(any(target_arch = "aarch64", pclmul)))]
        {
            let a_tower = Self::from_hardware(Flat::from_raw(lhs));
            let b_tower = Self::from_hardware(Flat::from_raw(rhs));

            (a_tower * b_tower).to_hardware()
        }
    }

    #[inline(always)]
    fn mul_hardware_packed(lhs: PackedFlat<Self>, rhs: PackedFlat<Self>) -> PackedFlat<Self> {
        let lhs = lhs.into_raw();
        let rhs = rhs.into_raw();

        #[cfg(target_arch = "aarch64")]
        {
            PackedFlat::from_raw(neon::mul_flat_packed_8(lhs, rhs))
        }

        #[cfg(pclmul)]
        {
            PackedFlat::from_raw(x86::mul_flat_packed_8(lhs, rhs))
        }

        #[cfg(not(any(target_arch = "aarch64", pclmul)))]
        {
            let mut l = [Self::ZERO; <Self as PackableField>::WIDTH];
            let mut r = [Self::ZERO; <Self as PackableField>::WIDTH];
            let mut res = [Self::ZERO; <Self as PackableField>::WIDTH];

            Self::unpack(lhs, &mut l);
            Self::unpack(rhs, &mut r);

            for i in 0..<Self as PackableField>::WIDTH {
                res[i] = Self::mul_hardware(Flat::from_raw(l[i]), Flat::from_raw(r[i])).into_raw();
            }

            PackedFlat::from_raw(Self::pack(&res))
        }
    }

    #[inline(always)]
    fn mul_hardware_scalar_packed(lhs: PackedFlat<Self>, rhs: Flat<Self>) -> PackedFlat<Self> {
        Self::mul_hardware_packed(lhs, Self::splat(rhs))
    }

    #[inline(always)]
    fn tower_bit_from_hardware(value: Flat<Self>, bit_idx: usize) -> u8 {
        let mask = FLAT_TO_TOWER_BIT_MASKS_8[bit_idx];

        // Parity of (x & mask) without popcount
        let mut v = value.into_raw().0 & mask;
        v ^= v >> 4;
        v ^= v >> 2;
        v ^= v >> 1;

        v & 1
    }
}

// ===================================
// Binary Field Extras
// ===================================

impl BinaryFieldExtras for Block8 {
    #[inline(always)]
    fn square(&self) -> Self {
        Block8::square(*self)
    }

    #[inline(always)]
    fn trace(&self) -> Bit {
        Bit::new(((self.0 & constants::TRACE_MASK_8).count_ones() & 1) as u8)
    }

    #[inline(always)]
    fn solve_quadratic(c: Self) -> Option<Self> {
        if c.trace() != Bit::ZERO {
            return None;
        }

        Some(Block8(map_ct_8(c.0, &constants::SOLVE_QUADRATIC_BASIS_8)))
    }
}

// ===========================================
// UTILS
// ===========================================

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn mul_iso_8(a: Block8, b: Block8) -> Block8 {
    let a_f = a.to_hardware();
    let b_f = b.to_hardware();
    let c_f = Flat::from_raw(neon::mul_8(a_f.into_raw(), b_f.into_raw()));

    c_f.to_tower()
}

#[cfg(feature = "table-math")]
#[inline(always)]
fn apply_matrix_8(val: Block8, table: &[u8; 256]) -> Block8 {
    let idx = val.0 as usize;

    // SAFETY:
    // idx = val.0 < 256 = table.len().
    Block8(unsafe { *table.get_unchecked(idx) })
}

#[inline(always)]
fn map_ct_8(x: u8, basis: &[u8; 8]) -> u8 {
    let mut acc = 0u8;
    let mut i = 0usize;

    while i < 8 {
        let bit = (x >> i) & 1;
        let mask = 0u8.wrapping_sub(bit);
        acc ^= basis[i] & mask;
        i += 1;
    }

    acc
}

const fn mul_tau_fold(a: u8) -> u8 {
    let p = (a as u16) << 5;

    let hi = p >> 8;
    let s = (p & 0x00ff) ^ (hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4));

    let hi = s >> 8;

    ((s & 0x00ff) ^ (hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4))) as u8
}

#[cfg(feature = "table-math")]
const fn generate_exp_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut val: u8 = 1;

    // Iterate i from 0 to 255 (inclusive).
    // This fills table[0]..table[255].
    // At i=0, table[0] = 1.
    // At i=255, val cycles back to 1, so table[255] = 1.
    // This allows safe access to table[255]
    // during inversion logic (255 - i).
    let mut i = 0;
    while i < 256 {
        table[i] = val;

        // Multiply val by GENERATOR (3) in GF(2^8)
        // val * 3 = val * (x + 1) = (val << 1) ^ val

        let high_bit = val & 0x80;
        let mut shifted = val << 1;

        // AES Polynomial 0x11B.
        // If high bit was set, XOR with
        // the lower 8 bits (0x1B).
        if high_bit != 0 {
            shifted ^= 0x1B;
        }

        val = shifted ^ val;
        i += 1;
    }

    table
}

#[cfg(feature = "table-math")]
const fn generate_log_table() -> [u8; 256] {
    let mut table = [0u8; 256];

    // For Log table, iterate 0..254.
    // Valid log values are in range [0, 254].
    // log(1) is 0. log(g^254) is 254.
    //
    // Note:
    // Don't map index 255 here, as log(1)
    // is strictly 0 for canonical form.

    let mut val: u8 = 1;
    let mut i = 0;

    while i < 255 {
        table[val as usize] = i as u8;

        let high_bit = val & 0x80;
        let mut shifted = val << 1;

        if high_bit != 0 {
            shifted ^= 0x1B;
        }

        val = shifted ^ val;

        i += 1;
    }

    // table[0] remains 0 (log(0) is undefined).

    table
}

#[cfg(feature = "table-math")]
const fn generate_tau_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0;

    while i < 256 {
        table[i] = mul_tau_fold(i as u8);
        i += 1;
    }

    table
}

#[cfg(feature = "table-math")]
const fn gf8_mul_const(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;

    while i < 8 {
        if b & 1 == 1 {
            res ^= a;
        }

        let carry = a & 0x80;

        a <<= 1;

        if carry != 0 {
            a ^= 0x1B;
        }

        b >>= 1;
        i += 1;
    }

    res
}

#[cfg(feature = "table-math")]
const _: () = {
    assert!(EXP_TABLE[0] == 1, "EXP_TABLE[0] is not g^0");

    let mut x: usize = 0;
    while x < 256 {
        assert!(
            TAU_TABLE[x] == gf8_mul_const(x as u8, <Block8 as TowerField>::EXTENSION_TAU.0),
            "TAU_TABLE is not multiplication by EXTENSION_TAU"
        );

        if x < 255 {
            assert!(
                EXP_TABLE[x + 1] == gf8_mul_const(EXP_TABLE[x], 3),
                "EXP_TABLE is not the power chain of the generator 3"
            );
        }

        if x != 0 {
            let i = LOG_TABLE[x] as usize;

            assert!(
                EXP_TABLE[i] as usize == x,
                "EXP_TABLE does not invert LOG_TABLE"
            );
            assert!(
                gf8_mul_const(x as u8, EXP_TABLE[255 - i]) == 1,
                "EXP_TABLE[255 - LOG_TABLE[x]] is not the inverse of x"
            );
        }

        x += 1;
    }
};

// ===========================================
// 8-BIT SIMD INSTRUCTIONS
// ===========================================

#[cfg(target_arch = "aarch64")]
mod neon {
    use super::*;
    use crate::aarch64::transpose::transpose_16x16;
    use core::arch::aarch64::*;
    use core::mem::transmute;

    const _: () = assert!(
        constants::POLY_8 == 0x1b,
        "reduction tables and verus twins hardcode R = 0x1b"
    );

    #[inline(always)]
    pub fn store_transposed_8(
        tile: &[PackedBlock8; PACKED_WIDTH_8],
        output: &mut [Block8],
        lane_stride: usize,
    ) {
        // SAFETY:
        // PackedBlock8 is repr(C) over [Block8; 16] and Block8 repr(transparent)
        // over u8: both transmutes reinterpret 16-byte values, every pattern valid.
        unsafe {
            let rows: [uint8x16_t; PACKED_WIDTH_8] = transmute(*tile);
            let lanes = transpose_16x16(&rows);

            for (c, lane) in lanes.iter().enumerate() {
                let at = c * lane_stride;
                output[at..at + PACKED_WIDTH_8]
                    .copy_from_slice(&transmute::<uint8x16_t, [Block8; PACKED_WIDTH_8]>(*lane));
            }
        }
    }

    #[inline(always)]
    pub fn add_packed_8(lhs: PackedBlock8, rhs: PackedBlock8) -> PackedBlock8 {
        unsafe {
            let res = veorq_u8(
                transmute::<[Block8; 16], uint8x16_t>(lhs.0),
                transmute::<[Block8; 16], uint8x16_t>(rhs.0),
            );
            transmute(res)
        }
    }

    #[inline(always)]
    pub fn mul_8(a: Block8, b: Block8) -> Block8 {
        unsafe {
            // Load 8-bit scalars
            // into NEON vectors.
            let a_poly = transmute::<uint8x8_t, poly8x8_t>(vdup_n_u8(a.0));
            let b_poly = transmute::<uint8x8_t, poly8x8_t>(vdup_n_u8(b.0));

            // Multiply:
            // 8-bit x 8-bit -> 16-bit
            let prod = vmull_p8(a_poly, b_poly);

            // Extract the 16-bit result
            let prod_u16 = vgetq_lane_u16(transmute::<poly16x8_t, uint16x8_t>(prod), 0);

            let l = (prod_u16 & 0xFF) as u8;
            let h = (prod_u16 >> 8) as u8;

            // P(x) = x^8 + 0x1B
            let r_val = constants::POLY_8; // u8

            // Fold high bits (h * 0x1B)
            let h_poly = transmute::<uint8x8_t, poly8x8_t>(vdup_n_u8(h));
            let r_poly = transmute::<uint8x8_t, poly8x8_t>(vdup_n_u8(r_val));
            let h_red = vmull_p8(h_poly, r_poly);

            let h_red_u16 = vgetq_lane_u16(transmute::<poly16x8_t, uint16x8_t>(h_red), 0);

            let folded = (h_red_u16 & 0xFF) as u8;
            let carry = (h_red_u16 >> 8) as u8;

            let mut res = l ^ folded;

            // Unconditional carry reduction:
            // If carry is 0, c_poly is 0,
            // c_red is 0, and XOR does nothing.
            let c_poly = transmute::<uint8x8_t, poly8x8_t>(vdup_n_u8(carry));
            let c_red = vmull_p8(c_poly, r_poly);
            let c_red_u16 = vgetq_lane_u16(transmute::<poly16x8_t, uint16x8_t>(c_red), 0);

            res ^= (c_red_u16 & 0xFF) as u8;

            Block8(res)
        }
    }

    /// Vectorized multiplication for Block8 (16 elements at once).
    /// Uses vmull_p8 for multiplication and vqtbl1q_u8 for reduction.
    #[inline(always)]
    pub fn mul_flat_packed_8(lhs: PackedBlock8, rhs: PackedBlock8) -> PackedBlock8 {
        unsafe {
            let a: uint8x16_t = transmute(lhs.0);
            let b: uint8x16_t = transmute(rhs.0);

            // Split into low/high 64-bit halves
            let a_lo = vget_low_u8(a);
            let a_hi = vget_high_u8(a);
            let b_lo = vget_low_u8(b);
            let b_hi = vget_high_u8(b);

            // Multiply 8x8 -> 16 bits
            // (poly16x8_t, which is 128-bit wide)
            let res_lo = vmull_p8(
                transmute::<uint8x8_t, poly8x8_t>(a_lo),
                transmute::<uint8x8_t, poly8x8_t>(b_lo),
            );
            let res_hi = vmull_p8(
                transmute::<uint8x8_t, poly8x8_t>(a_hi),
                transmute::<uint8x8_t, poly8x8_t>(b_hi),
            );

            // Reduction using Table Lookup
            // Load the tables once.
            let tbl_lo = vld1q_u8(
                [
                    0x00, 0x1b, 0x36, 0x2d, 0x6c, 0x77, 0x5a, 0x41, 0xd8, 0xc3, 0xee, 0xf5, 0xb4,
                    0xaf, 0x82, 0x99,
                ]
                .as_ptr(),
            );

            let tbl_hi = vld1q_u8(
                [
                    0x00, 0xab, 0x4d, 0xe6, 0x9a, 0x31, 0xd7, 0x7c, 0x2f, 0x84, 0x62, 0xc9, 0xb5,
                    0x1e, 0xf8, 0x53,
                ]
                .as_ptr(),
            );

            // Helper to reduce a 128-bit vector
            // of 16-bit polys down to a 64-bit
            // vector of 8-bit results.
            let reduce_tbl = |val_poly: poly16x8_t| -> uint8x8_t {
                let val: uint16x8_t = transmute(val_poly);

                // vmovn_u16 narrows 128-bit (u16x8) to 64-bit (u8x8)
                let data = vmovn_u16(val);
                let carry_u16 = vshrq_n_u16(val, 8);
                let carry = vmovn_u16(carry_u16);

                // Operations on 64-bit vectors
                let mask_lo = vdup_n_u8(0x0F);
                let h_lo = vand_u8(carry, mask_lo);
                let h_hi = vshr_n_u8(carry, 4);

                // Lookup:
                // Table is 128-bit (q),
                // Index is 64-bit.
                // Result is 64-bit.
                let r_lo = vqtbl1_u8(tbl_lo, h_lo);
                let r_hi = vqtbl1_u8(tbl_hi, h_hi);

                // XOR everything together
                veor_u8(data, veor_u8(r_lo, r_hi))
            };

            let final_lo = reduce_tbl(res_lo);
            let final_hi = reduce_tbl(res_hi);

            // Combine two 64-bit results
            // back into one 128-bit vector.
            let res = vcombine_u8(final_lo, final_hi);

            PackedBlock8(transmute::<uint8x16_t, [Block8; 16]>(res))
        }
    }
}

#[cfg(pclmul)]
mod x86 {
    use super::*;
    use crate::x86_64::transpose::transpose_16x16;
    use core::arch::x86_64::*;
    use core::mem::transmute;

    const _: () = assert!(
        constants::POLY_8 == 0x1b,
        "reduction tables and verus twins hardcode R = 0x1b"
    );

    #[inline(always)]
    pub fn store_transposed_8(
        tile: &[PackedBlock8; PACKED_WIDTH_8],
        output: &mut [Block8],
        lane_stride: usize,
    ) {
        // SAFETY:
        // PackedBlock8 is repr(C) over [Block8; 16] and Block8 repr(transparent)
        // over u8: both transmutes reinterpret 16-byte values, every pattern valid.
        unsafe {
            let rows: [__m128i; PACKED_WIDTH_8] = transmute(*tile);
            let lanes = transpose_16x16(&rows);

            for (c, lane) in lanes.iter().enumerate() {
                let at = c * lane_stride;
                output[at..at + PACKED_WIDTH_8]
                    .copy_from_slice(&transmute::<__m128i, [Block8; PACKED_WIDTH_8]>(*lane));
            }
        }
    }

    #[cfg(not(avx512))]
    #[inline(always)]
    pub fn mul_8(a: Block8, b: Block8) -> Block8 {
        // SAFETY:
        // cfg(pclmul) builds enable pclmulqdq and sse4.1.
        unsafe {
            let rv = _mm_cvtsi32_si128(constants::POLY_8 as i32);

            let prod = _mm_clmulepi64_si128::<0x00>(
                _mm_cvtsi32_si128(a.0 as i32),
                _mm_cvtsi32_si128(b.0 as i32),
            );
            let c = _mm_xor_si128(_mm_srli_epi64::<13>(prod), _mm_srli_epi64::<12>(prod));
            let t = _mm_xor_si128(_mm_srli_epi64::<8>(prod), c);
            let red = _mm_clmulepi64_si128::<0x00>(t, rv);

            let res = _mm_xor_si128(prod, red);

            Block8(_mm_cvtsi128_si32(res) as u8)
        }
    }

    #[cfg(avx512)]
    #[inline(always)]
    pub fn mul_8(a: Block8, b: Block8) -> Block8 {
        // SAFETY:
        // cfg(avx512) builds enable gfni.
        unsafe {
            let prod =
                _mm_gf2p8mul_epi8(_mm_cvtsi32_si128(a.0 as i32), _mm_cvtsi32_si128(b.0 as i32));

            Block8(_mm_cvtsi128_si32(prod) as u8)
        }
    }

    #[cfg(not(avx512))]
    #[inline(always)]
    pub fn mul_flat_packed_8(lhs: PackedBlock8, rhs: PackedBlock8) -> PackedBlock8 {
        // SAFETY:
        // cfg(pclmul) builds enable pclmulqdq and sse4.1;
        // [Block8; 16], [u8; 16], u128 and __m128i are 16 bytes, every pattern valid.
        unsafe {
            let a: __m128i = transmute(lhs.0);
            let b: __m128i = transmute(rhs.0);

            let m046: __m128i = transmute(0x00ff_00ff_0000_00ff_00ff_00ff_0000_00ff_u128);
            let m137: __m128i = transmute(0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00_u128);
            let m25: __m128i = transmute(0x0000_ff00_00ff_0000_0000_ff00_00ff_0000_u128);
            let m_lo: __m128i = transmute(0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ff_u128);
            let m_nib: __m128i = transmute(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128);

            let tbl_lo = transmute::<[u8; 16], __m128i>([
                0x00, 0x1b, 0x36, 0x2d, 0x6c, 0x77, 0x5a, 0x41, 0xd8, 0xc3, 0xee, 0xf5, 0xb4, 0xaf,
                0x82, 0x99,
            ]);
            let tbl_hi = transmute::<[u8; 16], __m128i>([
                0x00, 0xab, 0x4d, 0xe6, 0x9a, 0x31, 0xd7, 0x7c, 0x2f, 0x84, 0x62, 0xc9, 0xb5, 0x1e,
                0xf8, 0x53,
            ]);

            let a046 = _mm_and_si128(a, m046);
            let b046 = _mm_and_si128(b, m046);
            let a137 = _mm_and_si128(a, m137);
            let b137 = _mm_and_si128(b, m137);
            let a25 = _mm_and_si128(a, m25);
            let b25 = _mm_and_si128(b, m25);

            let z_lo = _mm_blend_epi16::<0x24>(
                _mm_blend_epi16::<0x8a>(
                    _mm_clmulepi64_si128::<0x00>(a046, b046),
                    _mm_clmulepi64_si128::<0x00>(a137, b137),
                ),
                _mm_clmulepi64_si128::<0x00>(a25, b25),
            );
            let z_hi = _mm_blend_epi16::<0x24>(
                _mm_blend_epi16::<0x8a>(
                    _mm_clmulepi64_si128::<0x11>(a046, b046),
                    _mm_clmulepi64_si128::<0x11>(a137, b137),
                ),
                _mm_clmulepi64_si128::<0x11>(a25, b25),
            );

            let l = _mm_packus_epi16(_mm_and_si128(z_lo, m_lo), _mm_and_si128(z_hi, m_lo));
            let h = _mm_packus_epi16(_mm_srli_epi16::<8>(z_lo), _mm_srli_epi16::<8>(z_hi));

            let h_hi = _mm_and_si128(_mm_srli_epi16::<4>(h), m_nib);

            // PSHUFB indexes by bits 3:0 and zeroes on bit 7:
            // a carry byte is below 0x80.
            let r = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, h), _mm_shuffle_epi8(tbl_hi, h_hi));

            let res = _mm_xor_si128(l, r);

            PackedBlock8(transmute::<__m128i, [Block8; 16]>(res))
        }
    }

    #[cfg(avx512)]
    #[inline(always)]
    pub fn mul_flat_packed_8(lhs: PackedBlock8, rhs: PackedBlock8) -> PackedBlock8 {
        // SAFETY:
        // cfg(avx512) builds enable gfni;
        // [Block8; 16] and __m128i are 16 bytes, every pattern valid.
        unsafe {
            let a: __m128i = transmute(lhs.0);
            let b: __m128i = transmute(rhs.0);

            PackedBlock8(transmute::<__m128i, [Block8; 16]>(_mm_gf2p8mul_epi8(a, b)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngExt, rng};

    // ==================================
    // BASIC
    // ==================================

    #[test]
    fn tower_constants() {
        // Check that tau is propagated correctly
        // For Block8 we set 0x20
        assert_eq!(Block8::EXTENSION_TAU, Block8(0x20));
    }

    #[test]
    fn add_truth() {
        let zero = Block8::ZERO;
        let one = Block8::ONE;

        assert_eq!(zero + zero, zero);
        assert_eq!(zero + one, one);
        assert_eq!(one + zero, one);
        assert_eq!(one + one, zero);
    }

    #[test]
    fn mul_truth() {
        let zero = Block8::ZERO;
        let one = Block8::ONE;

        assert_eq!(zero * zero, zero);
        assert_eq!(zero * one, zero);
        assert_eq!(one * one, one);
    }

    #[test]
    fn add() {
        // 5 ^ 3 = 6
        // 101 ^ 011 = 110
        assert_eq!(Block8(5) + Block8(3), Block8(6));
    }

    #[test]
    fn mul_simple() {
        // Check for prime numbers (without overflow)
        // x^1 * x^1 = x^2 (2 * 2 = 4)
        assert_eq!(Block8(2) * Block8(2), Block8(4));
    }

    #[test]
    fn mul_overflow() {
        // Reduction verification (AES test vectors)
        // Example from the AES specification:
        // 0x57 * 0x83 = 0xC1
        assert_eq!(Block8(0x57) * Block8(0x83), Block8(0xC1));
    }

    #[test]
    fn square_exhaustive() {
        for i in 0u16..=255 {
            let x = Block8(i as u8);
            assert_eq!(x.square(), x * x, "Block8 square mismatch at {i:#04x}");
        }
    }

    #[test]
    fn mul_tau_exhaustive() {
        for i in 0u16..=255 {
            let x = Block8(i as u8);
            assert_eq!(
                x.mul_tau(),
                x * Block8::EXTENSION_TAU,
                "Block8 mul_tau mismatch at {i:#04x}"
            );
        }
    }

    #[test]
    fn security_zeroize() {
        let mut secret_val = Block8::from(0xFF_u32);
        assert_ne!(secret_val, Block8::ZERO);

        secret_val.zeroize();

        assert_eq!(secret_val, Block8::ZERO);
        assert_eq!(secret_val.0, 0, "Block8 memory leak detected");
    }

    #[test]
    fn inversion_exhaustive() {
        // Iterate over all possible field elements (0..255)
        for i in 0u8..=255 {
            let val = Block8(i);

            if val == Block8::ZERO {
                // Case 1:
                // Zero inversion safety check
                assert_eq!(val.invert(), Block8::ZERO, "invert(0) must return 0");
            } else {
                // Case 2:
                // Algebraic correctness a * a^-1 = 1
                let inv = val.invert();
                let product = val * inv;

                assert_eq!(
                    product,
                    Block8::ONE,
                    "Inversion identity failed: a * a^-1 != 1"
                );
            }
        }
    }

    // ==================================
    // HARDWARE
    // ==================================

    #[test]
    fn isomorphism_roundtrip() {
        let mut rng = rng();
        for _ in 0..1000 {
            let val = Block8::from(rng.random::<u8>());

            // Roundtrip:
            // Tower -> Flat -> Tower must be identity
            assert_eq!(
                val.to_hardware().to_tower(),
                val,
                "Block8 isomorphism roundtrip failed"
            );
        }
    }

    #[test]
    fn isomorphism_is_frobenius() {
        for i in 0u16..=255 {
            let x = Block8(i as u8);

            let mut x8 = x;
            for _ in 0..3 {
                x8 = x8.square();
            }

            let mut x32 = x8;
            for _ in 0..2 {
                x32 = x32.square();
            }

            assert_eq!(
                x.to_hardware().into_raw(),
                x32,
                "Block8 to_hardware is not a^32 at {i:#04x}"
            );
            assert_eq!(
                Flat::from_raw(x).to_tower(),
                x8,
                "Block8 from_hardware is not a^8 at {i:#04x}"
            );
        }
    }

    #[test]
    fn parity_masks_match_from_hardware() {
        // Exhaustive for Block8:
        // 256 values * 8 bits.
        for x in 0u16..=255 {
            let x_flat = x as u8;
            let tower = Block8::from_hardware(Flat::from_raw(Block8(x_flat))).0;

            for (k, &mask) in FLAT_TO_TOWER_BIT_MASKS_8.iter().enumerate() {
                let parity = ((x_flat & mask).count_ones() & 1) as u8;
                let bit = (tower >> k) & 1;
                assert_eq!(
                    parity, bit,
                    "Block8 mask mismatch at x={x_flat:#04x}, k={k}"
                );

                let via_api = Flat::from_raw(Block8(x_flat)).tower_bit(k);
                assert_eq!(via_api, bit, "Block8 tower_bit_from_hardware mismatch");
            }
        }
    }

    #[test]
    fn flat_mul_homomorphism() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block8::from(rng.random::<u8>());
            let b = Block8::from(rng.random::<u8>());

            let expected_flat = (a * b).to_hardware();
            let actual_flat = a.to_hardware() * b.to_hardware();

            // Check if multiplication in Flat basis matches Tower
            assert_eq!(
                actual_flat, expected_flat,
                "Block8 flat multiplication mismatch"
            );
        }
    }

    #[test]
    fn packed_consistency() {
        let mut rng = rng();
        for _ in 0..100 {
            let mut a_vals = [Block8::ZERO; 16];
            let mut b_vals = [Block8::ZERO; 16];

            for i in 0..16 {
                a_vals[i] = Block8::from(rng.random::<u8>());
                b_vals[i] = Block8::from(rng.random::<u8>());
            }

            let a_flat_vals = a_vals.map(|x| x.to_hardware());
            let b_flat_vals = b_vals.map(|x| x.to_hardware());
            let a_packed = Flat::<Block8>::pack(&a_flat_vals);
            let b_packed = Flat::<Block8>::pack(&b_flat_vals);

            // Test SIMD Add (XOR)
            let add_res = Block8::add_hardware_packed(a_packed, b_packed);

            let mut add_out = [Block8::ZERO.to_hardware(); 16];
            Flat::<Block8>::unpack(add_res, &mut add_out);

            for i in 0..16 {
                assert_eq!(
                    add_out[i],
                    (a_vals[i] + b_vals[i]).to_hardware(),
                    "Block8 packed add mismatch"
                );
            }

            // Test SIMD Mul (Flat basis)
            let mul_res = Block8::mul_hardware_packed(a_packed, b_packed);

            let mut mul_out = [Block8::ZERO.to_hardware(); 16];
            Flat::<Block8>::unpack(mul_res, &mut mul_out);

            for i in 0..16 {
                assert_eq!(
                    mul_out[i],
                    (a_vals[i] * b_vals[i]).to_hardware(),
                    "Block8 packed mul mismatch"
                );
            }
        }
    }

    // ==================================
    // PACKED
    // ==================================

    #[test]
    fn pack_unpack_roundtrip() {
        let mut rng = rng();
        let mut data = [Block8::ZERO; PACKED_WIDTH_8];

        for v in data.iter_mut() {
            *v = Block8(rng.random());
        }

        let packed = Block8::pack(&data);
        let mut unpacked = [Block8::ZERO; PACKED_WIDTH_8];
        Block8::unpack(packed, &mut unpacked);

        assert_eq!(data, unpacked, "Block8 pack/unpack roundtrip failed");
    }

    #[test]
    fn packed_add_consistency() {
        let mut rng = rng();
        let mut a_vals = [Block8::ZERO; PACKED_WIDTH_8];
        let mut b_vals = [Block8::ZERO; PACKED_WIDTH_8];

        for i in 0..PACKED_WIDTH_8 {
            a_vals[i] = Block8(rng.random());
            b_vals[i] = Block8(rng.random());
        }

        let a_packed = Block8::pack(&a_vals);
        let b_packed = Block8::pack(&b_vals);
        let res_packed = a_packed + b_packed;

        let mut res_unpacked = [Block8::ZERO; PACKED_WIDTH_8];
        Block8::unpack(res_packed, &mut res_unpacked);

        for i in 0..PACKED_WIDTH_8 {
            assert_eq!(
                res_unpacked[i],
                a_vals[i] + b_vals[i],
                "Block8 packed add mismatch at index {}",
                i
            );
        }
    }

    #[test]
    fn packed_mul_consistency() {
        let mut rng = rng();

        for _ in 0..1000 {
            let mut a_arr = [Block8::ZERO; PACKED_WIDTH_8];
            let mut b_arr = [Block8::ZERO; PACKED_WIDTH_8];

            for i in 0..PACKED_WIDTH_8 {
                let val_a: u8 = rng.random();
                let val_b: u8 = rng.random();
                a_arr[i] = Block8(val_a);
                b_arr[i] = Block8(val_b);
            }

            let a_packed = PackedBlock8(a_arr);
            let b_packed = PackedBlock8(b_arr);
            let c_packed = a_packed * b_packed;

            let mut c_expected = [Block8::ZERO; PACKED_WIDTH_8];
            for i in 0..PACKED_WIDTH_8 {
                c_expected[i] = a_arr[i] * b_arr[i];
            }

            assert_eq!(c_packed.0, c_expected, "SIMD Block8 mismatch!");
        }
    }
}
