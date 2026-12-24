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

//! GF(2^128) as `Block64[X] / (X^2 + X + τ)`, its flat basis modulo
//! x^128 + x^7 + x^2 + x + 1, and the aarch64 and x86_64 kernels.

use crate::algebra::impl_binary_field_extras;
use crate::hardware::lanes_from_bits;
use crate::towers::bit::Bit;
use crate::towers::block8::Block8;
use crate::towers::block16::Block16;
use crate::towers::block32::Block32;
use crate::towers::block64::Block64;
use crate::{
    BinaryFieldExtras, CanonicalDeserialize, CanonicalSerialize, Flat, FlatPromote, HardwareField,
    PackableField, PackedFlat, TowerField, constants,
};
use core::ops::{Add, AddAssign, BitXor, BitXorAssign, Mul, MulAssign, Sub, SubAssign};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[cfg(not(feature = "table-math"))]
#[repr(align(64))]
struct CtConvertBasisU128<const N: usize>([u128; N]);

#[cfg(not(feature = "table-math"))]
static TOWER_TO_FLAT_BASIS_128: CtConvertBasisU128<128> =
    CtConvertBasisU128(constants::RAW_TOWER_TO_FLAT_128);

#[cfg(not(feature = "table-math"))]
static FLAT_TO_TOWER_BASIS_128: CtConvertBasisU128<128> =
    CtConvertBasisU128(constants::RAW_FLAT_TO_TOWER_128);

/// GF(2^128) in the tower basis: `lo + hi·X`
/// over [`Block64`], `lo` in the low 64 bits.
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize, Zeroize)]
#[repr(transparent)]
pub struct Block128(pub u128);

impl Block128 {
    // 0x2000_0000_0000_0000 << 64
    const TAU: Self = Block128(0x2000_0000_0000_0000_0000_0000_0000_0000);

    /// Builds `lo + hi·X` from its halves.
    pub fn new(lo: Block64, hi: Block64) -> Self {
        Self((hi.0 as u128) << 64 | (lo.0 as u128))
    }

    /// Returns the halves `(lo, hi)` of `lo + hi·X`.
    #[inline(always)]
    pub fn split(self) -> (Block64, Block64) {
        (Block64(self.0 as u64), Block64((self.0 >> 64) as u64))
    }

    #[inline(always)]
    pub(crate) fn mul_tau(self) -> Self {
        let (a0, a1) = self.split();
        let t = a1.mul_tau();

        Self::new(t.mul_tau(), (a0 + a1).mul_tau())
    }
}

impl TowerField for Block128 {
    const BITS: usize = 128;
    const ZERO: Self = Block128(0);
    const ONE: Self = Block128(1);

    const EXTENSION_TAU: Self = Self::TAU;

    fn invert(&self) -> Self {
        let (l, h) = self.split();

        let norm = h.square().mul_tau() + h * l + l.square();
        let norm_inv = norm.invert();

        let res_hi = h * norm_inv;
        let res_lo = (h + l) * norm_inv;

        Self::new(res_lo, res_hi)
    }

    fn from_uniform_bytes(bytes: &[u8; 32]) -> Self {
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&bytes[0..16]);

        Self(u128::from_le_bytes(buf))
    }
}

impl Add for Block128 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(self.0.bitxor(rhs.0))
    }
}

impl Sub for Block128 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        self.add(rhs)
    }
}

impl Mul for Block128 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        #[cfg(all(clmul, feature = "table-math"))]
        {
            mul_iso_128(self, rhs)
        }

        #[cfg(not(all(clmul, feature = "table-math")))]
        {
            let (a0, a1) = self.split();
            let (b0, b1) = rhs.split();

            let v0 = a0 * b0;
            let v1 = a1 * b1;
            let vs = (a0 + a1) * (b0 + b1);

            Self::new(v0 + v1.mul_tau(), v0 + vs)
        }
    }
}

impl AddAssign for Block128 {
    fn add_assign(&mut self, rhs: Self) {
        self.0.bitxor_assign(rhs.0);
    }
}

impl SubAssign for Block128 {
    fn sub_assign(&mut self, rhs: Self) {
        self.0.bitxor_assign(rhs.0);
    }
}

impl MulAssign for Block128 {
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl CanonicalSerialize for Block128 {
    fn serialized_size(&self) -> usize {
        16
    }

    fn serialize(&self, writer: &mut [u8]) -> Result<(), ()> {
        if writer.len() < 16 {
            return Err(());
        }

        writer[..16].copy_from_slice(&self.0.to_le_bytes());

        Ok(())
    }
}

impl CanonicalDeserialize for Block128 {
    fn deserialize(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() < 16 {
            return Err(());
        }

        let mut buf = [0u8; 16];
        buf.copy_from_slice(&bytes[0..16]);

        Ok(Self(u128::from_le_bytes(buf)))
    }
}

impl From<u8> for Block128 {
    fn from(val: u8) -> Self {
        Self(val as u128)
    }
}

impl From<u32> for Block128 {
    #[inline]
    fn from(val: u32) -> Self {
        Self(val as u128)
    }
}

impl From<u64> for Block128 {
    #[inline]
    fn from(val: u64) -> Self {
        Self::from(val as u128)
    }
}

impl From<u128> for Block128 {
    #[inline]
    fn from(val: u128) -> Self {
        Self(val)
    }
}

// ========================================
// FIELD LIFTING
// ========================================

impl From<Bit> for Block128 {
    #[inline(always)]
    fn from(val: Bit) -> Self {
        Self(val.get() as u128)
    }
}

impl From<Block8> for Block128 {
    #[inline(always)]
    fn from(val: Block8) -> Self {
        Self(val.0 as u128)
    }
}

impl From<Block16> for Block128 {
    #[inline(always)]
    fn from(val: Block16) -> Self {
        Self(val.0 as u128)
    }
}

impl From<Block32> for Block128 {
    #[inline(always)]
    fn from(val: Block32) -> Self {
        Self(val.0 as u128)
    }
}

impl From<Block64> for Block128 {
    #[inline(always)]
    fn from(val: Block64) -> Self {
        Self(val.0 as u128)
    }
}

// ===================================
// PACKED BLOCK 128 (Width = 4)
// ===================================

/// Lanes in [`PackedBlock128`].
pub const PACKED_WIDTH_128: usize = 4;

/// Four [`Block128`] lanes; operators act lane by lane.
/// 32-byte alignment matches the AVX2 load width.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C, align(32))]
pub struct PackedBlock128(pub [Block128; PACKED_WIDTH_128]);

impl PackedBlock128 {
    /// Returns the packed value with every lane zero.
    #[inline(always)]
    pub fn zero() -> Self {
        Self([Block128::ZERO; PACKED_WIDTH_128])
    }
}

impl PackableField for Block128 {
    type Packed = PackedBlock128;

    const WIDTH: usize = PACKED_WIDTH_128;

    #[inline(always)]
    fn pack(chunk: &[Self]) -> Self::Packed {
        assert!(
            chunk.len() >= PACKED_WIDTH_128,
            "PackableField::pack: input slice too short",
        );

        let mut arr = [Self::ZERO; PACKED_WIDTH_128];
        arr.copy_from_slice(&chunk[..PACKED_WIDTH_128]);

        PackedBlock128(arr)
    }

    #[inline(always)]
    fn unpack(packed: Self::Packed, output: &mut [Self]) {
        assert!(
            output.len() >= PACKED_WIDTH_128,
            "PackableField::unpack: output slice too short",
        );

        output[..PACKED_WIDTH_128].copy_from_slice(&packed.0);
    }
}

// 1. ADDITION (XOR)
// This is perfectly parallel. Compiler will
// vectorize this automatically using `vpxor`.

impl Add for PackedBlock128 {
    type Output = Self;

    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        let mut res = [Block128::ZERO; PACKED_WIDTH_128];
        for ((out, l), r) in res.iter_mut().zip(self.0.iter()).zip(rhs.0.iter()) {
            *out = *l + *r;
        }

        Self(res)
    }
}

impl AddAssign for PackedBlock128 {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        for (l, r) in self.0.iter_mut().zip(rhs.0.iter()) {
            *l += *r;
        }
    }
}

// 2. SUBTRACTION (Same as Add for Char 2)

impl Sub for PackedBlock128 {
    type Output = Self;

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        self.add(rhs)
    }
}

impl SubAssign for PackedBlock128 {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        self.add_assign(rhs);
    }
}

// 3. MULTIPLICATION (Hardware Accelerated)

impl Mul for PackedBlock128 {
    type Output = Self;

    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        let mut res = [Block128::ZERO; PACKED_WIDTH_128];
        for ((out, l), r) in res.iter_mut().zip(self.0.iter()).zip(rhs.0.iter()) {
            *out = *l * *r;
        }

        Self(res)
    }
}

impl MulAssign for PackedBlock128 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        for (l, r) in self.0.iter_mut().zip(rhs.0.iter()) {
            *l *= *r;
        }
    }
}

// 4. SCALAR MULTIPLICATION (Vector * Scalar)
// Used for broadcasting coefficients.

impl Mul<Block128> for PackedBlock128 {
    type Output = Self;

    #[inline(always)]
    fn mul(self, rhs: Block128) -> Self {
        let mut res = [Block128::ZERO; PACKED_WIDTH_128];
        for (out, v) in res.iter_mut().zip(self.0.iter()) {
            *out = *v * rhs;
        }

        Self(res)
    }
}

impl MulAssign<Block128> for PackedBlock128 {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Block128) {
        for v in self.0.iter_mut() {
            *v *= rhs;
        }
    }
}

// ===================================
// Block128 Hardware Field
// ===================================

impl HardwareField for Block128 {
    #[inline(always)]
    fn to_hardware(self) -> Flat<Self> {
        #[cfg(feature = "table-math")]
        {
            Flat::from_raw(apply_matrix_128(self, &constants::TOWER_TO_FLAT_128))
        }

        #[cfg(not(feature = "table-math"))]
        {
            Flat::from_raw(Block128(map_ct_128_split(
                self.0,
                &TOWER_TO_FLAT_BASIS_128.0,
            )))
        }
    }

    #[inline(always)]
    fn from_hardware(value: Flat<Self>) -> Self {
        let value = value.into_raw();

        #[cfg(feature = "table-math")]
        {
            apply_matrix_128(value, &constants::FLAT_TO_TOWER_128)
        }

        #[cfg(not(feature = "table-math"))]
        {
            Block128(map_ct_128_split(value.0, &FLAT_TO_TOWER_BASIS_128.0))
        }
    }

    #[inline(always)]
    fn from_bits(bits: u64) -> PackedFlat<Self> {
        PackedFlat::from_raw(PackedBlock128(lanes_from_bits(bits)))
    }

    #[inline(always)]
    fn splat(x: Flat<Self>) -> PackedFlat<Self> {
        PackedFlat::from_raw(PackedBlock128([x.into_raw(); PACKED_WIDTH_128]))
    }

    #[inline(always)]
    fn add_hardware(lhs: Flat<Self>, rhs: Flat<Self>) -> Flat<Self> {
        let lhs = lhs.into_raw();
        let rhs = rhs.into_raw();

        #[cfg(target_arch = "aarch64")]
        {
            Flat::from_raw(neon::add_flat_128(lhs, rhs))
        }

        #[cfg(pclmul)]
        {
            Flat::from_raw(x86::add_flat_128(lhs, rhs))
        }

        #[cfg(not(any(target_arch = "aarch64", pclmul)))]
        {
            Flat::from_raw(lhs + rhs)
        }
    }

    #[inline(always)]
    fn add_hardware_packed(lhs: PackedFlat<Self>, rhs: PackedFlat<Self>) -> PackedFlat<Self> {
        let lhs = lhs.into_raw();
        let rhs = rhs.into_raw();

        #[cfg(target_arch = "aarch64")]
        {
            PackedFlat::from_raw(neon::add_packed_128(lhs, rhs))
        }

        #[cfg(pclmul)]
        {
            PackedFlat::from_raw(x86::add_packed_128(lhs, rhs))
        }

        #[cfg(not(any(target_arch = "aarch64", pclmul)))]
        {
            PackedFlat::from_raw(lhs + rhs)
        }
    }

    #[inline(always)]
    fn mul_hardware(lhs: Flat<Self>, rhs: Flat<Self>) -> Flat<Self> {
        let lhs = lhs.into_raw();
        let rhs = rhs.into_raw();

        #[cfg(pmull)]
        {
            Flat::from_raw(neon::mul_flat_128(lhs, rhs))
        }

        #[cfg(pclmul)]
        {
            Flat::from_raw(x86::mul_flat_128(lhs, rhs))
        }

        #[cfg(not(clmul))]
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

        #[cfg(pmull)]
        {
            let mut res = [Block128::ZERO; PACKED_WIDTH_128];
            for ((out, l), r) in res.iter_mut().zip(lhs.0.iter()).zip(rhs.0.iter()) {
                *out = neon::mul_flat_128(*l, *r);
            }

            PackedFlat::from_raw(PackedBlock128(res))
        }

        #[cfg(all(pclmul, not(avx512)))]
        {
            let mut res = [Block128::ZERO; PACKED_WIDTH_128];
            for ((out, l), r) in res.iter_mut().zip(lhs.0.iter()).zip(rhs.0.iter()) {
                *out = x86::mul_flat_128(*l, *r);
            }

            PackedFlat::from_raw(PackedBlock128(res))
        }

        #[cfg(avx512)]
        {
            PackedFlat::from_raw(x86::mul_flat_packed_128(lhs, rhs))
        }

        #[cfg(not(clmul))]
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
        let mask = constants::FLAT_TO_TOWER_BIT_MASKS_128[bit_idx];

        // Parity of (x & mask) without popcount.
        // Folds 128 bits down to 1
        // using a binary XOR tree.
        let mut v = value.into_raw().0 & mask;
        v ^= v >> 64;
        v ^= v >> 32;
        v ^= v >> 16;
        v ^= v >> 8;
        v ^= v >> 4;
        v ^= v >> 2;
        v ^= v >> 1;

        (v & 1) as u8
    }
}

// ========================================
// FIELD LIFTING (FlatPromote)
// ========================================
//
// SECURITY:
// Default implementation is constant-time (CT):
// no secret-dependent memory access.

#[cfg(not(feature = "table-math"))]
impl FlatPromote<Block8> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block8>) -> Flat<Self> {
        let val = val.into_raw();
        Flat::from_raw(Block128(lift_ct::<8>(
            val.0 as u64,
            &constants::LIFT_BASIS_8.0,
        )))
    }

    #[cfg(any(target_arch = "aarch64", pclmul))]
    fn promote_flat_batch(input: &[Flat<Block8>], output: &mut [Flat<Self>]) {
        #[cfg(target_arch = "aarch64")]
        promote_chunked(input, output, neon::promote_batch_8_to_128);

        #[cfg(all(pclmul, not(avx512)))]
        promote_chunked(input, output, x86::promote_batch_8_to_128);

        #[cfg(avx512)]
        promote_chunked_x4(
            input,
            output,
            x86::promote_batch_8_to_128x4,
            x86::promote_batch_8_to_128,
        );
    }
}

#[cfg(not(feature = "table-math"))]
impl FlatPromote<Block16> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block16>) -> Flat<Self> {
        Flat::from_raw(Block128(lift_ct::<16>(
            val.into_raw().0 as u64,
            &constants::LIFT_BASIS_16.0,
        )))
    }

    #[cfg(any(target_arch = "aarch64", pclmul))]
    fn promote_flat_batch(input: &[Flat<Block16>], output: &mut [Flat<Self>]) {
        #[cfg(target_arch = "aarch64")]
        promote_chunked(input, output, neon::promote_batch_16_to_128);

        #[cfg(all(pclmul, not(avx512)))]
        promote_chunked(input, output, x86::promote_batch_16_to_128);

        #[cfg(avx512)]
        promote_chunked_x4(
            input,
            output,
            x86::promote_batch_16_to_128x4,
            x86::promote_batch_16_to_128,
        );
    }
}

#[cfg(not(feature = "table-math"))]
impl FlatPromote<Block32> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block32>) -> Flat<Self> {
        Flat::from_raw(Block128(lift_ct::<32>(
            val.into_raw().0 as u64,
            &constants::LIFT_BASIS_32.0,
        )))
    }

    #[cfg(any(target_arch = "aarch64", pclmul))]
    fn promote_flat_batch(input: &[Flat<Block32>], output: &mut [Flat<Self>]) {
        #[cfg(target_arch = "aarch64")]
        promote_chunked(input, output, neon::promote_batch_32_to_128);

        #[cfg(all(pclmul, not(avx512)))]
        promote_chunked(input, output, x86::promote_batch_32_to_128);

        #[cfg(avx512)]
        promote_chunked_x4(
            input,
            output,
            x86::promote_batch_32_to_128x4,
            x86::promote_batch_32_to_128,
        );
    }
}

#[cfg(not(feature = "table-math"))]
impl FlatPromote<Block64> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block64>) -> Flat<Self> {
        Flat::from_raw(Block128(lift_ct::<64>(
            val.into_raw().0,
            &constants::LIFT_BASIS_64.0,
        )))
    }

    #[cfg(any(target_arch = "aarch64", pclmul))]
    fn promote_flat_batch(input: &[Flat<Block64>], output: &mut [Flat<Self>]) {
        #[cfg(target_arch = "aarch64")]
        promote_chunked(input, output, neon::promote_batch_64_to_128);

        #[cfg(all(pclmul, not(avx512)))]
        promote_chunked(input, output, x86::promote_batch_64_to_128);

        #[cfg(avx512)]
        promote_chunked_x4(
            input,
            output,
            x86::promote_batch_64_to_128x4,
            x86::promote_batch_64_to_128,
        );
    }
}

// Insecure (secret-dependent table indexing) lifting path
#[cfg(feature = "table-math")]
impl FlatPromote<Block8> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block8>) -> Flat<Self> {
        let idx = val.into_raw().0 as usize;
        Flat::from_raw(Block128(unsafe {
            *constants::LIFT_TABLE_8_TO_128.get_unchecked(idx)
        }))
    }
}

#[cfg(feature = "table-math")]
impl FlatPromote<Block16> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block16>) -> Flat<Self> {
        let v = val.into_raw().0;
        let res = unsafe {
            *constants::PROMOTE_16_BYTE_0_TO_128.get_unchecked((v & 0xFF) as usize)
                ^ *constants::PROMOTE_16_BYTE_1_TO_128.get_unchecked(((v >> 8) & 0xFF) as usize)
        };

        Flat::from_raw(Block128(res))
    }
}

#[cfg(feature = "table-math")]
impl FlatPromote<Block32> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block32>) -> Flat<Self> {
        let v = val.into_raw().0;
        let res = unsafe {
            *constants::PROMOTE_32_BYTE_0_TO_128.get_unchecked((v & 0xFF) as usize)
                ^ *constants::PROMOTE_32_BYTE_1_TO_128.get_unchecked(((v >> 8) & 0xFF) as usize)
                ^ *constants::PROMOTE_32_BYTE_2_TO_128.get_unchecked(((v >> 16) & 0xFF) as usize)
                ^ *constants::PROMOTE_32_BYTE_3_TO_128.get_unchecked(((v >> 24) & 0xFF) as usize)
        };

        Flat::from_raw(Block128(res))
    }
}

#[cfg(feature = "table-math")]
impl FlatPromote<Block64> for Block128 {
    #[inline(always)]
    fn promote_flat(val: Flat<Block64>) -> Flat<Self> {
        let v = val.into_raw().0;
        let res = unsafe {
            *constants::PROMOTE_64_BYTE_0_TO_128.get_unchecked((v & 0xFF) as usize)
                ^ *constants::PROMOTE_64_BYTE_1_TO_128.get_unchecked(((v >> 8) & 0xFF) as usize)
                ^ *constants::PROMOTE_64_BYTE_2_TO_128.get_unchecked(((v >> 16) & 0xFF) as usize)
                ^ *constants::PROMOTE_64_BYTE_3_TO_128.get_unchecked(((v >> 24) & 0xFF) as usize)
                ^ *constants::PROMOTE_64_BYTE_4_TO_128.get_unchecked(((v >> 32) & 0xFF) as usize)
                ^ *constants::PROMOTE_64_BYTE_5_TO_128.get_unchecked(((v >> 40) & 0xFF) as usize)
                ^ *constants::PROMOTE_64_BYTE_6_TO_128.get_unchecked(((v >> 48) & 0xFF) as usize)
                ^ *constants::PROMOTE_64_BYTE_7_TO_128.get_unchecked(((v >> 56) & 0xFF) as usize)
        };

        Flat::from_raw(Block128(res))
    }
}

// ===========================================
// Binary Field Extras
// ===========================================

impl_binary_field_extras!(
    Block128,
    map_ct_128_split,
    TRACE_MASK_128,
    SOLVE_QUADRATIC_BASIS_128
);

// ===========================================
// UTILS
// ===========================================

/// Returns `a * b` through the flat basis, φ⁻¹(φ(a) · φ(b)). Built
/// with `aes` on aarch64, with `pclmulqdq` and `sse4.1` on x86_64.
#[cfg(clmul)]
#[inline(always)]
pub fn mul_iso_128(a: Block128, b: Block128) -> Block128 {
    let a_flat = a.to_hardware();
    let b_flat = b.to_hardware();

    #[cfg(pmull)]
    let c_flat = Flat::from_raw(neon::mul_flat_128(a_flat.into_raw(), b_flat.into_raw()));

    #[cfg(pclmul)]
    let c_flat = Flat::from_raw(x86::mul_flat_128(a_flat.into_raw(), b_flat.into_raw()));

    c_flat.to_tower()
}

#[cfg(feature = "table-math")]
#[inline(always)]
pub(crate) fn apply_matrix_128(val: Block128, table: &[u128; 4096]) -> Block128 {
    let mut res = 0u128;
    let v = val.0;

    // [!] The Ghost isn't in the Shell @_@

    // 16 lookups (8-bit window)
    for i in 0..16 {
        let byte = (v >> (i * 8)) & 0xFF;
        let idx = (i * 256) + (byte as usize);

        // SAFETY:
        // idx = i * 256 + byte < 16 * 256 = table.len().
        res ^= unsafe { *table.get_unchecked(idx) };
    }

    Block128(res)
}

#[inline(always)]
fn map_ct_128_split(x: u128, basis: &[u128; 128]) -> u128 {
    let lo = x as u64;
    let hi = (x >> 64) as u64;

    let mut acc_lo = 0u64;
    let mut acc_hi = 0u64;
    let mut i = 0usize;

    while i < 64 {
        let m_lo = 0u64.wrapping_sub((lo >> i) & 1);
        let m_hi = 0u64.wrapping_sub((hi >> i) & 1);

        let a = basis[i];
        let b = basis[64 + i];

        acc_lo ^= ((a as u64) & m_lo) ^ ((b as u64) & m_hi);
        acc_hi ^= (((a >> 64) as u64) & m_lo) ^ (((b >> 64) as u64) & m_hi);

        i += 1;
    }

    (acc_lo as u128) | ((acc_hi as u128) << 64)
}

#[cfg(not(feature = "table-math"))]
#[inline(always)]
fn lift_ct<const N: usize>(x: u64, basis: &'static [u128; N]) -> u128 {
    let mut acc = 0u128;
    let mut i = 0usize;

    while i < N {
        let bit = (x >> i) & 1;
        let mask = 0u128.wrapping_sub(bit as u128);
        acc ^= basis[i] & mask;
        i += 1;
    }

    acc
}

#[cfg(all(any(target_arch = "aarch64", pclmul), not(feature = "table-math")))]
#[inline(always)]
fn promote_chunked<Src>(
    input: &[Flat<Src>],
    output: &mut [Flat<Block128>],
    kernel: unsafe fn(*const u8, *mut u128),
) where
    Src: HardwareField,
    Block128: FlatPromote<Src>,
{
    let n = input.len().min(output.len());
    let full = n / 16;

    for chunk in 0..full {
        let i = chunk * 16;

        // SAFETY:
        // i + 16 <= n <= both lengths; `kernel` reads 16 `Src`
        // from `input[i..]` and writes 16 to `output[i..]`.
        unsafe {
            kernel(
                input.as_ptr().add(i).cast::<u8>(),
                output.as_mut_ptr().add(i).cast::<u128>(),
            );
        }
    }

    for i in full * 16..n {
        output[i] = <Block128 as FlatPromote<Src>>::promote_flat(input[i]);
    }
}

#[cfg(all(avx512, not(feature = "table-math")))]
#[inline(always)]
fn promote_chunked_x4<Src>(
    input: &[Flat<Src>],
    output: &mut [Flat<Block128>],
    wide: unsafe fn(*const u8, *mut u128),
    kernel: unsafe fn(*const u8, *mut u128),
) where
    Src: HardwareField,
    Block128: FlatPromote<Src>,
{
    let n = input.len().min(output.len());
    let full = n / 64;

    for chunk in 0..full {
        let i = chunk * 64;

        // SAFETY:
        // i + 64 <= n <= both lengths; `wide` reads 64 `Src`
        // from `input[i..]` and writes 64 to `output[i..]`.
        unsafe {
            wide(
                input.as_ptr().add(i).cast::<u8>(),
                output.as_mut_ptr().add(i).cast::<u128>(),
            );
        }
    }

    promote_chunked(&input[full * 64..n], &mut output[full * 64..n], kernel);
}

// ===========================================
// 128-BIT SIMD INSTRUCTIONS
// ===========================================

#[cfg(target_arch = "aarch64")]
mod neon {
    use super::*;
    #[cfg(not(feature = "table-math"))]
    use crate::aarch64::transpose::transpose_16x16;
    use core::arch::aarch64::*;
    use core::mem::transmute;

    const _: () = assert!(constants::POLY_128 == 0x87, "verus twins hardcode R = 0x87");

    #[inline(always)]
    pub fn add_packed_128(lhs: PackedBlock128, rhs: PackedBlock128) -> PackedBlock128 {
        unsafe {
            // Block128 is packed into 4 elements
            // (512 bits), work with 4 registers.
            let l: [uint8x16_t; 4] = transmute(lhs.0);
            let r: [uint8x16_t; 4] = transmute(rhs.0);

            let res = [
                veorq_u8(l[0], r[0]),
                veorq_u8(l[1], r[1]),
                veorq_u8(l[2], r[2]),
                veorq_u8(l[3], r[3]),
            ];

            transmute(res)
        }
    }

    #[inline(always)]
    pub fn add_flat_128(a: Block128, b: Block128) -> Block128 {
        unsafe {
            // veor, not u128 ^:
            // stays in the mul kernel's register file.
            let l: uint8x16_t = transmute(a.0);
            let r: uint8x16_t = transmute(b.0);

            Block128(transmute::<uint8x16_t, u128>(veorq_u8(l, r)))
        }
    }

    #[cfg(pmull)]
    #[inline(always)]
    pub fn mul_flat_128(a: Block128, b: Block128) -> Block128 {
        unsafe {
            let a8: uint8x16_t = transmute(a.0);
            let b8: uint8x16_t = transmute(b.0);
            let ap: poly64x2_t = transmute(a8);
            let bp: poly64x2_t = transmute(b8);

            // Schoolbook, not Karatsuba:
            // issue width binds, not PMULL count.
            let bs: poly64x2_t = transmute(vextq_u8::<8>(b8, b8));

            let d0: uint8x16_t =
                transmute(vmull_p64(vgetq_lane_p64::<0>(ap), vgetq_lane_p64::<0>(bp)));
            let d2: uint8x16_t = transmute(vmull_high_p64(ap, bp));
            let x0: uint8x16_t =
                transmute(vmull_p64(vgetq_lane_p64::<0>(ap), vgetq_lane_p64::<0>(bs)));
            let x1: uint8x16_t = transmute(vmull_high_p64(ap, bs));

            let mid = veorq_u8(x0, x1);

            // 256-bit product limbs:
            // lo = [c0, c1], hi = [c2, c3].
            let zero = vdupq_n_u8(0);
            let lo = veorq_u8(d0, vextq_u8::<8>(zero, mid));
            let hi = veorq_u8(d2, vextq_u8::<8>(mid, zero));

            // Reduction P(x) = x^128 + R(x), R(x) = 0x87;
            // vdupq_n_p64, not [c; 2]: the repeat
            // form lowers to a memcpy libcall.
            let rv: poly64x2_t = vdupq_n_p64(constants::POLY_128 as u64);
            let hip: poly64x2_t = transmute(hi);

            let p0: uint8x16_t =
                transmute(vmull_p64(vgetq_lane_p64::<0>(hip), vgetq_lane_p64::<0>(rv)));
            let p1: uint8x16_t = transmute(vmull_high_p64(hip, rv));
            let p1p: poly64x2_t = transmute(p1);

            let fold = veorq_u8(p0, vextq_u8::<8>(zero, p1));

            // carry = hi lane of p1 < 2^7;
            // deg(carry·R) < 14: fits the low lane, no third fold.
            let carry_mul: uint8x16_t = transmute(vmull_high_p64(p1p, rv));

            let res = veorq_u8(veorq_u8(lo, fold), carry_mul);

            Block128(transmute::<uint8x16_t, u128>(res))
        }
    }

    /// CT packed promote:
    /// 16 × Block8 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u8`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_8_to_128(input: *const u8, output: *mut u128) {
        unsafe {
            let vals = vld1q_u8(input);

            let mask_0f = vdupq_n_u8(0x0F);
            let lo_nib = vandq_u8(vals, mask_0f);
            let hi_nib = vshrq_n_u8::<4>(vals);

            let mut out = [vdupq_n_u8(0); 16];

            macro_rules! lookup {
                ($j:expr, $lo:ident, $hi:ident, $dst:ident) => {{
                    let t0 = vld1q_u8(constants::NIBBLE_PROMOTE_8_0_TO_128[$j].as_ptr());
                    let t1 = vld1q_u8(constants::NIBBLE_PROMOTE_8_1_TO_128[$j].as_ptr());

                    $dst[$j] = veorq_u8(vqtbl1q_u8(t0, $lo), vqtbl1q_u8(t1, $hi));
                }};
            }

            lookup!(0, lo_nib, hi_nib, out);
            lookup!(1, lo_nib, hi_nib, out);
            lookup!(2, lo_nib, hi_nib, out);
            lookup!(3, lo_nib, hi_nib, out);
            lookup!(4, lo_nib, hi_nib, out);
            lookup!(5, lo_nib, hi_nib, out);
            lookup!(6, lo_nib, hi_nib, out);
            lookup!(7, lo_nib, hi_nib, out);
            lookup!(8, lo_nib, hi_nib, out);
            lookup!(9, lo_nib, hi_nib, out);
            lookup!(10, lo_nib, hi_nib, out);
            lookup!(11, lo_nib, hi_nib, out);
            lookup!(12, lo_nib, hi_nib, out);
            lookup!(13, lo_nib, hi_nib, out);
            lookup!(14, lo_nib, hi_nib, out);
            lookup!(15, lo_nib, hi_nib, out);

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                vst1q_u8(output.add(i).cast::<u8>(), *elem);
            }
        }
    }

    /// CT packed promote:
    /// 16 × Block16 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u16`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_16_to_128(input: *const u8, output: *mut u128) {
        unsafe {
            let raw0 = vld1q_u8(input);
            let raw1 = vld1q_u8(input.add(16));

            let lo_bytes = vuzp1q_u8(raw0, raw1);
            let hi_bytes = vuzp2q_u8(raw0, raw1);

            let mask_0f = vdupq_n_u8(0x0F);
            let n0 = vandq_u8(lo_bytes, mask_0f);
            let n1 = vshrq_n_u8::<4>(lo_bytes);
            let n2 = vandq_u8(hi_bytes, mask_0f);
            let n3 = vshrq_n_u8::<4>(hi_bytes);

            let mut out = [vdupq_n_u8(0); 16];

            macro_rules! lookup {
                ($j:expr, $n0:ident, $n1:ident, $n2:ident, $n3:ident, $dst:ident) => {{
                    let t0 = vld1q_u8(constants::NIBBLE_PROMOTE_16_0_TO_128[$j].as_ptr());
                    let t1 = vld1q_u8(constants::NIBBLE_PROMOTE_16_1_TO_128[$j].as_ptr());
                    let t2 = vld1q_u8(constants::NIBBLE_PROMOTE_16_2_TO_128[$j].as_ptr());
                    let t3 = vld1q_u8(constants::NIBBLE_PROMOTE_16_3_TO_128[$j].as_ptr());

                    $dst[$j] = veorq_u8(
                        veorq_u8(vqtbl1q_u8(t0, $n0), vqtbl1q_u8(t1, $n1)),
                        veorq_u8(vqtbl1q_u8(t2, $n2), vqtbl1q_u8(t3, $n3)),
                    );
                }};
            }

            lookup!(0, n0, n1, n2, n3, out);
            lookup!(1, n0, n1, n2, n3, out);
            lookup!(2, n0, n1, n2, n3, out);
            lookup!(3, n0, n1, n2, n3, out);
            lookup!(4, n0, n1, n2, n3, out);
            lookup!(5, n0, n1, n2, n3, out);
            lookup!(6, n0, n1, n2, n3, out);
            lookup!(7, n0, n1, n2, n3, out);
            lookup!(8, n0, n1, n2, n3, out);
            lookup!(9, n0, n1, n2, n3, out);
            lookup!(10, n0, n1, n2, n3, out);
            lookup!(11, n0, n1, n2, n3, out);
            lookup!(12, n0, n1, n2, n3, out);
            lookup!(13, n0, n1, n2, n3, out);
            lookup!(14, n0, n1, n2, n3, out);
            lookup!(15, n0, n1, n2, n3, out);

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                vst1q_u8(output.add(i).cast::<u8>(), *elem);
            }
        }
    }

    /// CT packed promote:
    /// 16 × Block32 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u32`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_32_to_128(input: *const u8, output: *mut u128) {
        unsafe {
            let raw0 = vld1q_u8(input);
            let raw1 = vld1q_u8(input.add(16));
            let raw2 = vld1q_u8(input.add(32));
            let raw3 = vld1q_u8(input.add(48));

            let a02 = vuzp1q_u8(raw0, raw1);
            let a13 = vuzp2q_u8(raw0, raw1);
            let b02 = vuzp1q_u8(raw2, raw3);
            let b13 = vuzp2q_u8(raw2, raw3);

            let byte0 = vuzp1q_u8(a02, b02);
            let byte2 = vuzp2q_u8(a02, b02);
            let byte1 = vuzp1q_u8(a13, b13);
            let byte3 = vuzp2q_u8(a13, b13);

            let mask_0f = vdupq_n_u8(0x0F);
            let n0 = vandq_u8(byte0, mask_0f);
            let n1 = vshrq_n_u8::<4>(byte0);
            let n2 = vandq_u8(byte1, mask_0f);
            let n3 = vshrq_n_u8::<4>(byte1);
            let n4 = vandq_u8(byte2, mask_0f);
            let n5 = vshrq_n_u8::<4>(byte2);
            let n6 = vandq_u8(byte3, mask_0f);
            let n7 = vshrq_n_u8::<4>(byte3);

            let mut out = [vdupq_n_u8(0); 16];

            macro_rules! lookup {
                ($j:expr, $n0:ident, $n1:ident, $n2:ident, $n3:ident,
                 $n4:ident, $n5:ident, $n6:ident, $n7:ident, $dst:ident) => {{
                    let t0 = vld1q_u8(constants::NIBBLE_PROMOTE_32_0_TO_128[$j].as_ptr());
                    let t1 = vld1q_u8(constants::NIBBLE_PROMOTE_32_1_TO_128[$j].as_ptr());
                    let t2 = vld1q_u8(constants::NIBBLE_PROMOTE_32_2_TO_128[$j].as_ptr());
                    let t3 = vld1q_u8(constants::NIBBLE_PROMOTE_32_3_TO_128[$j].as_ptr());
                    let t4 = vld1q_u8(constants::NIBBLE_PROMOTE_32_4_TO_128[$j].as_ptr());
                    let t5 = vld1q_u8(constants::NIBBLE_PROMOTE_32_5_TO_128[$j].as_ptr());
                    let t6 = vld1q_u8(constants::NIBBLE_PROMOTE_32_6_TO_128[$j].as_ptr());
                    let t7 = vld1q_u8(constants::NIBBLE_PROMOTE_32_7_TO_128[$j].as_ptr());

                    $dst[$j] = veorq_u8(
                        veorq_u8(
                            veorq_u8(vqtbl1q_u8(t0, $n0), vqtbl1q_u8(t1, $n1)),
                            veorq_u8(vqtbl1q_u8(t2, $n2), vqtbl1q_u8(t3, $n3)),
                        ),
                        veorq_u8(
                            veorq_u8(vqtbl1q_u8(t4, $n4), vqtbl1q_u8(t5, $n5)),
                            veorq_u8(vqtbl1q_u8(t6, $n6), vqtbl1q_u8(t7, $n7)),
                        ),
                    );
                }};
            }

            lookup!(0, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(1, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(2, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(3, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(4, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(5, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(6, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(7, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(8, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(9, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(10, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(11, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(12, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(13, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(14, n0, n1, n2, n3, n4, n5, n6, n7, out);
            lookup!(15, n0, n1, n2, n3, n4, n5, n6, n7, out);

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                vst1q_u8(output.add(i).cast::<u8>(), *elem);
            }
        }
    }

    /// CT packed promote:
    /// 16 × Block64 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u64`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_64_to_128(input: *const u8, output: *mut u128) {
        unsafe {
            let raw0 = vld1q_u8(input);
            let raw1 = vld1q_u8(input.add(16));
            let raw2 = vld1q_u8(input.add(32));
            let raw3 = vld1q_u8(input.add(48));
            let raw4 = vld1q_u8(input.add(64));
            let raw5 = vld1q_u8(input.add(80));
            let raw6 = vld1q_u8(input.add(96));
            let raw7 = vld1q_u8(input.add(112));

            let e01 = vuzp1q_u8(raw0, raw1);
            let o01 = vuzp2q_u8(raw0, raw1);
            let e23 = vuzp1q_u8(raw2, raw3);
            let o23 = vuzp2q_u8(raw2, raw3);
            let e45 = vuzp1q_u8(raw4, raw5);
            let o45 = vuzp2q_u8(raw4, raw5);
            let e67 = vuzp1q_u8(raw6, raw7);
            let o67 = vuzp2q_u8(raw6, raw7);

            let e0_lo = vuzp1q_u8(e01, e23);
            let e2_lo = vuzp2q_u8(e01, e23);
            let o1_lo = vuzp1q_u8(o01, o23);
            let o3_lo = vuzp2q_u8(o01, o23);
            let e0_hi = vuzp1q_u8(e45, e67);
            let e2_hi = vuzp2q_u8(e45, e67);
            let o1_hi = vuzp1q_u8(o45, o67);
            let o3_hi = vuzp2q_u8(o45, o67);

            let byte0 = vuzp1q_u8(e0_lo, e0_hi);
            let byte4 = vuzp2q_u8(e0_lo, e0_hi);
            let byte1 = vuzp1q_u8(o1_lo, o1_hi);
            let byte5 = vuzp2q_u8(o1_lo, o1_hi);
            let byte2 = vuzp1q_u8(e2_lo, e2_hi);
            let byte6 = vuzp2q_u8(e2_lo, e2_hi);
            let byte3 = vuzp1q_u8(o3_lo, o3_hi);
            let byte7 = vuzp2q_u8(o3_lo, o3_hi);

            let mask_0f = vdupq_n_u8(0x0F);
            let nib = [
                vandq_u8(byte0, mask_0f),
                vshrq_n_u8::<4>(byte0),
                vandq_u8(byte1, mask_0f),
                vshrq_n_u8::<4>(byte1),
                vandq_u8(byte2, mask_0f),
                vshrq_n_u8::<4>(byte2),
                vandq_u8(byte3, mask_0f),
                vshrq_n_u8::<4>(byte3),
                vandq_u8(byte4, mask_0f),
                vshrq_n_u8::<4>(byte4),
                vandq_u8(byte5, mask_0f),
                vshrq_n_u8::<4>(byte5),
                vandq_u8(byte6, mask_0f),
                vshrq_n_u8::<4>(byte6),
                vandq_u8(byte7, mask_0f),
                vshrq_n_u8::<4>(byte7),
            ];

            let mut out = [vdupq_n_u8(0); 16];

            macro_rules! lookup {
                ($j:expr, $nib:ident, $dst:ident) => {{
                    let t0 = vld1q_u8(constants::NIBBLE_PROMOTE_64_0_TO_128[$j].as_ptr());
                    let t1 = vld1q_u8(constants::NIBBLE_PROMOTE_64_1_TO_128[$j].as_ptr());
                    let t2 = vld1q_u8(constants::NIBBLE_PROMOTE_64_2_TO_128[$j].as_ptr());
                    let t3 = vld1q_u8(constants::NIBBLE_PROMOTE_64_3_TO_128[$j].as_ptr());
                    let t4 = vld1q_u8(constants::NIBBLE_PROMOTE_64_4_TO_128[$j].as_ptr());
                    let t5 = vld1q_u8(constants::NIBBLE_PROMOTE_64_5_TO_128[$j].as_ptr());
                    let t6 = vld1q_u8(constants::NIBBLE_PROMOTE_64_6_TO_128[$j].as_ptr());
                    let t7 = vld1q_u8(constants::NIBBLE_PROMOTE_64_7_TO_128[$j].as_ptr());
                    let t8 = vld1q_u8(constants::NIBBLE_PROMOTE_64_8_TO_128[$j].as_ptr());
                    let t9 = vld1q_u8(constants::NIBBLE_PROMOTE_64_9_TO_128[$j].as_ptr());
                    let t10 = vld1q_u8(constants::NIBBLE_PROMOTE_64_10_TO_128[$j].as_ptr());
                    let t11 = vld1q_u8(constants::NIBBLE_PROMOTE_64_11_TO_128[$j].as_ptr());
                    let t12 = vld1q_u8(constants::NIBBLE_PROMOTE_64_12_TO_128[$j].as_ptr());
                    let t13 = vld1q_u8(constants::NIBBLE_PROMOTE_64_13_TO_128[$j].as_ptr());
                    let t14 = vld1q_u8(constants::NIBBLE_PROMOTE_64_14_TO_128[$j].as_ptr());
                    let t15 = vld1q_u8(constants::NIBBLE_PROMOTE_64_15_TO_128[$j].as_ptr());

                    $dst[$j] = veorq_u8(
                        veorq_u8(
                            veorq_u8(
                                veorq_u8(vqtbl1q_u8(t0, $nib[0]), vqtbl1q_u8(t1, $nib[1])),
                                veorq_u8(vqtbl1q_u8(t2, $nib[2]), vqtbl1q_u8(t3, $nib[3])),
                            ),
                            veorq_u8(
                                veorq_u8(vqtbl1q_u8(t4, $nib[4]), vqtbl1q_u8(t5, $nib[5])),
                                veorq_u8(vqtbl1q_u8(t6, $nib[6]), vqtbl1q_u8(t7, $nib[7])),
                            ),
                        ),
                        veorq_u8(
                            veorq_u8(
                                veorq_u8(vqtbl1q_u8(t8, $nib[8]), vqtbl1q_u8(t9, $nib[9])),
                                veorq_u8(vqtbl1q_u8(t10, $nib[10]), vqtbl1q_u8(t11, $nib[11])),
                            ),
                            veorq_u8(
                                veorq_u8(vqtbl1q_u8(t12, $nib[12]), vqtbl1q_u8(t13, $nib[13])),
                                veorq_u8(vqtbl1q_u8(t14, $nib[14]), vqtbl1q_u8(t15, $nib[15])),
                            ),
                        ),
                    );
                }};
            }

            lookup!(0, nib, out);
            lookup!(1, nib, out);
            lookup!(2, nib, out);
            lookup!(3, nib, out);
            lookup!(4, nib, out);
            lookup!(5, nib, out);
            lookup!(6, nib, out);
            lookup!(7, nib, out);
            lookup!(8, nib, out);
            lookup!(9, nib, out);
            lookup!(10, nib, out);
            lookup!(11, nib, out);
            lookup!(12, nib, out);
            lookup!(13, nib, out);
            lookup!(14, nib, out);
            lookup!(15, nib, out);

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                vst1q_u8(output.add(i).cast::<u8>(), *elem);
            }
        }
    }
}

#[cfg(pclmul)]
mod x86 {
    use super::*;
    #[cfg(avx512)]
    use crate::x86_64::mul::mul_flat_128x4;
    #[cfg(not(feature = "table-math"))]
    use crate::x86_64::transpose::transpose_16x16;
    #[cfg(all(avx512, not(feature = "table-math")))]
    use crate::x86_64::transpose::transpose_16x16x4;
    use core::arch::x86_64::*;
    use core::mem::transmute;

    const _: () = assert!(constants::POLY_128 == 0x87, "verus twins hardcode R = 0x87");

    #[cfg(not(avx512))]
    #[inline(always)]
    pub fn add_packed_128(lhs: PackedBlock128, rhs: PackedBlock128) -> PackedBlock128 {
        // SAFETY:
        // PackedBlock128 and [__m128i; 4] are 64 bytes, every pattern valid.
        unsafe {
            let l: [__m128i; 4] = transmute(lhs.0);
            let r: [__m128i; 4] = transmute(rhs.0);

            let res = [
                _mm_xor_si128(l[0], r[0]),
                _mm_xor_si128(l[1], r[1]),
                _mm_xor_si128(l[2], r[2]),
                _mm_xor_si128(l[3], r[3]),
            ];

            transmute(res)
        }
    }

    #[cfg(avx512)]
    #[inline(always)]
    pub fn add_packed_128(lhs: PackedBlock128, rhs: PackedBlock128) -> PackedBlock128 {
        // SAFETY:
        // cfg(avx512) builds enable avx512f;
        // PackedBlock128 and __m512i are 64 bytes, every pattern valid.
        unsafe {
            let l: __m512i = transmute(lhs.0);
            let r: __m512i = transmute(rhs.0);

            transmute(_mm512_xor_si512(l, r))
        }
    }

    #[inline(always)]
    pub fn add_flat_128(a: Block128, b: Block128) -> Block128 {
        // SAFETY:
        // u128 and __m128i are 16 bytes, every pattern valid.
        unsafe {
            // pxor, not u128 ^:
            // stays in the mul kernel's register file.
            let l: __m128i = transmute(a.0);
            let r: __m128i = transmute(b.0);

            Block128(transmute::<__m128i, u128>(_mm_xor_si128(l, r)))
        }
    }

    #[inline(always)]
    pub fn mul_flat_128(a: Block128, b: Block128) -> Block128 {
        // SAFETY:
        // cfg(pclmul) builds enable pclmulqdq and sse4.1;
        // u128 and __m128i are 16 bytes, every pattern valid.
        unsafe {
            let a: __m128i = transmute(a.0);
            let b: __m128i = transmute(b.0);

            let d0 = _mm_clmulepi64_si128::<0x00>(a, b);
            let d2 = _mm_clmulepi64_si128::<0x11>(a, b);

            // Karatsuba, not schoolbook: on Intel PCLMULQDQ has
            // one port, an xmm shuffle two from Ice Lake on.
            let a_sum = _mm_xor_si128(a, _mm_srli_si128::<8>(a));
            let b_sum = _mm_xor_si128(b, _mm_srli_si128::<8>(b));

            let m = _mm_clmulepi64_si128::<0x00>(a_sum, b_sum);

            // Fold by R ^ 1 through one qword swap in place of two
            // byte shifts: the 1 cancels hi(d2) in v and lo(v) in res.
            let k = _mm_cvtsi64_si128((constants::POLY_128 ^ 1) as i64);

            let top = _mm_clmulepi64_si128::<0x01>(d2, k);
            let u = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(m, d0), d2), top);

            let v = _mm_xor_si128(d2, _mm_shuffle_epi32::<0x4e>(u));
            let low = _mm_clmulepi64_si128::<0x00>(v, k);

            let res = _mm_xor_si128(_mm_xor_si128(d0, v), low);

            Block128(transmute::<__m128i, u128>(res))
        }
    }

    #[cfg(avx512)]
    #[inline(always)]
    pub fn mul_flat_packed_128(lhs: PackedBlock128, rhs: PackedBlock128) -> PackedBlock128 {
        // SAFETY:
        // PackedBlock128 and __m512i are 64 bytes, every pattern valid.
        unsafe {
            let l: __m512i = transmute(lhs.0);
            let r: __m512i = transmute(rhs.0);

            transmute(mul_flat_128x4(l, r))
        }
    }

    /// CT packed promote:
    /// 16 × Block8 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u8`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_8_to_128(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(pclmul) builds enable sse4.1, which implies ssse3;
        // the caller upholds the pointer contract.
        unsafe {
            let vals = _mm_loadu_si128(input.cast());

            let mask_0f: __m128i = transmute(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128);
            let lo_nib = _mm_and_si128(vals, mask_0f);
            let hi_nib = _mm_and_si128(_mm_srli_epi16::<4>(vals), mask_0f);

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m128i = transmute(constants::NIBBLE_PROMOTE_8_0_TO_128[$j]);
                    let t1: __m128i = transmute(constants::NIBBLE_PROMOTE_8_1_TO_128[$j]);

                    _mm_xor_si128(_mm_shuffle_epi8(t0, lo_nib), _mm_shuffle_epi8(t1, hi_nib))
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                _mm_storeu_si128(output.add(i).cast(), *elem);
            }
        }
    }

    /// CT packed promote:
    /// 16 × Block16 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u16`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_16_to_128(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(pclmul) builds enable sse4.1, which implies ssse3;
        // the caller upholds the pointer contract.
        unsafe {
            let raw0 = _mm_loadu_si128(input.cast());
            let raw1 = _mm_loadu_si128(input.add(16).cast());

            let by_byte = transmute::<[u8; 16], __m128i>([
                0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15,
            ]);
            let s0 = _mm_shuffle_epi8(raw0, by_byte);
            let s1 = _mm_shuffle_epi8(raw1, by_byte);

            let lo_bytes = _mm_unpacklo_epi64(s0, s1);
            let hi_bytes = _mm_unpackhi_epi64(s0, s1);

            let mask_0f: __m128i = transmute(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128);
            let n0 = _mm_and_si128(lo_bytes, mask_0f);
            let n1 = _mm_and_si128(_mm_srli_epi16::<4>(lo_bytes), mask_0f);
            let n2 = _mm_and_si128(hi_bytes, mask_0f);
            let n3 = _mm_and_si128(_mm_srli_epi16::<4>(hi_bytes), mask_0f);

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m128i = transmute(constants::NIBBLE_PROMOTE_16_0_TO_128[$j]);
                    let t1: __m128i = transmute(constants::NIBBLE_PROMOTE_16_1_TO_128[$j]);
                    let t2: __m128i = transmute(constants::NIBBLE_PROMOTE_16_2_TO_128[$j]);
                    let t3: __m128i = transmute(constants::NIBBLE_PROMOTE_16_3_TO_128[$j]);

                    _mm_xor_si128(
                        _mm_xor_si128(_mm_shuffle_epi8(t0, n0), _mm_shuffle_epi8(t1, n1)),
                        _mm_xor_si128(_mm_shuffle_epi8(t2, n2), _mm_shuffle_epi8(t3, n3)),
                    )
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                _mm_storeu_si128(output.add(i).cast(), *elem);
            }
        }
    }

    /// CT packed promote:
    /// 16 × Block32 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u32`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_32_to_128(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(pclmul) builds enable sse4.1, which implies ssse3;
        // the caller upholds the pointer contract.
        unsafe {
            let raw0 = _mm_loadu_si128(input.cast());
            let raw1 = _mm_loadu_si128(input.add(16).cast());
            let raw2 = _mm_loadu_si128(input.add(32).cast());
            let raw3 = _mm_loadu_si128(input.add(48).cast());

            let by_byte = transmute::<[u8; 16], __m128i>([
                0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15,
            ]);
            let s0 = _mm_shuffle_epi8(raw0, by_byte);
            let s1 = _mm_shuffle_epi8(raw1, by_byte);
            let s2 = _mm_shuffle_epi8(raw2, by_byte);
            let s3 = _mm_shuffle_epi8(raw3, by_byte);

            let a01 = _mm_unpacklo_epi32(s0, s1);
            let a23 = _mm_unpackhi_epi32(s0, s1);
            let b01 = _mm_unpacklo_epi32(s2, s3);
            let b23 = _mm_unpackhi_epi32(s2, s3);

            let byte0 = _mm_unpacklo_epi64(a01, b01);
            let byte1 = _mm_unpackhi_epi64(a01, b01);
            let byte2 = _mm_unpacklo_epi64(a23, b23);
            let byte3 = _mm_unpackhi_epi64(a23, b23);

            let mask_0f: __m128i = transmute(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128);
            let n0 = _mm_and_si128(byte0, mask_0f);
            let n1 = _mm_and_si128(_mm_srli_epi16::<4>(byte0), mask_0f);
            let n2 = _mm_and_si128(byte1, mask_0f);
            let n3 = _mm_and_si128(_mm_srli_epi16::<4>(byte1), mask_0f);
            let n4 = _mm_and_si128(byte2, mask_0f);
            let n5 = _mm_and_si128(_mm_srli_epi16::<4>(byte2), mask_0f);
            let n6 = _mm_and_si128(byte3, mask_0f);
            let n7 = _mm_and_si128(_mm_srli_epi16::<4>(byte3), mask_0f);

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m128i = transmute(constants::NIBBLE_PROMOTE_32_0_TO_128[$j]);
                    let t1: __m128i = transmute(constants::NIBBLE_PROMOTE_32_1_TO_128[$j]);
                    let t2: __m128i = transmute(constants::NIBBLE_PROMOTE_32_2_TO_128[$j]);
                    let t3: __m128i = transmute(constants::NIBBLE_PROMOTE_32_3_TO_128[$j]);
                    let t4: __m128i = transmute(constants::NIBBLE_PROMOTE_32_4_TO_128[$j]);
                    let t5: __m128i = transmute(constants::NIBBLE_PROMOTE_32_5_TO_128[$j]);
                    let t6: __m128i = transmute(constants::NIBBLE_PROMOTE_32_6_TO_128[$j]);
                    let t7: __m128i = transmute(constants::NIBBLE_PROMOTE_32_7_TO_128[$j]);

                    _mm_xor_si128(
                        _mm_xor_si128(
                            _mm_xor_si128(_mm_shuffle_epi8(t0, n0), _mm_shuffle_epi8(t1, n1)),
                            _mm_xor_si128(_mm_shuffle_epi8(t2, n2), _mm_shuffle_epi8(t3, n3)),
                        ),
                        _mm_xor_si128(
                            _mm_xor_si128(_mm_shuffle_epi8(t4, n4), _mm_shuffle_epi8(t5, n5)),
                            _mm_xor_si128(_mm_shuffle_epi8(t6, n6), _mm_shuffle_epi8(t7, n7)),
                        ),
                    )
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                _mm_storeu_si128(output.add(i).cast(), *elem);
            }
        }
    }

    /// CT packed promote:
    /// 16 × Block64 -> 16 × Block128 via nibble decomposition.
    ///
    /// # Safety
    /// `input` must be readable for 16 `u64`,
    /// `output` writable for 16 `u128`.
    #[cfg(not(feature = "table-math"))]
    #[inline(always)]
    pub unsafe fn promote_batch_64_to_128(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(pclmul) builds enable sse4.1, which implies ssse3;
        // the caller upholds the pointer contract.
        unsafe {
            let raw0 = _mm_loadu_si128(input.cast());
            let raw1 = _mm_loadu_si128(input.add(16).cast());
            let raw2 = _mm_loadu_si128(input.add(32).cast());
            let raw3 = _mm_loadu_si128(input.add(48).cast());
            let raw4 = _mm_loadu_si128(input.add(64).cast());
            let raw5 = _mm_loadu_si128(input.add(80).cast());
            let raw6 = _mm_loadu_si128(input.add(96).cast());
            let raw7 = _mm_loadu_si128(input.add(112).cast());

            let by_byte = transmute::<[u8; 16], __m128i>([
                0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15,
            ]);
            let s0 = _mm_shuffle_epi8(raw0, by_byte);
            let s1 = _mm_shuffle_epi8(raw1, by_byte);
            let s2 = _mm_shuffle_epi8(raw2, by_byte);
            let s3 = _mm_shuffle_epi8(raw3, by_byte);
            let s4 = _mm_shuffle_epi8(raw4, by_byte);
            let s5 = _mm_shuffle_epi8(raw5, by_byte);
            let s6 = _mm_shuffle_epi8(raw6, by_byte);
            let s7 = _mm_shuffle_epi8(raw7, by_byte);

            let a03 = _mm_unpacklo_epi16(s0, s1);
            let a47 = _mm_unpackhi_epi16(s0, s1);
            let b03 = _mm_unpacklo_epi16(s2, s3);
            let b47 = _mm_unpackhi_epi16(s2, s3);
            let c03 = _mm_unpacklo_epi16(s4, s5);
            let c47 = _mm_unpackhi_epi16(s4, s5);
            let d03 = _mm_unpacklo_epi16(s6, s7);
            let d47 = _mm_unpackhi_epi16(s6, s7);

            let ab01 = _mm_unpacklo_epi32(a03, b03);
            let ab23 = _mm_unpackhi_epi32(a03, b03);
            let ab45 = _mm_unpacklo_epi32(a47, b47);
            let ab67 = _mm_unpackhi_epi32(a47, b47);
            let cd01 = _mm_unpacklo_epi32(c03, d03);
            let cd23 = _mm_unpackhi_epi32(c03, d03);
            let cd45 = _mm_unpacklo_epi32(c47, d47);
            let cd67 = _mm_unpackhi_epi32(c47, d47);

            let byte0 = _mm_unpacklo_epi64(ab01, cd01);
            let byte1 = _mm_unpackhi_epi64(ab01, cd01);
            let byte2 = _mm_unpacklo_epi64(ab23, cd23);
            let byte3 = _mm_unpackhi_epi64(ab23, cd23);
            let byte4 = _mm_unpacklo_epi64(ab45, cd45);
            let byte5 = _mm_unpackhi_epi64(ab45, cd45);
            let byte6 = _mm_unpacklo_epi64(ab67, cd67);
            let byte7 = _mm_unpackhi_epi64(ab67, cd67);

            let mask_0f: __m128i = transmute(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128);
            let nib = [
                _mm_and_si128(byte0, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte0), mask_0f),
                _mm_and_si128(byte1, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte1), mask_0f),
                _mm_and_si128(byte2, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte2), mask_0f),
                _mm_and_si128(byte3, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte3), mask_0f),
                _mm_and_si128(byte4, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte4), mask_0f),
                _mm_and_si128(byte5, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte5), mask_0f),
                _mm_and_si128(byte6, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte6), mask_0f),
                _mm_and_si128(byte7, mask_0f),
                _mm_and_si128(_mm_srli_epi16::<4>(byte7), mask_0f),
            ];

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m128i = transmute(constants::NIBBLE_PROMOTE_64_0_TO_128[$j]);
                    let t1: __m128i = transmute(constants::NIBBLE_PROMOTE_64_1_TO_128[$j]);
                    let t2: __m128i = transmute(constants::NIBBLE_PROMOTE_64_2_TO_128[$j]);
                    let t3: __m128i = transmute(constants::NIBBLE_PROMOTE_64_3_TO_128[$j]);
                    let t4: __m128i = transmute(constants::NIBBLE_PROMOTE_64_4_TO_128[$j]);
                    let t5: __m128i = transmute(constants::NIBBLE_PROMOTE_64_5_TO_128[$j]);
                    let t6: __m128i = transmute(constants::NIBBLE_PROMOTE_64_6_TO_128[$j]);
                    let t7: __m128i = transmute(constants::NIBBLE_PROMOTE_64_7_TO_128[$j]);
                    let t8: __m128i = transmute(constants::NIBBLE_PROMOTE_64_8_TO_128[$j]);
                    let t9: __m128i = transmute(constants::NIBBLE_PROMOTE_64_9_TO_128[$j]);
                    let t10: __m128i = transmute(constants::NIBBLE_PROMOTE_64_10_TO_128[$j]);
                    let t11: __m128i = transmute(constants::NIBBLE_PROMOTE_64_11_TO_128[$j]);
                    let t12: __m128i = transmute(constants::NIBBLE_PROMOTE_64_12_TO_128[$j]);
                    let t13: __m128i = transmute(constants::NIBBLE_PROMOTE_64_13_TO_128[$j]);
                    let t14: __m128i = transmute(constants::NIBBLE_PROMOTE_64_14_TO_128[$j]);
                    let t15: __m128i = transmute(constants::NIBBLE_PROMOTE_64_15_TO_128[$j]);

                    let l0 = _mm_shuffle_epi8(t0, nib[0]);
                    let l1 = _mm_shuffle_epi8(t1, nib[1]);
                    let l2 = _mm_shuffle_epi8(t2, nib[2]);
                    let l3 = _mm_shuffle_epi8(t3, nib[3]);
                    let l4 = _mm_shuffle_epi8(t4, nib[4]);
                    let l5 = _mm_shuffle_epi8(t5, nib[5]);
                    let l6 = _mm_shuffle_epi8(t6, nib[6]);
                    let l7 = _mm_shuffle_epi8(t7, nib[7]);
                    let l8 = _mm_shuffle_epi8(t8, nib[8]);
                    let l9 = _mm_shuffle_epi8(t9, nib[9]);
                    let l10 = _mm_shuffle_epi8(t10, nib[10]);
                    let l11 = _mm_shuffle_epi8(t11, nib[11]);
                    let l12 = _mm_shuffle_epi8(t12, nib[12]);
                    let l13 = _mm_shuffle_epi8(t13, nib[13]);
                    let l14 = _mm_shuffle_epi8(t14, nib[14]);
                    let l15 = _mm_shuffle_epi8(t15, nib[15]);

                    _mm_xor_si128(
                        _mm_xor_si128(
                            _mm_xor_si128(_mm_xor_si128(l0, l1), _mm_xor_si128(l2, l3)),
                            _mm_xor_si128(_mm_xor_si128(l4, l5), _mm_xor_si128(l6, l7)),
                        ),
                        _mm_xor_si128(
                            _mm_xor_si128(_mm_xor_si128(l8, l9), _mm_xor_si128(l10, l11)),
                            _mm_xor_si128(_mm_xor_si128(l12, l13), _mm_xor_si128(l14, l15)),
                        ),
                    )
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            let elems = transpose_16x16(&out);
            for (i, elem) in elems.iter().enumerate() {
                _mm_storeu_si128(output.add(i).cast(), *elem);
            }
        }
    }

    /// CT packed promote:
    /// 64 × Block8 -> 64 × Block128, the 16-element
    /// kernel in each 128-bit lane.
    ///
    /// # Safety
    /// `input` must be readable for 64 `u8`,
    /// `output` writable for 64 `u128`.
    #[cfg(all(avx512, not(feature = "table-math")))]
    #[inline(always)]
    pub unsafe fn promote_batch_8_to_128x4(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(avx512) builds enable avx512f and avx512bw;
        // the caller upholds the pointer contract.
        unsafe {
            let vals = _mm512_loadu_si512(input.cast());

            let mask_0f: __m512i = transmute([0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128; 4]);
            let lo_nib = _mm512_and_si512(vals, mask_0f);
            let hi_nib = _mm512_and_si512(_mm512_srli_epi16::<4>(vals), mask_0f);

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m512i = transmute([constants::NIBBLE_PROMOTE_8_0_TO_128[$j]; 4]);
                    let t1: __m512i = transmute([constants::NIBBLE_PROMOTE_8_1_TO_128[$j]; 4]);

                    _mm512_xor_si512(
                        _mm512_shuffle_epi8(t0, lo_nib),
                        _mm512_shuffle_epi8(t1, hi_nib),
                    )
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            store_lanes(&transpose_16x16x4(&out), 16, output);
        }
    }

    /// CT packed promote:
    /// 64 × Block16 -> 64 × Block128, the 16-element
    /// kernel in each 128-bit lane.
    ///
    /// # Safety
    /// `input` must be readable for 64 `u16`,
    /// `output` writable for 64 `u128`.
    #[cfg(all(avx512, not(feature = "table-math")))]
    #[inline(always)]
    pub unsafe fn promote_batch_16_to_128x4(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(avx512) builds enable avx512f and avx512bw;
        // the caller upholds the pointer contract.
        unsafe {
            let raw0 = _mm512_loadu_si512(input.cast());
            let raw1 = _mm512_loadu_si512(input.add(64).cast());

            let by_byte = transmute::<[[u8; 16]; 4], __m512i>(
                [[0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15]; 4],
            );
            let s0 = _mm512_shuffle_epi8(raw0, by_byte);
            let s1 = _mm512_shuffle_epi8(raw1, by_byte);

            let lo_bytes = _mm512_unpacklo_epi64(s0, s1);
            let hi_bytes = _mm512_unpackhi_epi64(s0, s1);

            let mask_0f: __m512i = transmute([0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128; 4]);
            let n0 = _mm512_and_si512(lo_bytes, mask_0f);
            let n1 = _mm512_and_si512(_mm512_srli_epi16::<4>(lo_bytes), mask_0f);
            let n2 = _mm512_and_si512(hi_bytes, mask_0f);
            let n3 = _mm512_and_si512(_mm512_srli_epi16::<4>(hi_bytes), mask_0f);

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m512i = transmute([constants::NIBBLE_PROMOTE_16_0_TO_128[$j]; 4]);
                    let t1: __m512i = transmute([constants::NIBBLE_PROMOTE_16_1_TO_128[$j]; 4]);
                    let t2: __m512i = transmute([constants::NIBBLE_PROMOTE_16_2_TO_128[$j]; 4]);
                    let t3: __m512i = transmute([constants::NIBBLE_PROMOTE_16_3_TO_128[$j]; 4]);

                    _mm512_xor_si512(
                        _mm512_xor_si512(_mm512_shuffle_epi8(t0, n0), _mm512_shuffle_epi8(t1, n1)),
                        _mm512_xor_si512(_mm512_shuffle_epi8(t2, n2), _mm512_shuffle_epi8(t3, n3)),
                    )
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            store_lanes(&transpose_16x16x4(&out), 8, output);
        }
    }

    /// CT packed promote:
    /// 64 × Block32 -> 64 × Block128, the 16-element
    /// kernel in each 128-bit lane.
    ///
    /// # Safety
    /// `input` must be readable for 64 `u32`,
    /// `output` writable for 64 `u128`.
    #[cfg(all(avx512, not(feature = "table-math")))]
    #[inline(always)]
    pub unsafe fn promote_batch_32_to_128x4(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(avx512) builds enable avx512f and avx512bw;
        // the caller upholds the pointer contract.
        unsafe {
            let raw0 = _mm512_loadu_si512(input.cast());
            let raw1 = _mm512_loadu_si512(input.add(64).cast());
            let raw2 = _mm512_loadu_si512(input.add(128).cast());
            let raw3 = _mm512_loadu_si512(input.add(192).cast());

            let by_byte = transmute::<[[u8; 16]; 4], __m512i>(
                [[0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]; 4],
            );
            let s0 = _mm512_shuffle_epi8(raw0, by_byte);
            let s1 = _mm512_shuffle_epi8(raw1, by_byte);
            let s2 = _mm512_shuffle_epi8(raw2, by_byte);
            let s3 = _mm512_shuffle_epi8(raw3, by_byte);

            let a01 = _mm512_unpacklo_epi32(s0, s1);
            let a23 = _mm512_unpackhi_epi32(s0, s1);
            let b01 = _mm512_unpacklo_epi32(s2, s3);
            let b23 = _mm512_unpackhi_epi32(s2, s3);

            let byte0 = _mm512_unpacklo_epi64(a01, b01);
            let byte1 = _mm512_unpackhi_epi64(a01, b01);
            let byte2 = _mm512_unpacklo_epi64(a23, b23);
            let byte3 = _mm512_unpackhi_epi64(a23, b23);

            let mask_0f: __m512i = transmute([0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128; 4]);
            let n0 = _mm512_and_si512(byte0, mask_0f);
            let n1 = _mm512_and_si512(_mm512_srli_epi16::<4>(byte0), mask_0f);
            let n2 = _mm512_and_si512(byte1, mask_0f);
            let n3 = _mm512_and_si512(_mm512_srli_epi16::<4>(byte1), mask_0f);
            let n4 = _mm512_and_si512(byte2, mask_0f);
            let n5 = _mm512_and_si512(_mm512_srli_epi16::<4>(byte2), mask_0f);
            let n6 = _mm512_and_si512(byte3, mask_0f);
            let n7 = _mm512_and_si512(_mm512_srli_epi16::<4>(byte3), mask_0f);

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m512i = transmute([constants::NIBBLE_PROMOTE_32_0_TO_128[$j]; 4]);
                    let t1: __m512i = transmute([constants::NIBBLE_PROMOTE_32_1_TO_128[$j]; 4]);
                    let t2: __m512i = transmute([constants::NIBBLE_PROMOTE_32_2_TO_128[$j]; 4]);
                    let t3: __m512i = transmute([constants::NIBBLE_PROMOTE_32_3_TO_128[$j]; 4]);
                    let t4: __m512i = transmute([constants::NIBBLE_PROMOTE_32_4_TO_128[$j]; 4]);
                    let t5: __m512i = transmute([constants::NIBBLE_PROMOTE_32_5_TO_128[$j]; 4]);
                    let t6: __m512i = transmute([constants::NIBBLE_PROMOTE_32_6_TO_128[$j]; 4]);
                    let t7: __m512i = transmute([constants::NIBBLE_PROMOTE_32_7_TO_128[$j]; 4]);

                    _mm512_xor_si512(
                        _mm512_xor_si512(
                            _mm512_xor_si512(
                                _mm512_shuffle_epi8(t0, n0),
                                _mm512_shuffle_epi8(t1, n1),
                            ),
                            _mm512_xor_si512(
                                _mm512_shuffle_epi8(t2, n2),
                                _mm512_shuffle_epi8(t3, n3),
                            ),
                        ),
                        _mm512_xor_si512(
                            _mm512_xor_si512(
                                _mm512_shuffle_epi8(t4, n4),
                                _mm512_shuffle_epi8(t5, n5),
                            ),
                            _mm512_xor_si512(
                                _mm512_shuffle_epi8(t6, n6),
                                _mm512_shuffle_epi8(t7, n7),
                            ),
                        ),
                    )
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            store_lanes(&transpose_16x16x4(&out), 4, output);
        }
    }

    /// CT packed promote:
    /// 64 × Block64 -> 64 × Block128, the 16-element
    /// kernel in each 128-bit lane.
    ///
    /// # Safety
    /// `input` must be readable for 64 `u64`,
    /// `output` writable for 64 `u128`.
    #[cfg(all(avx512, not(feature = "table-math")))]
    #[inline(always)]
    pub unsafe fn promote_batch_64_to_128x4(input: *const u8, output: *mut u128) {
        // SAFETY:
        // cfg(avx512) builds enable avx512f and avx512bw;
        // the caller upholds the pointer contract.
        unsafe {
            let raw0 = _mm512_loadu_si512(input.cast());
            let raw1 = _mm512_loadu_si512(input.add(64).cast());
            let raw2 = _mm512_loadu_si512(input.add(128).cast());
            let raw3 = _mm512_loadu_si512(input.add(192).cast());
            let raw4 = _mm512_loadu_si512(input.add(256).cast());
            let raw5 = _mm512_loadu_si512(input.add(320).cast());
            let raw6 = _mm512_loadu_si512(input.add(384).cast());
            let raw7 = _mm512_loadu_si512(input.add(448).cast());

            let by_byte = transmute::<[[u8; 16]; 4], __m512i>(
                [[0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15]; 4],
            );
            let s0 = _mm512_shuffle_epi8(raw0, by_byte);
            let s1 = _mm512_shuffle_epi8(raw1, by_byte);
            let s2 = _mm512_shuffle_epi8(raw2, by_byte);
            let s3 = _mm512_shuffle_epi8(raw3, by_byte);
            let s4 = _mm512_shuffle_epi8(raw4, by_byte);
            let s5 = _mm512_shuffle_epi8(raw5, by_byte);
            let s6 = _mm512_shuffle_epi8(raw6, by_byte);
            let s7 = _mm512_shuffle_epi8(raw7, by_byte);

            let a03 = _mm512_unpacklo_epi16(s0, s1);
            let a47 = _mm512_unpackhi_epi16(s0, s1);
            let b03 = _mm512_unpacklo_epi16(s2, s3);
            let b47 = _mm512_unpackhi_epi16(s2, s3);
            let c03 = _mm512_unpacklo_epi16(s4, s5);
            let c47 = _mm512_unpackhi_epi16(s4, s5);
            let d03 = _mm512_unpacklo_epi16(s6, s7);
            let d47 = _mm512_unpackhi_epi16(s6, s7);

            let ab01 = _mm512_unpacklo_epi32(a03, b03);
            let ab23 = _mm512_unpackhi_epi32(a03, b03);
            let ab45 = _mm512_unpacklo_epi32(a47, b47);
            let ab67 = _mm512_unpackhi_epi32(a47, b47);
            let cd01 = _mm512_unpacklo_epi32(c03, d03);
            let cd23 = _mm512_unpackhi_epi32(c03, d03);
            let cd45 = _mm512_unpacklo_epi32(c47, d47);
            let cd67 = _mm512_unpackhi_epi32(c47, d47);

            let byte0 = _mm512_unpacklo_epi64(ab01, cd01);
            let byte1 = _mm512_unpackhi_epi64(ab01, cd01);
            let byte2 = _mm512_unpacklo_epi64(ab23, cd23);
            let byte3 = _mm512_unpackhi_epi64(ab23, cd23);
            let byte4 = _mm512_unpacklo_epi64(ab45, cd45);
            let byte5 = _mm512_unpackhi_epi64(ab45, cd45);
            let byte6 = _mm512_unpacklo_epi64(ab67, cd67);
            let byte7 = _mm512_unpackhi_epi64(ab67, cd67);

            let mask_0f: __m512i = transmute([0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_u128; 4]);
            let nib = [
                _mm512_and_si512(byte0, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte0), mask_0f),
                _mm512_and_si512(byte1, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte1), mask_0f),
                _mm512_and_si512(byte2, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte2), mask_0f),
                _mm512_and_si512(byte3, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte3), mask_0f),
                _mm512_and_si512(byte4, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte4), mask_0f),
                _mm512_and_si512(byte5, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte5), mask_0f),
                _mm512_and_si512(byte6, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte6), mask_0f),
                _mm512_and_si512(byte7, mask_0f),
                _mm512_and_si512(_mm512_srli_epi16::<4>(byte7), mask_0f),
            ];

            macro_rules! lookup {
                ($j:expr) => {{
                    let t0: __m512i = transmute([constants::NIBBLE_PROMOTE_64_0_TO_128[$j]; 4]);
                    let t1: __m512i = transmute([constants::NIBBLE_PROMOTE_64_1_TO_128[$j]; 4]);
                    let t2: __m512i = transmute([constants::NIBBLE_PROMOTE_64_2_TO_128[$j]; 4]);
                    let t3: __m512i = transmute([constants::NIBBLE_PROMOTE_64_3_TO_128[$j]; 4]);
                    let t4: __m512i = transmute([constants::NIBBLE_PROMOTE_64_4_TO_128[$j]; 4]);
                    let t5: __m512i = transmute([constants::NIBBLE_PROMOTE_64_5_TO_128[$j]; 4]);
                    let t6: __m512i = transmute([constants::NIBBLE_PROMOTE_64_6_TO_128[$j]; 4]);
                    let t7: __m512i = transmute([constants::NIBBLE_PROMOTE_64_7_TO_128[$j]; 4]);
                    let t8: __m512i = transmute([constants::NIBBLE_PROMOTE_64_8_TO_128[$j]; 4]);
                    let t9: __m512i = transmute([constants::NIBBLE_PROMOTE_64_9_TO_128[$j]; 4]);
                    let t10: __m512i = transmute([constants::NIBBLE_PROMOTE_64_10_TO_128[$j]; 4]);
                    let t11: __m512i = transmute([constants::NIBBLE_PROMOTE_64_11_TO_128[$j]; 4]);
                    let t12: __m512i = transmute([constants::NIBBLE_PROMOTE_64_12_TO_128[$j]; 4]);
                    let t13: __m512i = transmute([constants::NIBBLE_PROMOTE_64_13_TO_128[$j]; 4]);
                    let t14: __m512i = transmute([constants::NIBBLE_PROMOTE_64_14_TO_128[$j]; 4]);
                    let t15: __m512i = transmute([constants::NIBBLE_PROMOTE_64_15_TO_128[$j]; 4]);

                    let l0 = _mm512_shuffle_epi8(t0, nib[0]);
                    let l1 = _mm512_shuffle_epi8(t1, nib[1]);
                    let l2 = _mm512_shuffle_epi8(t2, nib[2]);
                    let l3 = _mm512_shuffle_epi8(t3, nib[3]);
                    let l4 = _mm512_shuffle_epi8(t4, nib[4]);
                    let l5 = _mm512_shuffle_epi8(t5, nib[5]);
                    let l6 = _mm512_shuffle_epi8(t6, nib[6]);
                    let l7 = _mm512_shuffle_epi8(t7, nib[7]);
                    let l8 = _mm512_shuffle_epi8(t8, nib[8]);
                    let l9 = _mm512_shuffle_epi8(t9, nib[9]);
                    let l10 = _mm512_shuffle_epi8(t10, nib[10]);
                    let l11 = _mm512_shuffle_epi8(t11, nib[11]);
                    let l12 = _mm512_shuffle_epi8(t12, nib[12]);
                    let l13 = _mm512_shuffle_epi8(t13, nib[13]);
                    let l14 = _mm512_shuffle_epi8(t14, nib[14]);
                    let l15 = _mm512_shuffle_epi8(t15, nib[15]);

                    _mm512_xor_si512(
                        _mm512_xor_si512(
                            _mm512_xor_si512(_mm512_xor_si512(l0, l1), _mm512_xor_si512(l2, l3)),
                            _mm512_xor_si512(_mm512_xor_si512(l4, l5), _mm512_xor_si512(l6, l7)),
                        ),
                        _mm512_xor_si512(
                            _mm512_xor_si512(_mm512_xor_si512(l8, l9), _mm512_xor_si512(l10, l11)),
                            _mm512_xor_si512(
                                _mm512_xor_si512(l12, l13),
                                _mm512_xor_si512(l14, l15),
                            ),
                        ),
                    )
                }};
            }

            let out = [
                lookup!(0),
                lookup!(1),
                lookup!(2),
                lookup!(3),
                lookup!(4),
                lookup!(5),
                lookup!(6),
                lookup!(7),
                lookup!(8),
                lookup!(9),
                lookup!(10),
                lookup!(11),
                lookup!(12),
                lookup!(13),
                lookup!(14),
                lookup!(15),
            ];

            store_lanes(&transpose_16x16x4(&out), 2, output);
        }
    }

    /// Stores lane `l` of `elems[i]` at element
    /// `4 * per * (i / per) + i % per + per * l` of `output`:
    /// a 128-bit lane of the input holds `per` elements.
    ///
    /// # Safety
    /// `per` is 16, 8, 4 or 2 and
    /// `output` writable for 64 `u128`.
    #[cfg(all(avx512, not(feature = "table-math")))]
    #[inline(always)]
    unsafe fn store_lanes(elems: &[__m512i; 16], per: usize, output: *mut u128) {
        for (i, elem) in elems.iter().enumerate() {
            let at = 4 * per * (i / per) + i % per;

            // SAFETY:
            // [__m128i; 4] and __m512i are 64 bytes, every pattern valid;
            // at + per * l <= 63, inside the caller's 64 elements.
            unsafe {
                let lanes: [__m128i; 4] = transmute(*elem);
                for (l, lane) in lanes.iter().enumerate() {
                    _mm_storeu_si128(output.add(at + per * l).cast(), *lane);
                }
            }
        }
    }
}

// ==================================
// BLOCK 128 TESTS
// ==================================

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use proptest::prelude::*;
    use rand::{RngExt, rng};

    // ==================================
    // BASIC
    // ==================================

    #[test]
    fn tower_constants() {
        // Check that tau is propagated correctly
        // For Block128, tau must be (0, 1) from Block64.
        let tau128 = Block128::EXTENSION_TAU;
        let (lo128, hi128) = tau128.split();
        assert_eq!(lo128, Block64::ZERO);
        assert_eq!(hi128, Block64::TAU);
    }

    #[test]
    fn add_truth() {
        let zero = Block128::ZERO;
        let one = Block128::ONE;

        assert_eq!(zero + zero, zero);
        assert_eq!(zero + one, one);
        assert_eq!(one + zero, one);
        assert_eq!(one + one, zero);
    }

    #[test]
    fn mul_truth() {
        let zero = Block128::ZERO;
        let one = Block128::ONE;

        assert_eq!(zero * zero, zero);
        assert_eq!(zero * one, zero);
        assert_eq!(one * one, one);
    }

    #[test]
    fn add() {
        // 5 ^ 3 = 6
        // 101 ^ 011 = 110
        assert_eq!(Block128(5) + Block128(3), Block128(6));
    }

    #[test]
    fn mul_simple() {
        // Check for prime numbers (without overflow)
        // x^1 * x^1 = x^2 (2 * 2 = 4)
        assert_eq!(Block128(2) * Block128(2), Block128(4));
    }

    #[test]
    fn mul_overflow() {
        // Reduction verification (AES test vectors)
        // Example from the AES specification:
        // 0x57 * 0x83 = 0xC1
        assert_eq!(Block128(0x57) * Block128(0x83), Block128(0xC1));
    }

    #[test]
    fn karatsuba_correctness() {
        // Let's check using Block128 as an example
        // Let A = X (hi=1, lo=0)
        // Let B = X (hi=1, lo=0)
        // A * B = X^2
        // According to the rule:
        // X^2 = X + tau
        // Where tau for Block64 = 0x2000_0000_0000_0000.
        // So the result should be:
        // hi=1 (X), lo=0x20 (tau)

        // Construct X manually
        let x = Block128::new(Block64::ZERO, Block64::ONE);
        let squared = x * x;

        // Verify result via splitting
        let (res_lo, res_hi) = squared.split();

        assert_eq!(res_hi, Block64::ONE, "X^2 should contain X component");
        assert_eq!(
            res_lo,
            Block64(0x2000_0000_0000_0000),
            "X^2 should contain tau component (0x2000_0000_0000_0000)"
        );
    }

    #[test]
    fn mul_tau_matches_mul() {
        let mut rng = rng();
        let edges = [
            Block128::ZERO,
            Block128::ONE,
            Block128::TAU,
            Block128(u128::MAX),
        ];

        let random = (0..1000).map(|_| Block128(rng.random()));

        for x in edges.into_iter().chain(random) {
            assert_eq!(
                x.mul_tau(),
                x * Block128::EXTENSION_TAU,
                "Block128 mul_tau mismatch at {:#034x}",
                x.0
            );
        }
    }

    #[test]
    fn security_zeroize() {
        // Setup sensitive data
        let mut secret_val = Block128::from(0xDEAD_BEEF_CAFE_BABE_u128);
        assert_ne!(secret_val, Block128::ZERO);

        // Nuke it
        secret_val.zeroize();

        // Verify absolute zero
        assert_eq!(secret_val, Block128::ZERO, "Memory was not wiped!");

        // Check internal bytes just to be sure
        assert_eq!(secret_val.0, 0u128, "Underlying memory leak detected");
    }

    #[test]
    fn invert_zero() {
        // Ensure strictly that 0 cannot be inverted.
        assert_eq!(
            Block128::ZERO.invert(),
            Block128::ZERO,
            "invert(0) must return 0"
        );
    }

    #[test]
    fn inversion_random() {
        let mut rng = rng();
        for _i in 0..1000 {
            let val = Block128(rng.random());

            if val != Block128::ZERO {
                let inv = val.invert();
                let identity = val * inv;

                assert_eq!(
                    identity,
                    Block128::ONE,
                    "Inversion identity failed: a * a^-1 != 1"
                );
            }
        }
    }

    #[test]
    fn tower_embedding() {
        let mut rng = rng();
        for _ in 0..100 {
            let a = Block64(rng.random());
            let b = Block64(rng.random());

            // 1. Structure check: Lifting Block64 -> Block128
            let a_lifted: Block128 = a.into();
            let (lo, hi) = a_lifted.split();

            assert_eq!(lo, a, "Embedding structure failed: low part mismatch");
            assert_eq!(
                hi,
                Block64::ZERO,
                "Embedding structure failed: high part must be zero"
            );

            // 2. Addition Homomorphism
            let sum_sub = a + b;
            let sum_lifted: Block128 = sum_sub.into();
            let sum_in_super = Block128::from(a) + Block128::from(b);

            assert_eq!(sum_lifted, sum_in_super, "Homomorphism failed: add");

            // 3. Multiplication Homomorphism
            // If I multiply two small numbers inside the big field,
            // the result must be the same as multiplying them in the small field
            // and then converting.
            let prod_sub = a * b;
            let prod_lifted: Block128 = prod_sub.into();
            let prod_in_super = Block128::from(a) * Block128::from(b);

            assert_eq!(prod_lifted, prod_in_super, "Homomorphism failed: mul");
        }
    }

    // ==================================
    // HARDWARE
    // ==================================

    #[test]
    fn isomorphism_roundtrip() {
        let mut rng = rng();
        for _ in 0..1000 {
            let val = Block128(rng.random::<u128>());
            assert_eq!(val.to_hardware().to_tower(), val);
        }
    }

    #[cfg(not(feature = "table-math"))]
    #[test]
    fn map_ct_128_split_is_column_map() {
        let mut rng = rng();

        for basis in [&TOWER_TO_FLAT_BASIS_128.0, &FLAT_TO_TOWER_BASIS_128.0] {
            for (i, &col) in basis.iter().enumerate() {
                assert_eq!(map_ct_128_split(1u128 << i, basis), col, "unit vector {i}");
            }

            for _ in 0..1000 {
                let x = rng.random::<u128>();
                let expected = basis
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| (x >> i) & 1 == 1)
                    .fold(0, |acc, (_, &col)| acc ^ col);

                assert_eq!(map_ct_128_split(x, basis), expected, "x = {x:#x}");
            }
        }
    }

    #[test]
    fn flat_mul_homomorphism() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block128(rng.random());
            let b = Block128(rng.random());

            let expected_flat = (a * b).to_hardware();
            let actual_flat = a.to_hardware() * b.to_hardware();

            assert_eq!(
                actual_flat, expected_flat,
                "Block128 flat multiplication mismatch: (a*b)^H != a^H * b^H"
            );
        }
    }

    #[test]
    fn packed_consistency() {
        let mut rng = rng();
        for _ in 0..100 {
            let mut a_vals = [Block128::ZERO; 4];
            let mut b_vals = [Block128::ZERO; 4];

            for i in 0..4 {
                a_vals[i] = Block128(rng.random::<u128>());
                b_vals[i] = Block128(rng.random::<u128>());
            }

            let a_flat_vals = a_vals.map(|x| x.to_hardware());
            let b_flat_vals = b_vals.map(|x| x.to_hardware());
            let a_packed = Flat::<Block128>::pack(&a_flat_vals);
            let b_packed = Flat::<Block128>::pack(&b_flat_vals);

            // 1. Test SIMD Add (Check 512-bit / 4-register XOR)
            let add_res = Block128::add_hardware_packed(a_packed, b_packed);

            let mut add_out = [Block128::ZERO.to_hardware(); 4];
            Flat::<Block128>::unpack(add_res, &mut add_out);

            for i in 0..4 {
                assert_eq!(
                    add_out[i],
                    (a_vals[i] + b_vals[i]).to_hardware(),
                    "Block128 SIMD add mismatch at index {}",
                    i
                );
            }

            // 2. Test SIMD Mul (Flat basis)
            let mul_res = Block128::mul_hardware_packed(a_packed, b_packed);

            let mut mul_out = [Block128::ZERO.to_hardware(); 4];
            Flat::<Block128>::unpack(mul_res, &mut mul_out);

            for i in 0..4 {
                let expected_flat = (a_vals[i] * b_vals[i]).to_hardware();
                assert_eq!(
                    mul_out[i], expected_flat,
                    "Block128 SIMD mul mismatch at index {}",
                    i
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
        let mut data = [Block128::ZERO; PACKED_WIDTH_128];
        for v in data.iter_mut() {
            *v = Block128(rng.random());
        }

        let packed = Block128::pack(&data);
        let mut unpacked = [Block128::ZERO; PACKED_WIDTH_128];
        Block128::unpack(packed, &mut unpacked);
        assert_eq!(data, unpacked);
    }

    #[test]
    fn packed_add_consistency() {
        let mut rng = rng();
        let mut a_vals = [Block128::ZERO; PACKED_WIDTH_128];
        let mut b_vals = [Block128::ZERO; PACKED_WIDTH_128];

        for i in 0..PACKED_WIDTH_128 {
            a_vals[i] = Block128(rng.random());
            b_vals[i] = Block128(rng.random());
        }

        let res_packed = Block128::pack(&a_vals) + Block128::pack(&b_vals);
        let mut res_unpacked = [Block128::ZERO; PACKED_WIDTH_128];
        Block128::unpack(res_packed, &mut res_unpacked);

        for i in 0..PACKED_WIDTH_128 {
            assert_eq!(res_unpacked[i], a_vals[i] + b_vals[i]);
        }
    }

    #[test]
    fn packed_mul_consistency() {
        let mut rng = rng();

        for _ in 0..1000 {
            // Check 1000 random cases.
            // Generate random inputs
            let mut a_arr = [Block128::ZERO; PACKED_WIDTH_128];
            let mut b_arr = [Block128::ZERO; PACKED_WIDTH_128];

            for i in 0..PACKED_WIDTH_128 {
                // Generate random u128
                let val_a: u128 = rng.random();
                let val_b: u128 = rng.random();
                a_arr[i] = Block128(val_a);
                b_arr[i] = Block128(val_b);
            }

            let a_packed = PackedBlock128(a_arr);
            let b_packed = PackedBlock128(b_arr);

            // Perform SIMD multiplication
            let c_packed = a_packed * b_packed;

            // Verify against Scalar multiplication
            let mut c_expected = [Block128::ZERO; PACKED_WIDTH_128];
            for i in 0..PACKED_WIDTH_128 {
                c_expected[i] = a_arr[i] * b_arr[i];
            }

            assert_eq!(c_packed.0, c_expected, "SIMD multiplication mismatch!");
        }
    }

    // ==================================
    // CT LIFTING BASIS
    // ==================================

    #[inline(always)]
    fn promote_block8_tables(val: Block8) -> Block128 {
        // Current (table) lifting: flat/hardware byte -> tower byte -> Block128 flat.
        let idx_flat = val.0 as usize;
        let tower_byte = unsafe { *constants::FLAT_TO_TOWER_8.get_unchecked(idx_flat) };
        let idx_tower = tower_byte as usize;

        Block128(unsafe { *constants::TOWER_TO_FLAT_128.get_unchecked(idx_tower) })
    }

    #[inline(always)]
    fn promote_block16_tables(val: Block16) -> Block128 {
        let v_flat = val.0;

        let mut v_tower = 0u16;
        for i in 0..2 {
            let byte = ((v_flat >> (i * 8)) & 0xFF) as usize;
            let idx = (i * 256) + byte;
            v_tower ^= unsafe { *constants::FLAT_TO_TOWER_16.get_unchecked(idx) };
        }

        let mut res = 0u128;
        for i in 0..2 {
            let byte = ((v_tower >> (i * 8)) & 0xFF) as usize;
            let idx = (i * 256) + byte;
            res ^= unsafe { *constants::TOWER_TO_FLAT_128.get_unchecked(idx) };
        }

        Block128(res)
    }

    #[inline(always)]
    fn promote_block32_tables(val: Block32) -> Block128 {
        let v_flat = val.0;

        let mut v_tower = 0u32;
        for i in 0..4 {
            let byte = ((v_flat >> (i * 8)) & 0xFF) as usize;
            let idx = (i * 256) + byte;
            v_tower ^= unsafe { *constants::FLAT_TO_TOWER_32.get_unchecked(idx) };
        }

        let mut res = 0u128;
        for i in 0..4 {
            let byte = ((v_tower >> (i * 8)) & 0xFF) as usize;
            let idx = (i * 256) + byte;
            res ^= unsafe { *constants::TOWER_TO_FLAT_128.get_unchecked(idx) };
        }

        Block128(res)
    }

    #[inline(always)]
    fn promote_block64_tables(val: Block64) -> Block128 {
        let v_flat = val.0;

        let mut v_tower = 0u64;
        for i in 0..8 {
            let byte = ((v_flat >> (i * 8)) & 0xFF) as usize;
            let idx = (i * 256) + byte;
            v_tower ^= unsafe { *constants::FLAT_TO_TOWER_64.get_unchecked(idx) };
        }

        let mut res = 0u128;
        for i in 0..8 {
            let byte = ((v_tower >> (i * 8)) & 0xFF) as usize;
            let idx = (i * 256) + byte;
            res ^= unsafe { *constants::TOWER_TO_FLAT_128.get_unchecked(idx) };
        }

        Block128(res)
    }

    #[test]
    fn lift_from_partial_hardware_matches_tables_block8_exhaustive() {
        for x in 0u16..=u8::MAX as u16 {
            let v = Block8(x as u8);
            let got = Block128::promote_flat(Flat::from_raw(v)).into_raw();
            let expected = promote_block8_tables(v);

            assert_eq!(got, expected);
        }
    }

    #[test]
    fn lift_from_partial_hardware_matches_tables_block16_exhaustive() {
        for x in 0..=u16::MAX {
            let v = Block16(x);
            let got = Block128::promote_flat(Flat::from_raw(v)).into_raw();
            let expected = promote_block16_tables(v);

            assert_eq!(got, expected);
        }
    }

    #[test]
    fn lift_from_partial_hardware_matches_tables_block32_random() {
        let mut rng = rng();
        for _ in 0..10_000 {
            let v = Block32(rng.random::<u32>());
            let got = Block128::promote_flat(Flat::from_raw(v)).into_raw();
            let expected = promote_block32_tables(v);

            assert_eq!(got, expected);
        }
    }

    #[test]
    fn lift_from_partial_hardware_matches_tables_block64_random() {
        let mut rng = rng();
        for _ in 0..10_000 {
            let v = Block64(rng.random::<u64>());
            let got = Block128::promote_flat(Flat::from_raw(v)).into_raw();
            let expected = promote_block64_tables(v);

            assert_eq!(got, expected);
        }
    }

    // ==================================
    // PROMOTE BATCH + EDGE CASES
    // ==================================

    #[test]
    fn promote_flat_batch_matches_scalar_block8() {
        let mut rng = rng();
        let input: Vec<Flat<Block8>> = (0..64)
            .map(|_| Block8(rng.random::<u8>()).to_hardware())
            .collect();

        let mut batch_out = vec![Flat::from_raw(Block128::ZERO); 64];
        Block128::promote_flat_batch(&input, &mut batch_out);

        for (i, &v) in input.iter().enumerate() {
            let scalar = Block128::promote_flat(v);
            assert_eq!(batch_out[i], scalar, "batch/scalar mismatch at index {}", i);
        }
    }

    #[test]
    fn promote_flat_batch_matches_scalar_block16() {
        let mut rng = rng();
        let input: Vec<Flat<Block16>> = (0..32)
            .map(|_| Block16(rng.random::<u16>()).to_hardware())
            .collect();

        let mut batch_out = vec![Flat::from_raw(Block128::ZERO); 32];
        Block128::promote_flat_batch(&input, &mut batch_out);

        for (i, &v) in input.iter().enumerate() {
            assert_eq!(
                batch_out[i],
                Block128::promote_flat(v),
                "batch/scalar mismatch at index {}",
                i
            );
        }
    }

    #[test]
    fn promote_flat_batch_matches_scalar_block32() {
        let mut rng = rng();
        let input: Vec<Flat<Block32>> = (0..16)
            .map(|_| Block32(rng.random::<u32>()).to_hardware())
            .collect();

        let mut batch_out = vec![Flat::from_raw(Block128::ZERO); 16];
        Block128::promote_flat_batch(&input, &mut batch_out);

        for (i, &v) in input.iter().enumerate() {
            assert_eq!(
                batch_out[i],
                Block128::promote_flat(v),
                "batch/scalar mismatch at index {}",
                i
            );
        }
    }

    #[test]
    fn promote_flat_batch_matches_scalar_block64() {
        let mut rng = rng();
        let input: Vec<Flat<Block64>> = (0..40)
            .map(|_| Block64(rng.random::<u64>()).to_hardware())
            .collect();

        let mut batch_out = vec![Flat::from_raw(Block128::ZERO); 40];
        Block128::promote_flat_batch(&input, &mut batch_out);

        for (i, &v) in input.iter().enumerate() {
            assert_eq!(
                batch_out[i],
                Block128::promote_flat(v),
                "batch/scalar mismatch at index {}",
                i
            );
        }
    }

    #[test]
    fn promote_flat_batch_partial_slice() {
        let input: Vec<Flat<Block8>> = (0..16).map(|i| Block8(i as u8).to_hardware()).collect();

        // Output shorter than input
        let mut out_short = vec![Flat::from_raw(Block128::ZERO); 5];
        Block128::promote_flat_batch(&input, &mut out_short);

        for i in 0..5 {
            assert_eq!(out_short[i], Block128::promote_flat(input[i]));
        }

        // Input shorter than output
        let short_input = &input[..3];
        let mut out_long = vec![Flat::from_raw(Block128::ZERO); 10];

        Block128::promote_flat_batch(short_input, &mut out_long);

        for i in 0..3 {
            assert_eq!(out_long[i], Block128::promote_flat(short_input[i]));
        }

        // Elements beyond input length untouched
        for val in &out_long[3..10] {
            assert_eq!(*val, Flat::from_raw(Block128::ZERO));
        }
    }

    #[test]
    fn promote_edge_zero() {
        let zero = Flat::from_raw(Block8(0));
        let promoted = Block128::promote_flat(zero);

        assert_eq!(
            promoted,
            Flat::from_raw(Block128::ZERO),
            "promote(0) must be 0"
        );

        // Batch:
        // all-zero input
        let input = vec![zero; 16];
        let mut output = vec![Flat::from_raw(Block128(0xDEAD)); 16];

        Block128::promote_flat_batch(&input, &mut output);

        for o in &output {
            assert_eq!(*o, Flat::from_raw(Block128::ZERO));
        }
    }

    #[test]
    fn promote_edge_one() {
        let one_flat8 = Block8::ONE.to_hardware();
        let one_flat128 = Block128::ONE.to_hardware();

        assert_eq!(
            Block128::promote_flat(one_flat8),
            one_flat128,
            "promote(1) must equal 1 in target field"
        );
    }

    #[test]
    fn promote_edge_max_block8() {
        let max = Flat::from_raw(Block8(0xFF));
        let promoted = Block128::promote_flat(max);

        // Must not be zero
        assert_ne!(promoted, Flat::from_raw(Block128::ZERO));

        // Roundtrip through tower
        // must preserve embedding.
        let tower_8 = max.to_tower();
        let tower_128 = Block128::from(tower_8);

        assert_eq!(promoted.to_tower(), tower_128);
    }

    #[test]
    fn promote_edge_single_bits() {
        for bit in 0..8 {
            let val = Flat::from_raw(Block8(1u8 << bit));
            let promoted = Block128::promote_flat(val);

            // Must not be zero
            assert_ne!(
                promoted,
                Flat::from_raw(Block128::ZERO),
                "single-bit {} promoted to zero",
                bit
            );

            // Tower roundtrip
            let tower_8 = val.to_tower();
            let tower_128 = Block128::from(tower_8);

            assert_eq!(
                promoted.to_tower(),
                tower_128,
                "tower roundtrip failed for bit {}",
                bit
            );
        }
    }

    #[test]
    fn promote_edge_alternating_packed() {
        let input: Vec<Flat<Block8>> = (0..16)
            .map(|i| {
                if i % 2 == 0 {
                    Flat::from_raw(Block8(0x00))
                } else {
                    Flat::from_raw(Block8(0xFF))
                }
            })
            .collect();

        let mut output = vec![Flat::from_raw(Block128::ZERO); 16];
        Block128::promote_flat_batch(&input, &mut output);

        for (i, &v) in input.iter().enumerate() {
            assert_eq!(
                output[i],
                Block128::promote_flat(v),
                "alternating mismatch at {}",
                i
            );
        }
    }

    #[test]
    fn promote_edge_all_same_packed() {
        let val = Flat::from_raw(Block8(0x42));
        let expected = Block128::promote_flat(val);

        let input = vec![val; 16];
        let mut output = vec![Flat::from_raw(Block128::ZERO); 16];

        Block128::promote_flat_batch(&input, &mut output);

        for (i, o) in output.iter().enumerate() {
            assert_eq!(*o, expected, "all-same mismatch at {}", i);
        }
    }

    #[test]
    fn promote_tower_roundtrip_block8() {
        for x in 0u16..=u8::MAX as u16 {
            let b8 = Block8(x as u8);
            let promoted = Block128::promote_flat(b8.to_hardware());
            let tower_128 = promoted.to_tower();
            let embedded = Block128::from(b8);

            assert_eq!(
                tower_128, embedded,
                "tower roundtrip failed for Block8({})",
                x
            );
        }
    }

    #[test]
    fn promote_tower_roundtrip_block16() {
        let mut rng = rng();
        for _ in 0..10_000 {
            let v = Block16(rng.random::<u16>());
            let promoted = Block128::promote_flat(v.to_hardware());
            let tower_128 = promoted.to_tower();
            let embedded = Block128::from(v);

            assert_eq!(
                tower_128, embedded,
                "tower roundtrip failed for Block16({})",
                v.0
            );
        }
    }

    #[test]
    fn promote_tower_roundtrip_block32() {
        let mut rng = rng();
        for _ in 0..10_000 {
            let v = Block32(rng.random::<u32>());
            let promoted = Block128::promote_flat(v.to_hardware());
            let tower_128 = promoted.to_tower();
            let embedded = Block128::from(v);

            assert_eq!(
                tower_128, embedded,
                "tower roundtrip failed for Block32({})",
                v.0
            );
        }
    }

    #[test]
    fn promote_tower_roundtrip_block64() {
        let mut rng = rng();
        for _ in 0..10_000 {
            let v = Block64(rng.random::<u64>());
            let promoted = Block128::promote_flat(v.to_hardware());
            let tower_128 = promoted.to_tower();
            let embedded = Block128::from(v);

            assert_eq!(
                tower_128, embedded,
                "tower roundtrip failed for Block64({})",
                v.0
            );
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_add_block8() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block8(rng.random::<u8>());
            let b = Block8(rng.random::<u8>());

            let promote_a = Block128::promote_flat(a.to_hardware());
            let promote_b = Block128::promote_flat(b.to_hardware());
            let promote_sum = Block128::promote_flat((a + b).to_hardware());

            assert_eq!(
                promote_a + promote_b,
                promote_sum,
                "add homomorphism: promote(a)+promote(b) != promote(a+b)"
            );
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_mul_block8() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block8(rng.random::<u8>());
            let b = Block8(rng.random::<u8>());

            let promote_a = Block128::promote_flat(a.to_hardware());
            let promote_b = Block128::promote_flat(b.to_hardware());
            let promote_prod = Block128::promote_flat((a * b).to_hardware());

            // Subfield elements: promote then multiply
            // must equal multiply then promote.
            assert_eq!(
                promote_a * promote_b,
                promote_prod,
                "mul homomorphism: promote(a)*promote(b) != promote(a*b)"
            );
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_add_block16() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block16(rng.random::<u16>());
            let b = Block16(rng.random::<u16>());

            let pa = Block128::promote_flat(a.to_hardware());
            let pb = Block128::promote_flat(b.to_hardware());
            let p_sum = Block128::promote_flat((a + b).to_hardware());

            assert_eq!(pa + pb, p_sum, "Block16 add homomorphism failed");
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_mul_block16() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block16(rng.random::<u16>());
            let b = Block16(rng.random::<u16>());

            let pa = Block128::promote_flat(a.to_hardware());
            let pb = Block128::promote_flat(b.to_hardware());
            let p_prod = Block128::promote_flat((a * b).to_hardware());

            assert_eq!(pa * pb, p_prod, "Block16 mul homomorphism failed");
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_add_block32() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block32(rng.random::<u32>());
            let b = Block32(rng.random::<u32>());

            let pa = Block128::promote_flat(a.to_hardware());
            let pb = Block128::promote_flat(b.to_hardware());
            let p_sum = Block128::promote_flat((a + b).to_hardware());

            assert_eq!(pa + pb, p_sum, "Block32 add homomorphism failed");
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_mul_block32() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block32(rng.random::<u32>());
            let b = Block32(rng.random::<u32>());

            let pa = Block128::promote_flat(a.to_hardware());
            let pb = Block128::promote_flat(b.to_hardware());
            let p_prod = Block128::promote_flat((a * b).to_hardware());

            assert_eq!(pa * pb, p_prod, "Block32 mul homomorphism failed");
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_add_block64() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block64(rng.random::<u64>());
            let b = Block64(rng.random::<u64>());

            let pa = Block128::promote_flat(a.to_hardware());
            let pb = Block128::promote_flat(b.to_hardware());
            let p_sum = Block128::promote_flat((a + b).to_hardware());

            assert_eq!(pa + pb, p_sum, "Block64 add homomorphism failed");
        }
    }

    #[test]
    fn promote_algebraic_homomorphism_mul_block64() {
        let mut rng = rng();
        for _ in 0..1000 {
            let a = Block64(rng.random::<u64>());
            let b = Block64(rng.random::<u64>());

            let pa = Block128::promote_flat(a.to_hardware());
            let pb = Block128::promote_flat(b.to_hardware());
            let p_prod = Block128::promote_flat((a * b).to_hardware());

            assert_eq!(pa * pb, p_prod, "Block64 mul homomorphism failed");
        }
    }

    #[test]
    fn promote_generator_preserves_order() {
        // Block8 generator is 3 with order 255
        let g = Block8(3);
        let g_promoted = Block128::promote_flat(g.to_hardware());

        // Fermat:
        // g^255 = 1 in GF(2^8)
        let mut acc8 = Block8::ONE;
        for _ in 0..255 {
            acc8 *= g;
        }

        assert_eq!(acc8, Block8::ONE, "Block8 Fermat: g^255 must be 1");

        // Promoted element must
        // also satisfy g^255 = 1.
        let mut acc128 = Flat::from_raw(Block128::ONE);
        for _ in 0..255 {
            acc128 *= g_promoted;
        }

        assert_eq!(
            acc128,
            Flat::from_raw(Block128::ONE),
            "promoted element lost multiplicative order"
        );
    }

    proptest! {
        #[test]
        fn parity_masks_match_from_hardware(x_flat in any::<u128>()) {
            let tower = Block128::from_hardware(Flat::from_raw(Block128(x_flat))).0;

            for k in 0..128 {
                let bit = ((tower >> k) & 1) as u8;
                let via_api = Flat::from_raw(Block128(x_flat)).tower_bit(k);

                prop_assert_eq!(
                    via_api, bit,
                    "Block128 tower_bit_from_hardware mismatch at x_flat={:#034x}, bit_idx={}",
                    x_flat, k
                );
            }
        }
    }
}
