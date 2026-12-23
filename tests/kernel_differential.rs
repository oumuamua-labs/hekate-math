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

//! Differential tie for the flat-path kernels: multiplies,
//! packed kernels, and batch promotes against references that
//! share no code with them. The `verus/` proofs model the ISA;
//! this suite runs the kernels on a CPU, or under Intel SDE.
//! Exhaustive where cheaply total (8/16-bit pairs, single-bit
//! products, nibble bases). Heavy cases are release-only.

use hekate_math::{
    Bit, Block8, Block16, Block32, Block64, Block128, Block256, Flat, FlatPromote, HardwareField,
    PackableField, PackedFlat, TowerField,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

#[cfg(feature = "parallel")]
use rayon::prelude::*;

#[allow(dead_code)]
mod gf_oracle {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/build/gf_oracle.rs"));
}

use gf_oracle::schoolbook16;

// ============================================================
// Soft flat oracle: shift-and-xor carry-less multiply, then
// top-down reduction mod x^k + poly. Plain Rust, no SIMD, no
// production code: an independent transcription of gf_model's
// gf_mul = pmod(clmul(a, b), modulus(k)).
// ============================================================

fn gf_soft(a: u128, b: u128, k: u32, poly: u128) -> u128 {
    let mut lo = 0u128;
    let mut hi = 0u128;

    for i in 0..k {
        if (b >> i) & 1 == 1 {
            lo ^= a << i;

            if i > 0 {
                hi ^= a >> (128 - i);
            }
        }
    }

    for i in (0..128u32).rev() {
        if (hi >> i) & 1 == 1 {
            hi ^= 1u128 << i;
            lo ^= poly << i;

            if i > 0 {
                hi ^= poly >> (128 - i);
            }
        }
    }

    for i in (k..128).rev() {
        if (lo >> i) & 1 == 1 {
            lo ^= (1u128 << i) ^ (poly << (i - k));
        }
    }

    lo
}

fn gf_soft8(a: u8, b: u8) -> u8 {
    gf_soft(a as u128, b as u128, 8, 0x1b) as u8
}

fn gf_soft16(a: u16, b: u16) -> u16 {
    gf_soft(a as u128, b as u128, 16, 0x2b) as u16
}

fn gf_soft32(a: u32, b: u32) -> u32 {
    gf_soft(a as u128, b as u128, 32, 0x8d) as u32
}

fn gf_soft64(a: u64, b: u64) -> u64 {
    gf_soft(a as u128, b as u128, 64, 0x1b) as u64
}

fn gf_soft128(a: u128, b: u128) -> u128 {
    gf_soft(a, b, 128, 0x87)
}

fn gf_soft256(a: [u128; 2], b: [u128; 2]) -> [u128; 2] {
    const TAU: u128 = 0x6634_0c45_203f_e368_5d08_f8c2_4833_4a81;

    let hh = gf_soft128(a[1], b[1]);

    [
        gf_soft128(a[0], b[0]) ^ gf_soft128(hh, TAU),
        gf_soft128(a[0], b[1]) ^ gf_soft128(a[1], b[0]) ^ hh,
    ]
}

// Wrong-oracle guard: FIPS-197 §4.2 pins the 8-bit field;
// x^k mod (x^k + poly) = poly pins every reduction width.
#[test]
fn soft_oracle_pins() {
    assert_eq!(gf_soft8(0x57, 0x83), 0xc1, "AES worked example");

    assert_eq!(gf_soft(1 << 7, 2, 8, 0x1b), 0x1b);
    assert_eq!(gf_soft(1 << 15, 2, 16, 0x2b), 0x2b);
    assert_eq!(gf_soft(1 << 31, 2, 32, 0x8d), 0x8d);
    assert_eq!(gf_soft(1 << 63, 2, 64, 0x1b), 0x1b);
    assert_eq!(gf_soft(1 << 127, 2, 128, 0x87), 0x87);

    let mut r = StdRng::seed_from_u64(0xD1FF);
    for _ in 0..64 {
        let x: u128 = r.random();
        assert_eq!(gf_soft128(x, 1), x);
        assert_eq!(gf_soft128(1, x), x);
    }

    assert_eq!(
        gf_soft256([0, 1], [0, 1]),
        [Block128::EXTENSION_TAU.to_hardware().into_raw().0, 1],
        "X^2 = X + TAU, TAU the flat image of the tower constant",
    );
}

// Per-chunk seeded streams
fn par_differential(total: usize, seed: u64, body: impl Fn(&mut StdRng) + Sync) {
    #[cfg(feature = "parallel")]
    {
        const CHUNKS: u64 = 64;

        let per = total.div_ceil(CHUNKS as usize);

        (0..CHUNKS).into_par_iter().for_each(|c| {
            let mut r = StdRng::seed_from_u64(seed ^ c);
            for _ in 0..per {
                body(&mut r);
            }
        });
    }

    #[cfg(not(feature = "parallel"))]
    {
        let mut r = StdRng::seed_from_u64(seed);
        for _ in 0..total {
            body(&mut r);
        }
    }
}

fn from_bits_lanes<F: HardwareField>(seed: u64, label: &str) {
    let width = <Flat<F> as PackableField>::WIDTH;
    let one = F::ONE.to_hardware();
    let zero = Flat::from_raw(F::ZERO);

    let mut r = StdRng::seed_from_u64(seed);
    let mut lanes = vec![zero; width];

    let random: Vec<u64> = (0..1024).map(|_| r.random()).collect();
    let single = (0..64).map(|i| 1u64 << i);

    for bits in (0..=u16::MAX).map(u64::from).chain(single).chain(random) {
        <Flat<F> as PackableField>::unpack(F::from_bits(bits), &mut lanes);

        for (i, &lane) in lanes.iter().enumerate() {
            let want = if (bits >> i) & 1 == 1 { one } else { zero };

            assert_eq!(lane, want, "{label}: from_bits {bits:#018x} lane {i}");
        }
    }
}

fn splat_lanes<F: HardwareField>(seed: u64, mut mk: impl FnMut(&mut StdRng) -> F, label: &str) {
    let width = <Flat<F> as PackableField>::WIDTH;

    let mut r = StdRng::seed_from_u64(seed);
    let mut lanes = vec![Flat::from_raw(F::ZERO); width];

    for _ in 0..256 {
        let x = Flat::from_raw(mk(&mut r));
        <Flat<F> as PackableField>::unpack(F::splat(x), &mut lanes);

        assert!(lanes.iter().all(|&lane| lane == x), "{label}: splat {x:?}");
    }
}

// ============================================================
// Scalar flat multiply vs the soft oracle
// ============================================================

#[test]
fn flat_mul_8_exhaustive_vs_soft() {
    for a in 0u16..=255 {
        for b in 0u16..=255 {
            let (a, b) = (a as u8, b as u8);
            let fa = Flat::from_raw(Block8(a));
            let fb = Flat::from_raw(Block8(b));

            assert_eq!(
                Block8::mul_hardware(fa, fb).into_raw().0,
                gf_soft8(a, b),
                "flat mul 8: {a:#04x} * {b:#04x}",
            );
        }
    }
}

fn check_flat16(a: u16) {
    let fa = Flat::from_raw(Block16(a));

    for b in 0u16..=0xffff {
        let fb = Flat::from_raw(Block16(b));

        assert_eq!(
            Block16::mul_hardware(fa, fb).into_raw().0,
            gf_soft16(a, b),
            "flat mul 16: {a:#06x} * {b:#06x}",
        );
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "heavy; release only")]
fn flat_mul_16_exhaustive_vs_soft() {
    #[cfg(feature = "parallel")]
    (0u32..0x1_0000)
        .into_par_iter()
        .for_each(|a| check_flat16(a as u16));

    #[cfg(not(feature = "parallel"))]
    for a in 0u16..=0xffff {
        check_flat16(a);
    }
}

// Single-bit × single-bit products are the bilinear map's basis:
// a wrong limb recombination, lane swap, or fold wiring is
// input-oblivious, generator coverage exercises every wire.
// Bilinearity itself is the `verus/` theorems' claim, not this test's.
#[test]
fn flat_single_bit_exhaustive_32_64_128() {
    for i in 0..32 {
        for j in 0..32 {
            let (a, b) = (1u32 << i, 1u32 << j);
            let fa = Flat::from_raw(Block32(a));
            let fb = Flat::from_raw(Block32(b));

            assert_eq!(
                Block32::mul_hardware(fa, fb).into_raw().0,
                gf_soft32(a, b),
                "flat mul 32: bit {i} * bit {j}",
            );
        }
    }

    for i in 0..64 {
        for j in 0..64 {
            let (a, b) = (1u64 << i, 1u64 << j);
            let fa = Flat::from_raw(Block64(a));
            let fb = Flat::from_raw(Block64(b));

            assert_eq!(
                Block64::mul_hardware(fa, fb).into_raw().0,
                gf_soft64(a, b),
                "flat mul 64: bit {i} * bit {j}",
            );
        }
    }

    for i in 0..128 {
        for j in 0..128 {
            let (a, b) = (1u128 << i, 1u128 << j);
            let fa = Flat::from_raw(Block128(a));
            let fb = Flat::from_raw(Block128(b));

            assert_eq!(
                Block128::mul_hardware(fa, fb).into_raw().0,
                gf_soft128(a, b),
                "flat mul 128: bit {i} * bit {j}",
            );
        }
    }
}

// Random sampling does not reach the fold chain's carry lanes.
#[test]
fn flat_reduction_edges_32_64_128() {
    const E32: [u32; 8] = [
        0,
        1,
        0x8d,
        u32::MAX,
        1 << 31,
        (1 << 31) | 1,
        u16::MAX as u32,
        (u16::MAX as u32) << 16,
    ];

    const E64: [u64; 8] = [
        0,
        1,
        0x1b,
        u64::MAX,
        1 << 63,
        (1 << 63) | 1,
        u32::MAX as u64,
        (u32::MAX as u64) << 32,
    ];

    const E128: [u128; 8] = [
        0,
        1,
        0x87,
        u128::MAX,
        1 << 127,
        (1 << 127) | 1,
        u64::MAX as u128,
        (u64::MAX as u128) << 64,
    ];

    for i in 0..8 {
        for j in 0..8 {
            let x: [u32; 4] = core::array::from_fn(|l| E32[(i + l) % 8]);
            let y: [u32; 4] = core::array::from_fn(|l| E32[(j + l) % 8]);
            let (x0, y0) = (x[0], y[0]);

            let a = x.map(|v| Flat::from_raw(Block32(v)));
            let b = y.map(|v| Flat::from_raw(Block32(v)));

            assert_eq!(
                Block32::mul_hardware(a[0], b[0]).into_raw().0,
                gf_soft32(x0, y0),
                "flat mul 32: {x0:#010x} * {y0:#010x}",
            );

            let pc = Block32::mul_hardware_packed(
                <Flat<Block32> as PackableField>::pack(&a),
                <Flat<Block32> as PackableField>::pack(&b),
            );

            let mut out = [Flat::<Block32>::default(); 4];
            <Flat<Block32> as PackableField>::unpack(pc, &mut out);

            for (l, got) in out.iter().enumerate() {
                let (xl, yl) = (x[l], y[l]);

                assert_eq!(
                    got.into_raw().0,
                    gf_soft32(xl, yl),
                    "packed mul 32 lane {l}: {xl:#010x} * {yl:#010x}",
                );
            }
        }
    }

    for (i, &x0) in E64.iter().enumerate() {
        for (j, &y0) in E64.iter().enumerate() {
            let (x1, y1) = (E64[7 - i], E64[7 - j]);

            let a = [Flat::from_raw(Block64(x0)), Flat::from_raw(Block64(x1))];
            let b = [Flat::from_raw(Block64(y0)), Flat::from_raw(Block64(y1))];

            assert_eq!(
                Block64::mul_hardware(a[0], b[0]).into_raw().0,
                gf_soft64(x0, y0),
                "flat mul 64: {x0:#018x} * {y0:#018x}",
            );

            let pc = Block64::mul_hardware_packed(
                <Flat<Block64> as PackableField>::pack(&a),
                <Flat<Block64> as PackableField>::pack(&b),
            );

            let mut out = [Flat::<Block64>::default(); 2];
            <Flat<Block64> as PackableField>::unpack(pc, &mut out);

            assert_eq!(
                out[0].into_raw().0,
                gf_soft64(x0, y0),
                "packed mul 64 lane 0: {x0:#018x} * {y0:#018x}",
            );
            assert_eq!(
                out[1].into_raw().0,
                gf_soft64(x1, y1),
                "packed mul 64 lane 1: {x1:#018x} * {y1:#018x}",
            );
        }
    }

    for &x in &E128 {
        for &y in &E128 {
            let fa = Flat::from_raw(Block128(x));
            let fb = Flat::from_raw(Block128(y));

            assert_eq!(
                Block128::mul_hardware(fa, fb).into_raw().0,
                gf_soft128(x, y),
                "flat mul 128: {x:#034x} * {y:#034x}",
            );
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "heavy; release only")]
fn flat_randomized_32_64_128_vs_soft() {
    par_differential(2_000_000, 0x32f1a7, |r| {
        let (a, b): (u32, u32) = (r.random(), r.random());

        assert_eq!(
            Block32::mul_hardware(Flat::from_raw(Block32(a)), Flat::from_raw(Block32(b)))
                .into_raw()
                .0,
            gf_soft32(a, b),
            "flat mul 32: {a:#010x} * {b:#010x}",
        );
    });

    par_differential(2_000_000, 0x64f1a7, |r| {
        let (a, b): (u64, u64) = (r.random(), r.random());

        assert_eq!(
            Block64::mul_hardware(Flat::from_raw(Block64(a)), Flat::from_raw(Block64(b)))
                .into_raw()
                .0,
            gf_soft64(a, b),
            "flat mul 64: {a:#018x} * {b:#018x}",
        );
    });

    par_differential(500_000, 0x128f1a7, |r| {
        let (a, b): (u128, u128) = (r.random(), r.random());

        assert_eq!(
            Block128::mul_hardware(Flat::from_raw(Block128(a)), Flat::from_raw(Block128(b)))
                .into_raw()
                .0,
            gf_soft128(a, b),
            "flat mul 128: {a:#034x} * {b:#034x}",
        );
    });
}

// ============================================================
// Block256 flat multiply vs the soft pair oracle:
// the scalar kernel and both packed lanes.
// ============================================================

fn check_flat_256(a: [[u128; 2]; 2], b: [[u128; 2]; 2]) {
    let fa = a.map(|x| Flat::from_raw(Block256(x)));
    let fb = b.map(|x| Flat::from_raw(Block256(x)));

    let pc = Block256::mul_hardware_packed(
        <Flat<Block256> as PackableField>::pack(&fa),
        <Flat<Block256> as PackableField>::pack(&fb),
    );

    let mut out = [Flat::<Block256>::default(); 2];
    <Flat<Block256> as PackableField>::unpack(pc, &mut out);

    for l in 0..2 {
        let want = gf_soft256(a[l], b[l]);

        assert_eq!(
            Block256::mul_hardware(fa[l], fb[l]).into_raw().0,
            want,
            "flat mul 256: {:#x?} * {:#x?}",
            a[l],
            b[l],
        );
        assert_eq!(
            out[l].into_raw().0,
            want,
            "packed mul 256 lane {l}: {:#x?} * {:#x?}",
            a[l],
            b[l],
        );
    }
}

#[test]
fn flat_single_bit_exhaustive_256() {
    let bit = |i: usize| {
        let mut x = [0u128; 2];
        x[i / 128] = 1 << (i % 128);

        x
    };

    for i in 0..256 {
        for j in 0..256 {
            check_flat_256([bit(i), bit(255 - i)], [bit(j), bit(255 - j)]);
        }
    }
}

#[test]
fn flat_reduction_edges_256() {
    const E: [u128; 8] = [
        0,
        1,
        0x87,
        u128::MAX,
        1 << 127,
        (1 << 127) | 1,
        u64::MAX as u128,
        (u64::MAX as u128) << 64,
    ];

    for i in 0..64 {
        for j in 0..64 {
            let a = [[E[i % 8], E[i / 8]], [E[7 - i % 8], E[7 - i / 8]]];
            let b = [[E[j % 8], E[j / 8]], [E[7 - j % 8], E[7 - j / 8]]];

            check_flat_256(a, b);
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "heavy; release only")]
fn flat_randomized_256_vs_soft() {
    par_differential(50_000, 0x256f1a7, |r| {
        let a = [[r.random(), r.random()], [r.random(), r.random()]];
        let b = [[r.random(), r.random()], [r.random(), r.random()]];

        check_flat_256(a, b);
    });
}

// ============================================================
// The commuting square as executed:
// mul_flat(φa, φb) == φ(a ·tower b), oracle-side tower product
// ============================================================

#[test]
fn flat_vs_tower_via_phi_8_exhaustive() {
    for a in 0u16..=255 {
        for b in 0u16..=255 {
            let (a, b) = (Block8(a as u8), Block8(b as u8));

            assert_eq!(
                Block8::mul_hardware(a.to_hardware(), b.to_hardware()),
                (a * b).to_hardware(),
                "phi square 8: {:#04x} * {:#04x}",
                a.0,
                b.0,
            );
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "heavy; release only")]
fn flat_vs_tower_via_phi_16_exhaustive() {
    let to_hw: Vec<u16> = (0..=u16::MAX)
        .map(|x| Block16(x).to_hardware().into_raw().0)
        .collect();

    let check = |a: u16| {
        let fa = Flat::from_raw(Block16(to_hw[a as usize]));

        for b in 0u16..=0xffff {
            let fb = Flat::from_raw(Block16(to_hw[b as usize]));
            let prod = schoolbook16(a, b);

            assert_eq!(
                Block16::mul_hardware(fa, fb).into_raw().0,
                to_hw[prod as usize],
                "phi square 16: {a:#06x} * {b:#06x}",
            );
        }
    };

    #[cfg(feature = "parallel")]
    (0u32..0x1_0000)
        .into_par_iter()
        .for_each(|a| check(a as u16));

    #[cfg(not(feature = "parallel"))]
    for a in 0u16..=0xffff {
        check(a);
    }
}

// ============================================================
// Packed kernels vs the scalar kernel, lane by lane
// ============================================================

// Every (a, b) pair passes through every lane position:
// the rotation moves each pair across all 16 lanes, and a lane
// swap or a wrong table half in the packed fold cannot hide.
#[test]
fn packed_vs_scalar_8_exhaustive_all_lanes() {
    for rot in 0..16u16 {
        for a_hi in 0..16u16 {
            for b in 0u16..=255 {
                let lanes_a: [Flat<Block8>; 16] = core::array::from_fn(|l| {
                    Flat::from_raw(Block8((a_hi * 16 + ((l as u16 + rot) % 16)) as u8))
                });

                // A lane-uniform operand cannot see same-side crosstalk
                let lanes_b: [Flat<Block8>; 16] = core::array::from_fn(|l| {
                    Flat::from_raw(Block8((b as u8).wrapping_add(l as u8)))
                });

                let pa = <Flat<Block8> as PackableField>::pack(&lanes_a);
                let pb = <Flat<Block8> as PackableField>::pack(&lanes_b);
                let pc = Block8::mul_hardware_packed(pa, pb);

                let mut out = [Flat::<Block8>::default(); 16];
                <Flat<Block8> as PackableField>::unpack(pc, &mut out);

                for (l, got) in out.iter().enumerate() {
                    assert_eq!(
                        *got,
                        Block8::mul_hardware(lanes_a[l], lanes_b[l]),
                        "packed 8: rot={rot} a_hi={a_hi} b={b:#04x} lane={l}",
                    );
                }
            }
        }
    }
}

// Lane l sees pair (a + l·0x2001, b_block·8 + l):
// all 2^32 pairs are covered, each in the lane fixed
// by b mod 8 (2^29 pairs per lane), and both operands
// stay lane-distinct, same-side crosstalk cannot hide.
fn check_packed16(a: u16) {
    let lanes_a: [Flat<Block16>; 8] =
        core::array::from_fn(|l| Flat::from_raw(Block16(a.wrapping_add(l as u16 * 0x2001))));
    let pa = <Flat<Block16> as PackableField>::pack(&lanes_a);

    for b_block in 0u32..(0x1_0000 / 8) {
        let lanes_b: [Flat<Block16>; 8] =
            core::array::from_fn(|l| Flat::from_raw(Block16((b_block * 8) as u16 + l as u16)));
        let pb = <Flat<Block16> as PackableField>::pack(&lanes_b);
        let pc = Block16::mul_hardware_packed(pa, pb);

        let mut out = [Flat::<Block16>::default(); 8];
        <Flat<Block16> as PackableField>::unpack(pc, &mut out);

        for (l, got) in out.iter().enumerate() {
            assert_eq!(
                *got,
                Block16::mul_hardware(lanes_a[l], lanes_b[l]),
                "packed 16: a={a:#06x} lane={l}",
            );
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "heavy; release only")]
fn packed_vs_scalar_16_exhaustive() {
    #[cfg(feature = "parallel")]
    (0u32..0x1_0000)
        .into_par_iter()
        .for_each(|a| check_packed16(a as u16));

    #[cfg(not(feature = "parallel"))]
    for a in 0u16..=0xffff {
        check_packed16(a);
    }
}

// The FFT butterfly's element kernel (additive.rs routes
// mul_hardware_scalar_packed here): all (lane value, scalar)
// pairs, scalar swept exhaustively.
fn check_scalar_packed16(s: u16) {
    let fs = Flat::from_raw(Block16(s));

    for a_block in 0u32..(0x1_0000 / 8) {
        let lanes_a: [Flat<Block16>; 8] =
            core::array::from_fn(|l| Flat::from_raw(Block16((a_block * 8) as u16 + l as u16)));
        let pa = <Flat<Block16> as PackableField>::pack(&lanes_a);
        let pc = Block16::mul_hardware_scalar_packed(pa, fs);

        let mut out = [Flat::<Block16>::default(); 8];
        <Flat<Block16> as PackableField>::unpack(pc, &mut out);

        for (l, got) in out.iter().enumerate() {
            assert_eq!(
                *got,
                Block16::mul_hardware(lanes_a[l], fs),
                "scalar-packed 16: s={s:#06x} lane={l}",
            );
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "heavy; release only")]
fn scalar_packed_vs_scalar_16_exhaustive() {
    #[cfg(feature = "parallel")]
    (0u32..0x1_0000)
        .into_par_iter()
        .for_each(|s| check_scalar_packed16(s as u16));

    #[cfg(not(feature = "parallel"))]
    for s in 0u16..=0xffff {
        check_scalar_packed16(s);
    }
}

#[test]
fn mul_16_sampled_rows() {
    // The emulated CI lanes skip the 16-bit sweeps;
    // a row of each per sampled operand runs on every lane.
    let mut r = StdRng::seed_from_u64(0x16_5a3b);

    let edges = [0u16, 1, 0x8000, 0xffff];
    let sampled: Vec<u16> = (0..8).map(|_| r.random()).collect();

    for a in edges.into_iter().chain(sampled) {
        check_flat16(a);
        check_packed16(a);
        check_scalar_packed16(a);
    }
}

fn packed_vs_scalar_random<F: HardwareField>(
    sample: impl Fn(&mut StdRng) -> F + Sync,
    batches: usize,
    seed: u64,
    label: &str,
) {
    let w = <Flat<F> as PackableField>::WIDTH;

    par_differential(batches, seed, |r| {
        let a: Vec<Flat<F>> = (0..w).map(|_| sample(r).to_hardware()).collect();
        let b: Vec<Flat<F>> = (0..w).map(|_| sample(r).to_hardware()).collect();

        let pa = <Flat<F> as PackableField>::pack(&a);
        let pb = <Flat<F> as PackableField>::pack(&b);
        let pc = F::mul_hardware_packed(pa, pb);

        let mut out = vec![Flat::<F>::default(); w];
        <Flat<F> as PackableField>::unpack(pc, &mut out);

        for (l, got) in out.iter().enumerate() {
            assert_eq!(*got, F::mul_hardware(a[l], b[l]), "{label}: lane {l}");
        }
    });
}

#[test]
#[cfg_attr(debug_assertions, ignore = "heavy; release only")]
fn packed_vs_scalar_32_64_128_randomized() {
    packed_vs_scalar_random(|r| Block32(r.random()), 500_000, 0x32aa, "packed 32");
    packed_vs_scalar_random(|r| Block64(r.random()), 500_000, 0x64aa, "packed 64");
    packed_vs_scalar_random(|r| Block128(r.random()), 250_000, 0x128aa, "packed 128");
}

#[repr(C, align(64))]
struct Padded<const PAD: usize> {
    pad: [u8; PAD],
    vals: [PackedFlat<Block128>; 3],
}

fn packed_128_at<const PAD: usize>(r: &mut StdRng) {
    let a: [Flat<Block128>; 4] = core::array::from_fn(|_| Block128(r.random()).to_hardware());
    let b: [Flat<Block128>; 4] = core::array::from_fn(|_| Block128(r.random()).to_hardware());

    let mut held = Padded::<PAD> {
        pad: [0; PAD],
        vals: [
            <Flat<Block128> as PackableField>::pack(&a),
            <Flat<Block128> as PackableField>::pack(&b),
            PackedFlat::default(),
        ],
    };

    let held = core::hint::black_box(&mut held);

    assert_eq!(held.vals.as_ptr() as usize % 64, PAD);

    held.vals[2] = Block128::mul_hardware_packed(held.vals[0], held.vals[1]);

    let mut product = [Flat::<Block128>::default(); 4];
    <Flat<Block128> as PackableField>::unpack(held.vals[2], &mut product);

    held.vals[2] = Block128::add_hardware_packed(held.vals[0], held.vals[1]);

    let mut sum = [Flat::<Block128>::default(); 4];
    <Flat<Block128> as PackableField>::unpack(held.vals[2], &mut sum);

    for l in 0..4 {
        assert_eq!(
            product[l],
            Block128::mul_hardware(a[l], b[l]),
            "packed 128 mul at {PAD} mod 64, lane {l}"
        );
        assert_eq!(
            sum[l],
            Block128::add_hardware(a[l], b[l]),
            "packed 128 add at {PAD} mod 64, lane {l}"
        );
    }
}

#[test]
fn packed_128_both_alignments() {
    // PackedBlock128 is align(32) and its AVX-512 kernels move
    // 64 bytes: an aligned move faults on a value at 32 mod 64.
    let mut r = StdRng::seed_from_u64(0x128a119);
    for _ in 0..1_000 {
        packed_128_at::<0>(&mut r);
        packed_128_at::<32>(&mut r);
    }
}

// ============================================================
// Flat adds vs the XOR of the raw bits, lane by lane
// ============================================================

fn flat_add_lanes<F: HardwareField>(
    sample: impl Fn(&mut StdRng) -> F,
    xor: impl Fn(F, F) -> F,
    seed: u64,
    label: &str,
) {
    let w = <Flat<F> as PackableField>::WIDTH;
    let mut r = StdRng::seed_from_u64(seed);

    for _ in 0..1024 {
        let a: Vec<Flat<F>> = (0..w).map(|_| Flat::from_raw(sample(&mut r))).collect();
        let b: Vec<Flat<F>> = (0..w).map(|_| Flat::from_raw(sample(&mut r))).collect();

        let sum = F::add_hardware_packed(
            <Flat<F> as PackableField>::pack(&a),
            <Flat<F> as PackableField>::pack(&b),
        );

        let mut out = vec![Flat::<F>::default(); w];
        <Flat<F> as PackableField>::unpack(sum, &mut out);

        for l in 0..w {
            let want = xor(a[l].into_raw(), b[l].into_raw());

            assert_eq!(
                F::add_hardware(a[l], b[l]).into_raw(),
                want,
                "{label}: scalar"
            );
            assert_eq!(out[l].into_raw(), want, "{label}: lane {l}");
        }
    }
}

#[test]
fn flat_add_is_xor() {
    flat_add_lanes(
        |r| Bit::new(r.random::<u8>() & 1),
        |a, b| Bit::new(u8::from(a != b)),
        0x01add,
        "add 1",
    );
    flat_add_lanes(
        |r| Block8(r.random()),
        |a, b| Block8(a.0 ^ b.0),
        0x08add,
        "add 8",
    );
    flat_add_lanes(
        |r| Block16(r.random()),
        |a, b| Block16(a.0 ^ b.0),
        0x16add,
        "add 16",
    );
    flat_add_lanes(
        |r| Block32(r.random()),
        |a, b| Block32(a.0 ^ b.0),
        0x32add,
        "add 32",
    );
    flat_add_lanes(
        |r| Block64(r.random()),
        |a, b| Block64(a.0 ^ b.0),
        0x64add,
        "add 64",
    );
    flat_add_lanes(
        |r| Block128(r.random()),
        |a, b| Block128(a.0 ^ b.0),
        0x128add,
        "add 128",
    );
    flat_add_lanes(
        |r| Block256([r.random(), r.random()]),
        |a, b| Block256([a.0[0] ^ b.0[0], a.0[1] ^ b.0[1]]),
        0x256add,
        "add 256",
    );
}

// ============================================================
// Batch promotes vs the scalar promote, lane by lane.
//
// The batch kernel is a fixed-dataflow GF(2)-linear map (table
// nibble lookups XORed, then a constant byte transpose): its
// dataflow does not depend on input values, routing errors
// (a wrong table index, a swapped row pair) are input-oblivious
// and single-nibble coverage at every lane position exercises
// every wire. Random batches cover the XOR-combine.
// ============================================================

fn promote_basis_exhaustive<Src, const NIBBLES: usize>(make: impl Fn(u8, usize) -> Src, label: &str)
where
    Src: HardwareField,
    Block128: FlatPromote<Src>,
{
    // 80 = 64 + 16: one chunk of each kernel width under
    // `avx512`, five 16-element chunks under the other kernels.
    for lane in 0..80 {
        for pos in 0..NIBBLES {
            for v in 1u8..16 {
                let mut input = [Flat::<Src>::default(); 80];
                input[lane] = Flat::from_raw(make(v, pos));

                let mut out = [Flat::<Block128>::default(); 80];
                <Block128 as FlatPromote<Src>>::promote_flat_batch(&input, &mut out);

                for (l, got) in out.iter().enumerate() {
                    assert_eq!(
                        *got,
                        <Block128 as FlatPromote<Src>>::promote_flat(input[l]),
                        "{label}: lane={lane} pos={pos} v={v:#x} out-lane={l}",
                    );
                }
            }
        }
    }
}

fn promote_random_batches<Src>(sample: impl Fn(&mut StdRng) -> Src, seed: u64, label: &str)
where
    Src: HardwareField,
    Block128: FlatPromote<Src>,
{
    let mut r = StdRng::seed_from_u64(seed);

    // 104 = 64 + 16 + 16 + 8 under `avx512` and 6 * 16 + 8 under
    // the other kernels: every chunk width and a scalar tail.
    for _ in 0..2_000 {
        let input: Vec<Flat<Src>> = (0..104).map(|_| sample(&mut r).to_hardware()).collect();

        let mut out = vec![Flat::<Block128>::default(); 104];
        <Block128 as FlatPromote<Src>>::promote_flat_batch(&input, &mut out);

        for (l, got) in out.iter().enumerate() {
            assert_eq!(
                *got,
                <Block128 as FlatPromote<Src>>::promote_flat(input[l]),
                "{label}: random batch, lane {l}",
            );
        }
    }
}

fn promote_any_length<Src>(sample: impl Fn(&mut StdRng) -> Src, seed: u64, label: &str)
where
    Src: HardwareField,
    Block128: FlatPromote<Src>,
{
    let mut r = StdRng::seed_from_u64(seed);
    let guard = Flat::from_raw(Block128(u128::MAX));

    for len in 0..=130 {
        let input: Vec<Flat<Src>> = (0..len + 3).map(|_| sample(&mut r).to_hardware()).collect();

        let mut short_input = vec![guard; len + 3];
        <Block128 as FlatPromote<Src>>::promote_flat_batch(&input[..len], &mut short_input);

        let mut short_output = vec![guard; len + 3];
        <Block128 as FlatPromote<Src>>::promote_flat_batch(&input, &mut short_output[..len]);

        for l in 0..len {
            let want = <Block128 as FlatPromote<Src>>::promote_flat(input[l]);

            assert_eq!(
                short_input[l], want,
                "{label}: len={len} lane={l}, short input"
            );
            assert_eq!(
                short_output[l], want,
                "{label}: len={len} lane={l}, short output"
            );
        }

        assert!(
            short_input[len..].iter().all(|v| *v == guard),
            "{label}: len={len} wrote past the input length",
        );
        assert!(
            short_output[len..].iter().all(|v| *v == guard),
            "{label}: len={len} wrote past the output length",
        );
    }
}

fn skip_to_mod64<T>(buf: &[T], want: usize) -> usize {
    let skip = (want + 64 - buf.as_ptr() as usize % 64) % 64 / size_of::<T>();

    assert_eq!(buf[skip..].as_ptr() as usize % 64, want);

    skip
}

fn promote_at_offsets<Src>(sample: impl Fn(&mut StdRng) -> Src, seed: u64, label: &str)
where
    Src: HardwareField,
    Block128: FlatPromote<Src>,
{
    const LEN: usize = 64 + 64 + 16 + 6;

    let mut r = StdRng::seed_from_u64(seed);
    let input: Vec<Flat<Src>> = (0..LEN + 64)
        .map(|_| sample(&mut r).to_hardware())
        .collect();

    let mut out = vec![Flat::<Block128>::default(); LEN + 4];

    // Input slices are aligned to their element and outputs to 16.
    // An aligned move wider than that faults at one of these offsets.
    for in_at in [0, size_of::<Flat<Src>>(), 32] {
        for out_at in [0, 16, 32, 48] {
            let i = skip_to_mod64(&input, in_at);
            let o = skip_to_mod64(&out, out_at);

            out.fill(Flat::default());

            <Block128 as FlatPromote<Src>>::promote_flat_batch(
                &input[i..i + LEN],
                &mut out[o..o + LEN],
            );

            for l in 0..LEN {
                assert_eq!(
                    out[o + l],
                    <Block128 as FlatPromote<Src>>::promote_flat(input[i + l]),
                    "{label}: input at {in_at}, output at {out_at} mod 64, lane {l}",
                );
            }
        }
    }
}

#[test]
fn promote_batch_8_to_128_basis_exhaustive() {
    promote_basis_exhaustive::<Block8, 2>(|v, pos| Block8(v << (4 * pos)), "promote 8->128");
    promote_random_batches(|r| Block8(r.random()), 0x08128, "promote 8->128");
}

#[test]
fn promote_batch_16_to_128_basis_exhaustive() {
    promote_basis_exhaustive::<Block16, 4>(
        |v, pos| Block16((v as u16) << (4 * pos)),
        "promote 16->128",
    );
    promote_random_batches(|r| Block16(r.random()), 0x16128, "promote 16->128");
}

#[test]
fn promote_batch_32_to_128_basis_exhaustive() {
    promote_basis_exhaustive::<Block32, 8>(
        |v, pos| Block32((v as u32) << (4 * pos)),
        "promote 32->128",
    );
    promote_random_batches(|r| Block32(r.random()), 0x32128, "promote 32->128");
}

#[test]
fn promote_batch_64_to_128_basis_exhaustive() {
    promote_basis_exhaustive::<Block64, 16>(
        |v, pos| Block64((v as u64) << (4 * pos)),
        "promote 64->128",
    );
    promote_random_batches(|r| Block64(r.random()), 0x64128, "promote 64->128");
}

#[test]
fn promote_batch_any_length() {
    promote_any_length(|r| Block8(r.random()), 0x08a11, "promote 8->128");
    promote_any_length(|r| Block16(r.random()), 0x16a11, "promote 16->128");
    promote_any_length(|r| Block32(r.random()), 0x32a11, "promote 32->128");
    promote_any_length(|r| Block64(r.random()), 0x64a11, "promote 64->128");
}

#[test]
fn promote_batch_buffer_offsets() {
    promote_at_offsets(|r| Block8(r.random()), 0x080ff, "promote 8->128");
    promote_at_offsets(|r| Block16(r.random()), 0x160ff, "promote 16->128");
    promote_at_offsets(|r| Block32(r.random()), 0x320ff, "promote 32->128");
    promote_at_offsets(|r| Block64(r.random()), 0x640ff, "promote 64->128");
}

// Block256 promotes delegate to the 128 kernels plus a zero
// high half; check the delegation and chunking plumbing.
#[test]
fn promote_to_256_batch_vs_scalar() {
    let mut r = StdRng::seed_from_u64(0x256);
    for _ in 0..500 {
        let input: Vec<Flat<Block8>> = (0..104).map(|_| Block8(r.random()).to_hardware()).collect();

        let mut out = vec![Flat::<Block256>::default(); 104];
        <Block256 as FlatPromote<Block8>>::promote_flat_batch(&input, &mut out);

        for (l, got) in out.iter().enumerate() {
            assert_eq!(
                *got,
                <Block256 as FlatPromote<Block8>>::promote_flat(input[l]),
                "promote 8->256: lane {l}",
            );
        }
    }
}

// ============================================================
// Lane-major unpack vs unpack, from_bits and splat
// ============================================================

fn unpack_transposed_vs_unpack<F: HardwareField>(
    seed: u64,
    mk: impl Fn(&mut StdRng) -> F,
    label: &str,
) {
    let width = <Flat<F> as PackableField>::WIDTH;

    let mut r = StdRng::seed_from_u64(seed);
    let mut lanes = vec![Flat::<F>::default(); width];

    for points in [0usize, 1, 5, 16, 37] {
        for lane_stride in [points, points + 1, 3 * points + 5] {
            let packed: Vec<PackedFlat<F>> = (0..points)
                .map(|_| {
                    for x in lanes.iter_mut() {
                        *x = Flat::from_raw(mk(&mut r));
                    }

                    <Flat<F> as PackableField>::pack(&lanes)
                })
                .collect();

            let len = (width - 1) * lane_stride + points + 3;

            let mut out: Vec<Flat<F>> = (0..len).map(|_| Flat::from_raw(mk(&mut r))).collect();
            let mut want = out.clone();

            for (u, &p) in packed.iter().enumerate() {
                <Flat<F> as PackableField>::unpack(p, &mut lanes);

                for (c, &lane) in lanes.iter().enumerate() {
                    want[c * lane_stride + u] = lane;
                }
            }

            <Flat<F> as PackableField>::unpack_transposed(&packed, &mut out, lane_stride);

            assert_eq!(
                out, want,
                "{label}: points={points} lane_stride={lane_stride}"
            );
        }
    }
}

#[test]
fn unpack_transposed_vs_unpack_all_widths() {
    unpack_transposed_vs_unpack::<Bit>(0x7a01, |r| Bit::new(r.random::<u8>() & 1), "Bit");
    unpack_transposed_vs_unpack::<Block8>(0x7a08, |r| Block8(r.random()), "Block8");
    unpack_transposed_vs_unpack::<Block16>(0x7a16, |r| Block16(r.random()), "Block16");
    unpack_transposed_vs_unpack::<Block32>(0x7a32, |r| Block32(r.random()), "Block32");
    unpack_transposed_vs_unpack::<Block64>(0x7a64, |r| Block64(r.random()), "Block64");
    unpack_transposed_vs_unpack::<Block128>(0x7a12, |r| Block128(r.random()), "Block128");
    unpack_transposed_vs_unpack::<Block256>(
        0x7a25,
        |r| Block256([r.random(), r.random()]),
        "Block256",
    );
}

#[test]
#[should_panic(expected = "lanes overlap")]
fn unpack_transposed_overlap_panics_8() {
    let packed = [PackedFlat::<Block8>::default(); 2];
    let mut out = [Flat::<Block8>::default(); 32];

    <Flat<Block8> as PackableField>::unpack_transposed(&packed, &mut out, 1);
}

#[test]
#[should_panic]
fn unpack_transposed_short_output_panics_8() {
    let packed = [PackedFlat::<Block8>::default(); 16];
    let mut out = [Flat::<Block8>::default(); 15 * 16 + 15];

    <Flat<Block8> as PackableField>::unpack_transposed(&packed, &mut out, 16);
}

#[test]
#[should_panic]
fn unpack_transposed_short_output_panics_16() {
    let packed = [PackedFlat::<Block16>::default(); 2];
    let mut out = [Flat::<Block16>::default(); 7 * 2 + 1];

    <Flat<Block16> as PackableField>::unpack_transposed(&packed, &mut out, 2);
}

#[test]
#[should_panic(expected = "lanes overlap")]
fn unpack_transposed_overlap_panics_16() {
    let packed = [PackedFlat::<Block16>::default(); 2];
    let mut out = [Flat::<Block16>::default(); 16];

    <Flat<Block16> as PackableField>::unpack_transposed(&packed, &mut out, 1);
}

#[test]
fn from_bits_all_widths() {
    from_bits_lanes::<Bit>(0x7b01, "Bit");
    from_bits_lanes::<Block8>(0x7b08, "Block8");
    from_bits_lanes::<Block16>(0x7b16, "Block16");
    from_bits_lanes::<Block32>(0x7b32, "Block32");
    from_bits_lanes::<Block64>(0x7b64, "Block64");
    from_bits_lanes::<Block128>(0x7b12, "Block128");
    from_bits_lanes::<Block256>(0x7b25, "Block256");
}

#[test]
fn splat_all_widths() {
    splat_lanes::<Bit>(0x7c01, |r| Bit::new(r.random::<u8>() & 1), "Bit");
    splat_lanes::<Block8>(0x7c08, |r| Block8(r.random()), "Block8");
    splat_lanes::<Block16>(0x7c16, |r| Block16(r.random()), "Block16");
    splat_lanes::<Block32>(0x7c32, |r| Block32(r.random()), "Block32");
    splat_lanes::<Block64>(0x7c64, |r| Block64(r.random()), "Block64");
    splat_lanes::<Block128>(0x7c12, |r| Block128(r.random()), "Block128");
    splat_lanes::<Block256>(0x7c25, |r| Block256([r.random(), r.random()]), "Block256");
}
