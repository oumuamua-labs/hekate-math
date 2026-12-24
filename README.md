# hekate-math

[![Crates.io](https://img.shields.io/crates/v/hekate-math.svg)](https://crates.io/crates/hekate-math)
[![Docs.rs](https://docs.rs/hekate-math/badge.svg)](https://docs.rs/hekate-math)
[![CI](https://github.com/oumuamua-labs/hekate-math/actions/workflows/ci.yml/badge.svg)](https://github.com/oumuamua-labs/hekate-math/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache2-yellow.svg)](./LICENSE)

*Copyright (c) Andrei Kochergin and Oumuamua Labs.*

Hardware-accelerated binary tower fields for zero-knowledge proof systems, with machine-checked Verus proofs.

`hekate-math` runs the tower to 𝔽(2^256) for Sumcheck, GKR-based provers, and Binius
protocols. A basis isomorphism maps tower elements onto the CPU's carry-less multiply:
PMULL on aarch64, PCLMULQDQ on x86_64, VPCLMULQDQ under AVX-512.

`no-std` compatible. Default execution paths are constant-time (unproved) against side-channel
attacks. The type system separates canonical (tower) from polynomial (flat/hardware) representations.

This is the mathematical core of the [Hekate ZK Engine](https://github.com/oumuamua-labs/hekate).

---

## ⚠️ Security Warning

This crate has not been independently audited and may contain bugs and security flaws.

USE AT YOUR OWN RISK!

---

## Performance Metrics

> [!NOTE]
> Tables below are the `table-math` build. That feature uses lookup
> tables for basis conversion, lifting, and the GF(2^8) leaf arithmetic.
> Tower rows are slower under the default constant-time build;
> flat/hardware rows are identical. Private witness data: use the default.

Benchmarks executed on three machines. [Hardware Support](#hardware-support) has the
build line of each kernel set. Fields are GF(2^128) unless the row names another.

| Column | Machine                                                                          | Kernel set |
|:-------|:---------------------------------------------------------------------------------|:-----------|
| M3 Max | Apple M3 Max laptop, 12 performance and 4 efficiency cores                       | PMULL      |
| Xeon   | Intel Xeon Platinum 8488C (Sapphire Rapids), AWS c7i.2xlarge, 8 vCPUs on 4 cores | AVX-512    |
| EPYC   | AMD EPYC 9R14 (Zen 4), AWS c7a.2xlarge, 8 vCPUs on 8 cores                       | AVX-512    |

### Micro-Benchmarks (Block128)

| Operation                       | M3 Max   | Xeon    | EPYC    |
|:--------------------------------|:---------|:--------|:--------|
| Flat multiply                   | 0.90 ns  | 1.57 ns | 2.71 ns |
| Tower multiply                  | 16.6 ns  | 13.7 ns | 17.5 ns |
| Inversion, single               | 106.2 ns | 137 ns  | 150 ns  |
| Inversion, batch, per element   | 15.6 ns  | 12.5 ns | 13.0 ns |
| Basis conversion, constant-time | 40.2 ns  | 52.1 ns | 38.4 ns |
| Basis conversion, tables        | 3.68 ns  | 4.13 ns | 5.29 ns |

### Polynomial Arithmetic (Poly ALU)

| Operation                                              | M3 Max   | Xeon    | EPYC    |
|:-------------------------------------------------------|:---------|:--------|:--------|
| Dense evaluation, tower, 2^20 coefficients             | 23.7 ms  | 31.3 ms | 33.4 ms |
| Dense evaluation, flat, 2^20 coefficients              | 8.37 ms  | 5.17 ms | 5.36 ms |
| Batch evaluation, 256 × 16384                          | 4.44 ms  | 2.38 ms | 3.80 ms |
| Additive FFT, GF(2^16), 2^16 points                    | 483.7 µs | 596 µs  | 823 µs  |
| Additive FFT, GF(2^16), 2^16 × 8 lanes, multi-threaded | 260.5 µs | 527 µs  | 231 µs  |
| Interpolation MSM, 65536 points                        | 106.5 µs | 103 µs  | 178 µs  |
| MLE evaluation, 20 variables                           | 1.00 ms  | 1.75 ms | 2.85 ms |

### x86_64 Builds

The table below compares three builds on the Xeon. A build without target
features takes the software path.

| Operation                     | No target features | PCLMULQDQ set | AVX-512 set |
|:------------------------------|:-------------------|:--------------|:------------|
| Flat multiply                 | 118 ns             | 1.59 ns       | 1.57 ns     |
| Flat multiply, GF(2^256)      | 437 ns             | 6.67 ns       | 4.38 ns     |
| Batch evaluation, 256 × 16384 | 549 ms             | 7.06 ms       | 2.38 ms     |
| MLE evaluation, 20 variables  | 131 ms             | 1.97 ms       | 1.75 ms     |

Reproduce with `cargo bench --features table-math`, or `cargo bench` for the default.

## Installation

```toml
[dependencies]
hekate-math = "0.13"
```

## Examples

### The Isomorphic Workflow

Most ZK protocols require transitioning between the **Canonical Basis** (for recursive
folding/sumcheck) and the **Polynomial Basis** (for heavy arithmetic).

```rust
use hekate_math::{Block128, HardwareField, TowerField};

fn example_isomorphism() {
    // Canonical Basis (Tower)
    let a_tower = Block128::from_uniform_bytes(&[0xaa; 32]);
    let b_tower = Block128::from_uniform_bytes(&[0xbb; 32]);

    // Basis Conversion -> Polynomial (Flat)
    let a_flat = a_tower.to_hardware();
    let b_flat = b_tower.to_hardware();

    // Hardware-Accelerated Arithmetic
    let c_flat = a_flat * b_flat;
    let d_flat = a_flat + b_flat;

    // Return to Canonical
    let c_tower = c_flat.to_tower();
    let d_tower = d_flat.to_tower();

    assert_eq!(
        c_tower,
        a_tower * b_tower,
        "Multiplication Homomorphism failed"
    );
    assert_eq!(d_tower, a_tower + b_tower, "Addition Homomorphism failed");
}
```

### SIMD Vectorization

For throughput-critical paths, `hekate-math` provides explicit SIMD packing via the `PackableField` trait.

```rust
use hekate_math::{Block32, Flat, HardwareField, PackableField, TowerField};

fn process_simd(data: &[Flat<Block32>]) {
    // Pack hardware-basis scalars into SIMD registers
    // PackedBlock32 holds 4 elements (128 bits total).
    let chunk_a = Flat::<Block32>::pack(&data[0..4]);
    let chunk_b = Flat::<Block32>::pack(&data[4..8]);

    // Vectorized Arithmetic:
    // Performs 4 parallel field
    // multiplications in the hardware basis.
    let result_packed = chunk_a * chunk_b;

    let mut out_flat = [Block32::ZERO.to_hardware(); 4];
    Flat::<Block32>::unpack(result_packed, &mut out_flat);

    for i in 0..4 {
        // Convert back to Canonical
        let res_tower = out_flat[i].to_tower();

        let a_tower = data[i].to_tower();
        let b_tower = data[4 + i].to_tower();

        assert_eq!(res_tower, a_tower * b_tower, "SIMD multiplication mismatch");
    }
}

fn example_simd() {
    let data: Vec<Flat<Block32>> = (0..8)
        .map(|i| Block32::from(i as u32 + 1).to_hardware())
        .collect();

    process_simd(&data);
}
```

### Additive FFT (Gao–Mateer, Cantor Basis)

In-place transforms over the 2^log_n-point subspace W_log_n,
`F: BinaryFieldExtras + HardwareField` (Block8 through Block256): forward evaluates
novel-basis coefficients, inverse interpolates. Scalar and packed (`F::WIDTH` lanes)
variants, each with a coset form. Buffers of 1 MiB and up run on Rayon (`parallel`
feature), bit-identical to serial. `lde_plan` fixes a block schedule, one inverse and the
forward transforms on given cosets, that `LdePlan::run` applies to each packed block into a
point-major output and `run_lanes` into a lane-major one, with no allocation per block.

`ReedSolomon<F>` builds systematic RS[n, k, n−k+1] on these transforms:
`encode(msg)[..k] == msg`.

```rust
use hekate_math::{AdditiveFft, Block16, Flat, HardwareField, TowerField};

fn example_fft() {
    let log_n = 10u32;
    let fft = AdditiveFft::<Block16>::new(log_n).unwrap();

    // Novel-basis coefficients, hardware (flat) basis
    let coeffs: Vec<Flat<Block16>> = (0..1u32 << log_n)
        .map(|i| Block16::from(i).to_hardware())
        .collect();

    // Coefficients -> evaluations on W_10, in place
    let mut data = coeffs.clone();
    fft.forward_scalar(&mut data).unwrap();

    // Evaluations -> coefficients
    fft.inverse_scalar(&mut data).unwrap();

    assert_eq!(data, coeffs);
}
```

## Tower Construction

𝔽(2^(2^(i+1))) ≅ 𝔽(2^(2^i))[v] / (v² + v + βᵢ), where βᵢ is that level's
`EXTENSION_TAU`. Each block is a (Low, High) pair of the level below. The
tower is rooted at 𝔽(2^8) (AES field), not 𝔽₂: `Bit` is an embedded subfield,
making this a hybrid tower.

| Height | Field    | Implementation | Extension Constant (β)                        |
|:-------|:---------|:---------------|:----------------------------------------------|
| 0      | 𝔽₂       | `Bit`          | N/A                                           |
| 3      | 𝔽(2^8)   | `Block8`       | *Base field* (AES poly)                       |
| 4      | 𝔽(2^16)  | `Block16`      | 0x20 ∈ Block8                                 |
| 5      | 𝔽(2^32)  | `Block32`      | 0x2000 ∈ Block16                              |
| 6      | 𝔽(2^64)  | `Block64`      | 0x20000000 ∈ Block32                          |
| 7      | 𝔽(2^128) | `Block128`     | 0x2000000000000000 ∈ Block64                  |
| 8      | 𝔽(2^256) | `Block256`     | 0x20000000000000000000000000000000 ∈ Block128 |

## The Two Bases

φ: 𝔽(Tower) ↔ 𝔽(Hardware). Canonical values stay in `F`, hardware values in
`Flat<F>`. The two are distinct types; mixing them is a compile error.
Change-of-basis matrices are constant-time bit-sliced by default, cached lookups
under `table-math`.

## Security Model

Timing behaviour is a build-time choice. Pick per deployment.

| Feature Flag       | Behavior                | Use Case                 | Security                          |
|:-------------------|:------------------------|:-------------------------|:----------------------------------|
| `default-features` | Bitsliced Constant-Time | Private Key / Prover     | **High** (Side-Channel Resistant) |
| `table-math`       | Cached Lookup Tables    | Public Verifier / Rollup | Low (Variable Access Time)        |
| `table-math`       | Cached Lifting Tables   | Public Data Ingestion    | Low (Variable Access Time)        |
| `table-math`       | GF(2^8) Log/Exp Tables  | Public Verifier / Rollup | Low (Index + Zero Branch)         |

* **Basis Conversion**: By default, φ and φ⁻¹ are computed using constant-time bit-sliced matrix
  multiplication, independent of the input value.
* **Hardware Arithmetic**: carry-less multiply (`PMULL`, `PCLMULQDQ`, `VPCLMULQDQ`) and `GF2P8MULB`,
  constant-latency on current microarchitectures. Where the build has that multiply, `Block64::mul`
  takes it, and `Block128::mul` does under `table-math`.
* **Tower Arithmetic**: `table-math` replaces `Block8::mul`, `square` and `mul_tau` with lookup
  tables and a zero-operand branch.

## Formal Verification

[`verus/`](verus/README.md) holds standalone [Verus](https://github.com/verus-lang/verus) proofs,
outside the crate build: 2937 function verifications over 1467 distinct functions in 12 units, 0 errors.
Tower `mul` and `invert`, the NEON, SSE and AVX-512 kernels, the constant-time conversions and batch
promotes, and the additive FFT are proven against the GF(2^k) model, relative to two build-discharged
axioms and the transcription seams registered in [`verus/TRUSTED_AXIOMS.md`](verus/TRUSTED_AXIOMS.md).

## Hardware Support

| Architecture | Feature Requirement                                               | Instructions Used                            |
|:-------------|:------------------------------------------------------------------|:---------------------------------------------|
| **aarch64**  | `neon`, `aes`                                                     | `pmull`/`pmull2`, `eor`, `ext`, `uzp`, `tbl` |
| **x86_64**   | `pclmulqdq`, `sse4.1`                                             | `pclmulqdq`, `pxor`, `pshufb`, `punpck*`     |
| **x86_64**   | those and `avx512f`, `avx512bw`, `avx512vl`, `vpclmulqdq`, `gfni` | `vpclmulqdq`, `gf2p8mulb`, `vpshufb`         |
| any other    | none                                                              | `xor`, software multiply                     |

The build picks the kernels from its target features: no cargo feature
and no runtime dispatch. PMULL sits behind the `aes` target feature, off
by default on `aarch64-unknown-linux-gnu`. Without the features of a
row, the multiplies that need them take the software path (constant-time
under default features): same results, lower throughput.

```bash
# aarch64 Linux
RUSTFLAGS="-C target-feature=+aes" cargo build --release
# x86_64, PCLMULQDQ
RUSTFLAGS="-C target-cpu=x86-64-v3 -C target-feature=+pclmulqdq" cargo build --release
# x86_64, AVX-512 with VPCLMULQDQ and GFNI
RUSTFLAGS="-C target-cpu=icelake-server" cargo build --release
```

`x86-64-v3` has no `pclmulqdq`. It gives the second row VEX encoding and
256-bit XOR loops from LLVM, and a CPU without AVX2 builds that row with
`-C target-feature=+pclmulqdq,+sse4.1`.

A CPU that lacks a feature of the build faults on an illegal instruction
or computes other values (LZCNT executes as BSR). Call
`hekate_math::cpu_supported()` once at start and exit on `false`: it
checks the build's target features on x86_64 outside SGX and on aarch64
Linux and Android, and returns `true` on any other target, where it has
no detection path.

## License

Licensed under Apache 2.0. See the [LICENSE](LICENSE) and [NOTICE](NOTICE) files for details.
