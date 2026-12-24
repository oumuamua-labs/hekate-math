# Verus proofs

Standalone [Verus](https://github.com/verus-lang/verus) proofs for
`hekate-math`. `cargo build` never compiles them.
`verus/scripts/verify.sh` verifies every unit, or the units named on
its command line, and prints one line per discharged function plus
the verified/error counts. It takes the binary from `$VERUS` or
`verus` on `PATH` and needs `jq`. The scripts run from the repo root
wherever they are invoked from:

```
verus/scripts/verify.sh
verus/scripts/verify.sh verus/tower/block256.rs
VERUS_SEED=3 verus/scripts/verify.sh
verus/scripts/negative_controls.sh
verus/scripts/oracle_sync.sh
cargo test --test verus_exec
```

A twin transcribes one production function with its shape and
constants: a `spec fn` for a straight-line kernel, an `exec fn` for
the conversion loops and the FFT passes. Each theorem is stated over
the full machine type, `mul_tau128_is_schoolbook(a: u128)` or
`mul_flat_128_correct(a: u128, b: u128)`, and reaches the `nat` model
in `gf_model.rs` directly or through `tower/bridge.rs`.

Each `tower/blockN.rs` proves that production `BlockN::mul`'s Karatsuba
refines the naive schoolbook GF(2^k) product, standing on the level
below through `#[path]`; `tower/block8.rs` discharges the base case
exhaustively (2^16 pairs) by bit-vector.

`build/main.rs` emits the cfg `pmull` on aarch64 with `aes`, the cfg
`pclmul` on x86_64 with `pclmulqdq` and `sse4.1`, and the cfg `avx512`
on a `pclmul` build with `avx512f`, `avx512bw`, `avx512vl`,
`vpclmulqdq` and `gfni`. Under `pmull` or `pclmul`, `Block64::mul` and
(with `table-math`) `Block128::mul` take the flat route instead of
that Karatsuba: φ⁻¹(φ(a)·φ(b)) through `mul_iso_N`, carried by each
`flat/*/mul.rs` and the `mul_iso` seam row in `TRUSTED_AXIOMS.md`.

| File                                    | Contents                                                                                                                                                                                                             |
|-----------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `gf_model.rs`                           | Abstract `nat` GF(2^k) / tower spec; the bilinear extension (`linear_determined_field`: single-bit basis homomorphism ⇒ full field iso); Frobenius iterates and the trace.                     |
| `axioms_t.rs`                           | The trusted base: the `external_body` axioms (`phi_roundtrip`, `phi_mult_gen`), each build-discharged; `#[path]`-child of `gf_model.rs`, not a standalone unit.               |
| `tower/block8.rs` … `tower/block256.rs` | Per-level `mul == schoolbook` cascade.                                                                                                                                                                               |
| `tower/bridge.rs`                       | Ties the `uN` block cascade to the `nat` model via per-op reflection lemmas; `#[path]`-pulls `gf_model.rs` and `block256.rs`.                                                                                        |
| `algebra.rs`                            | `BinaryFieldExtras` twins at GF(2^16): `square` split, default `frobenius` and `trace` loops, tied to the tower model via `tower/bridge.rs`. Frobenius order and Tr(τ_m) = 1 at every level, by induction from GF(2^8).                                                                         |
| `inverse.rs`                            | `invert` twins: the norm recursion at 16..256 over `quad_ext_inverse`, the Fermat chain `a^254` at 8 over `frobenius_order` and exhaustive zero-divisor freedom; `norm_nonzero` by Artin–Schreier; `#[path]`-pulls `algebra.rs`.                       |
| `fft/*.rs`                              | Additive-FFT, `CantorBasis` and `LdePlan` twins: level-pass index safety, constructor twiddle schedule, `inverse ∘ forward == id` (twiddle-agnostic), forward and `evaluate_at` = novel-basis evaluation over the Cantor chain, the block LDE as `fwd_spec ∘ inv_spec` per coset; one unit, rooted at `fft/mod.rs`. |
| `flat/bridge.rs`                        | `clmul64` ↔ `clmul` reflection, the generic double-fold congruence (`fold_step`), limb schoolbook and Karatsuba at the `clmul` level, xor/pack reflections.                                                          |
| `flat/lanes.rs`                         | Lane forms of the 8- to 128-bit flat multiplies, integer arithmetic over `clmul64`, each proven equal to `gf_mul` once for every target; the shift and nibble-table folds of the packed kernels.                     |
| `flat/planes.rs`                        | Nibble planes of the batch promotes at 8 to 64 bits: byte `j` of a lifted value is the XOR of one `NIBBLE_PROMOTE` table byte per source nibble, proven once for the promote twins of every target.                  |
| `flat/convert.rs`                       | `map_ct_*` / `lift_ct_*` twins == the φ column map (`bit_comb`), `tower_bit_N` parity folds == one bit of it; `mul_iso_N`, the software multiply fallback, and the flat-256 pair Karatsuba as composition lemmas.    |
| `flat/aarch64/neon_t.rs`                | Per-instruction spec of the NEON surface (PMULL/PMULL2, EOR, AND, TBL, TRN/UZP, EXT, DUP, shifts, moves, the LE transmute view), definitions only, citing DDI 0487 M.d.                                              |
| `flat/aarch64/neon_exec.rs`             | Executable twins of the `neon_t.rs` rows, each proven equal to its row; `verus/exec/rows_aarch64.rs` runs them against the intrinsics.                                                                               |
| `flat/aarch64/mul.rs`                   | PMULL ↔ `clmul` at 8/64 bits; scalar flat-multiply twins proven equal to `gf_mul`: `mul_8`, `mul_flat_16/32`, and `mul_flat_64/128` instruction by instruction (PMULL2, EXT, DUP.2D), each tied to its lane form.    |
| `flat/aarch64/packed.rs`                | Packed kernels per lane == `gf_mul`: byte-Karatsuba + shift-decomposed fold at 16, the TBL reduction at 8, the 32/128 lane loops, the packed-64 PMULL/PMULL2 + UZP pipeline.                                         |
| `flat/aarch64/promote.rs`               | `promote_batch_{8,16,32,64}_to_128` twins: UZP deinterleave, nibble TBL planes, and the 16×16 TRN transpose over the model; each lane == the bytes of `bit_comb`.                                                    |
| `flat/x86_64/sse_t.rs`                  | Per-instruction spec of the SSE surface (PCLMULQDQ, GF2P8MULB, PXOR, PAND, PSHUFB, PSHUFD, PBLENDW, SHUFPS, shifts, unpacks, packs, moves, the LE register views), definitions only, citing the Intel SDM Vol. 2.    |
| `flat/x86_64/sse_exec.rs`               | Executable twins of the `sse_t.rs` rows, each proven equal to its row; `verus/exec/rows_x86_64.rs` runs them against the intrinsics.                                                                                 |
| `flat/x86_64/views.rs`                  | What each `sse_t.rs` row leaves in the quadwords, doublewords, words and bytes of its result, in closed form.                                                                                                        |
| `flat/x86_64/mul.rs`                    | PCLMULQDQ == `clmul64` at each selector; scalar flat-multiply twins `mul_8` and `mul_flat_{16,32,64,128}`, each proven equal to its lane form.                                                                       |
| `flat/x86_64/packed.rs`                 | Packed kernels per lane == `gf_mul`: lane groups whose products land in separate slots of one PCLMULQDQ at 8/16/32, the PSHUFB table fold at 8, the per-lane fold with a PUNPCKLQDQ join at 64, the 128 lane loop.   |
| `flat/x86_64/promote.rs`                | `promote_batch_{8,16,32,64}_to_128` twins: PSHUFB nibble planes, unpack splits, and the 16×16 unpack transpose over the model; each lane == the bytes of `bit_comb`.                                                 |
| `flat/x86_64/avx512_t.rs`               | Per-instruction spec of the 256- and 512-bit surface (VPCLMULQDQ, VPXOR, VPAND, VPSRLW, VPSHUFB, VPSHUFD, unpacks, VPERMQ, blends), a register as its 128-bit lanes, definitions only, citing the Intel SDM Vol. 2.  |
| `flat/x86_64/avx512_exec.rs`            | Executable twins of the `avx512_t.rs` rows, each proven equal to its row; `verus/exec/rows_x86_64.rs` runs them against the intrinsics.                                                                              |
| `flat/x86_64/avx512_views.rs`           | The 128-bit lanes the VPERMQ swaps and the doubleword blends of the `Block256` kernels leave, in closed form.                                                                                                        |
| `flat/x86_64/avx512_mul.rs`             | GF2P8MULB per byte == `gf_mul` at 8; the two- and four-lane VPCLMULQDQ schoolbook and its fold by 0x86, per lane == `gf_mul` at 128; the `Block256` kernels == the pair product of `convert.rs`.                     |
| `flat/x86_64/avx512_promote.rs`         | 64-element `promote_batch_{8,16,32,64}_to_128x4` twins: each 128-bit lane == the 16-element twin of `promote.rs`; the lane stores put every result at the element its lane was loaded from and cover all 64.         |
| `TRUSTED_AXIOMS.md`                     | The register: the two axioms and their build-time discharge, the production/twin seams with their differential tests, the facts checked outside Verus, the open obligations.                                        |

The `_t` suffix marks a trusted file: definitions taken on trust with
zero proof content, per the register in `TRUSTED_AXIOMS.md`. Every
other unit is verified, relative to the `_t` rows and the seam rows
registered there.

## Gate

CI runs `verify.sh` once per Z3 seed, and `negative_controls.sh` and
`oracle_sync.sh` once. A red unit fails the run, as does a verified
count other than the pinned `EXPECTED_VERIFIED`. The script exits
before the first solver call on any unproven item: `admit()`,
`assume(`, `assume_specification`, `axiom fn`, or a
`#[verifier::external*]` attribute outside the `external_body` lines
of `axioms_t.rs`. The file count is pinned at 40.

| Measure                                      | Value                                 |
|----------------------------------------------|---------------------------------------|
| Toolchain                                    | Verus 0.2026.08.30.b432e82, Z3 4.16.0 |
| Function verifications, summed over 12 units | 2937                                  |
| Distinct functions in the 12 units           | 1467                                  |
| `external_body` items, all in `axioms_t.rs`  | 2                                     |
| Wall time per seed, Apple M3 Max             | 88 s                                  |
| Z3 seeds                                     | 0, 1, 2, 3, 4, 5, 6, 7                |

`fft/` and `flat/` are one unit each, rooted at their `mod.rs`. A unit
re-verifies every file it pulls through `#[path]`.

`negative_controls.sh` applies 201 one-line mutations to the
proof files and requires the unit each names to go red
under `--verify-root`, or the module it names under
`--verify-module`. Three outcomes fail, each named in the output:
Verus accepts the mutant (vacuous proof), the mutation matches a line
count other than one (the file no longer contains the line the control
edits), or the mutant does not compile (red for a reason other than
a failed proof). A red baseline aborts the run before any control.
The controls show the theorems constrain the twins, not that a twin
matches production.

That seam is trusted and guarded. `verus/exec/pins.txt` pins each
twinned production function by a hash of its tokens; `cargo test`
fails on a changed one and names the twin to re-sync.
`tests/tower_oracle.rs` checks production `mul` against the
`schoolbook*` oracles transcribed from `tower/blockN.rs`, and
`oracle_sync.sh` fails when `build/gf_oracle.rs`, those schoolbooks,
`tau_tower`, and production `TAU` disagree. Every row of the seam
table in `TRUSTED_AXIOMS.md` names its differential test.
