#!/usr/bin/env bash

# Each mutation below must turn its unit red.
#
# Usage: verus/scripts/negative_controls.sh
# Binary from $VERUS, then `verus` on PATH. Requires jq.
set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 2

VERUS_BIN="${VERUS:-$(command -v verus || true)}"

if [ -z "$VERUS_BIN" ]; then
  echo "error: verus not found; set VERUS=/path/to/verus" >&2
  exit 2
fi

if ! command -v jq > /dev/null; then
  echo "error: jq is required" >&2
  exit 2
fi

TMP=$(mktemp -d)

if [ ! -d "$TMP" ]; then
  echo "error: mktemp -d failed" >&2
  exit 2
fi

trap 'rm -rf "$TMP"' EXIT

FAIL=0
CONTROLS=0

# -1: no verification result (compile error).
# A by (compute) refutation has no JSON count; stderr names it.
# $2 names a child module, which --verify-root skips.
errors_of() {
  local json count refuted
  local args=("$1" --verify-root)

  if [ -n "${2:-}" ]; then
    args=("$1" --verify-module "$2")
  fi

  # verify.sh's crate name: it is part of every SMT symbol
  case "$1" in
    */mod.rs) args+=(--crate-name "$(basename "$(dirname "$1")")") ;;
  esac

  json=$("$VERUS_BIN" "${args[@]}" --output-json 2> "$TMP/stderr")
  count=$(echo "$json" | jq -r '
    ."verification-results"
    | if .errors > 0 then .errors
      elif ."encountered-error" then -1
      else 0
      end' 2> /dev/null)

  refuted=$(grep -c 'which evaluates to false' "$TMP/stderr")

  if [ "${count:--1}" = "-1" ] && [ "$refuted" -gt 0 ]; then
    count=$refuted
  fi

  echo "${count:--1}"
}

baseline() {
  local errors

  errors=$(errors_of "verus/$1" "${2:-}")

  if [ "$errors" != "0" ]; then
    echo "error: baseline $* is not green ($errors); run verus/scripts/verify.sh first" >&2
    exit 2
  fi
}

control() {
  local name=$1 file=$2 item=$3 from=$4 to=$5 unit=${6:-$2} module=${7:-}
  local hits errors

  CONTROLS=$((CONTROLS + 1))

  rm -rf "$TMP/verus"
  cp -r verus "$TMP/verus"

  hits=$(awk -v item="$item" -v from="$from" -v to="$to" '
    index($0, item) == 1 { inside = 1 }
    inside && index($0, from) {
      n = index($0, from)
      $0 = substr($0, 1, n - 1) to substr($0, n + length(from))
      hits++
    }
    inside && /^}/ { inside = 0 }
    { print > out }
    END { print hits + 0 }
  ' out="$TMP/mutant" "verus/$file")

  if [ "$hits" != "1" ]; then
    echo "error: $name: mutation matched $hits lines in $file, expected 1" >&2
    FAIL=1
    return
  fi

  cp "$TMP/mutant" "$TMP/verus/$file"
  errors=$(errors_of "$TMP/verus/$unit" "$module")

  case "$errors" in
    -1)
      echo "error: $name: mutant does not compile" >&2
      sed 's/^/  /' "$TMP/stderr" >&2
      FAIL=1
      ;;
    0)
      echo "error: $name: verus accepted the mutant; the proof is vacuous" >&2
      FAIL=1
      ;;
    *)
      printf "  RED  %-18s %s errors\n" "$name" "$errors"
      ;;
  esac
}

baseline flat/mod.rs aarch64::mul
baseline flat/mod.rs aarch64::packed
baseline flat/mod.rs convert
baseline fft/mod.rs twiddles
baseline fft/mod.rs twin
baseline fft/mod.rs lde
baseline fft/mod.rs cantor
baseline inverse.rs
baseline flat/mod.rs aarch64::promote
baseline flat/mod.rs bridge
baseline flat/mod.rs aarch64::neon_exec
baseline flat/mod.rs lanes
baseline flat/mod.rs planes
baseline flat/mod.rs x86_64::mul
baseline flat/mod.rs x86_64::packed
baseline flat/mod.rs x86_64::sse_exec
baseline flat/mod.rs x86_64::views
baseline flat/mod.rs x86_64::promote
baseline flat/mod.rs x86_64::avx512_mul
baseline flat/mod.rs x86_64::avx512_views
baseline flat/mod.rs x86_64::avx512_promote
baseline tower/block8.rs
baseline tower/block16.rs
baseline tower/block32.rs
baseline tower/block64.rs
baseline tower/block128.rs
baseline tower/block256.rs
baseline algebra.rs

control fold_0x86 flat/aarch64/mul.rs 'pub open spec fn mul_flat_128_twin(' \
  'vdupq_n_p64_m(0x87)' \
  'vdupq_n_p64_m(0x86)' \
  flat/mod.rs aarch64::mul

control halves_swapped flat/aarch64/mul.rs 'pub open spec fn mul_flat_128_twin(' \
  'let lo = d0 ^ vextq_m(zero, mid, 8);' \
  'let lo = d0 ^ vextq_m(mid, zero, 8);' \
  flat/mod.rs aarch64::mul

control fold_dropped flat/aarch64/mul.rs 'pub open spec fn mul_flat_128_twin(' \
  '(lo ^ fold) ^ carry_mul' \
  '(lo ^ fold)' \
  flat/mod.rs aarch64::mul

control fold64_dropped flat/aarch64/mul.rs 'pub open spec fn mul_flat_64_twin(' \
  'lo64((prod ^ h_red) ^ c_red)' \
  'lo64(prod ^ h_red)' \
  flat/mod.rs aarch64::mul

control lanes_fold64 flat/lanes.rs 'pub open spec fn mul_flat_64_lanes(' \
  'let h_red = clmul64(h, 0x1b);' \
  'let h_red = clmul64(h, 0x1d);' \
  flat/mod.rs lanes

control lanes_mid128 flat/lanes.rs 'pub open spec fn mul_flat_128_lanes(' \
  'let c1 = hi64(d0) ^ lo64(mid);' \
  'let c1 = hi64(d0);' \
  flat/mod.rs lanes

control lanes_fold32 flat/lanes.rs 'pub open spec fn mul_flat_32_lanes(' \
  'let h_red = lo64(clmul64(h as u64, 0x8d));' \
  'let h_red = lo64(clmul64(h as u64, 0x8f));' \
  flat/mod.rs lanes

control lanes_fold16 flat/lanes.rs 'pub open spec fn mul_flat_16_lanes(' \
  'let h_red = lo64(clmul64(h as u64, 0x2b));' \
  'let h_red = lo64(clmul64(h as u64, 0x2d));' \
  flat/mod.rs lanes

control shift_fold32 flat/lanes.rs 'pub open spec fn shift_fold_32(' \
  'let c = ((h >> 30) ^ (h >> 29)) ^ (h >> 25);' \
  'let c = ((h >> 30) ^ (h >> 29)) ^ (h >> 24);' \
  flat/mod.rs lanes

control shift_fold16 flat/lanes.rs 'pub open spec fn shift_fold_16(' \
  'let c = (h >> 11) ^ (h >> 13);' \
  'let c = (h >> 11) ^ (h >> 12);' \
  flat/mod.rs lanes

control lanes_fold8 flat/lanes.rs 'pub open spec fn mul_flat_8_lanes(' \
  'let h_red = lo64(clmul64(h as u64, 0x1b));' \
  'let h_red = lo64(clmul64(h as u64, 0x1d));' \
  flat/mod.rs lanes

control shift_fold8 flat/lanes.rs 'pub open spec fn shift_fold_8(' \
  'let c = (h >> 4) ^ (h >> 5);' \
  'let c = (h >> 4) ^ (h >> 6);' \
  flat/mod.rs lanes

control tbl_hi_byte flat/lanes.rs 'pub open spec fn tbl_hi_8(' \
  'n == 5 { 0x31 }' \
  'n == 5 { 0x30 }' \
  flat/mod.rs lanes

control tbl_nibbles flat/lanes.rs 'pub open spec fn table_fold_8(' \
  'data ^ (tbl_lo_8(carry & 0xF) ^ tbl_hi_8(carry >> 4))' \
  'data ^ (tbl_lo_8(carry >> 4) ^ tbl_hi_8(carry & 0xF))' \
  flat/mod.rs lanes

control mid_d1_d0 flat/aarch64/packed.rs 'pub open spec fn reduce_packed_16_lane(' \
  'let mid = (mm ^ ll) ^ hh;' \
  'let mid = mm ^ ll;' \
  flat/mod.rs aarch64::packed

control shift_5320 flat/aarch64/packed.rs 'pub open spec fn reduce_packed_16_lane(' \
  '((h << 1) ^ h)' \
  '((h << 2) ^ h)' \
  flat/mod.rs aarch64::packed

control tbl_swapped flat/aarch64/packed.rs 'pub open spec fn reduce_tbl_8_m(' \
  'vqtbl1_m(tbl_lo_8_seq(), h_lo), vqtbl1_m(tbl_hi_8_seq(), h_hi)' \
  'vqtbl1_m(tbl_hi_8_seq(), h_lo), vqtbl1_m(tbl_lo_8_seq(), h_hi)' \
  flat/mod.rs aarch64::packed

control uzp64_his flat/aarch64/packed.rs 'pub open spec fn mul_flat_packed_64_twin(' \
  'let his = lanes64_u128(vuzp2_m(' \
  'let his = lanes64_u128(vuzp1_m(' \
  flat/mod.rs aarch64::packed

control basis_lane0 flat/convert.rs 'pub fn map_ct_128_split_twin(' \
  'let a = basis[i];' \
  'let a = basis[0];' \
  flat/mod.rs convert

control lift16_lane0 flat/convert.rs 'pub fn lift_ct_16_twin(' \
  'let bv = basis[i];' \
  'let bv = basis[0];' \
  flat/mod.rs convert

control parity_6996 flat/convert.rs 'pub fn tower_bit_64_twin(' \
  '((0x6996u16 >> idx) & 1) as u8' \
  '((0x6996u16 >> idx) & 1) as u8 ^ 1' \
  flat/mod.rs convert

control fft_fold_0x86 fft/twiddles.rs 'pub fn mul_flat(a: u128, b: u128)' \
  'x = rr ^ 0x87;' \
  'x = rr ^ 0x86;' \
  fft/mod.rs twiddles

control double_noxor fft/twin.rs '    pub fn new(log_n: u32, lift: Vec<u128>)' \
  'low.push(tw ^ l);' \
  'low.push(tw);' \
  fft/mod.rs twin

control chunk_base fft/twin.rs '    pub fn sum_lift(' \
  'let l = self.lift[base + j];' \
  'let l = self.lift[j];' \
  fft/mod.rs twin

control chunk_sum fft/twin.rs '    pub fn pass_inv_exec(' \
  'let ch = add_flat(coset, high);' \
  'let ch = coset;' \
  fft/mod.rs twin

control lde_top_noxor fft/lde.rs '    fn fwd_top_into_exec(' \
  'dst.set(s + r, add_flat(v, q));' \
  'dst.set(s + r, v);' \
  fft/mod.rs lde

control lde_inv_pair fft/lde.rs '    fn inv_bottom_into_exec(' \
  'let v = add_flat(p, mul_flat(qv, tw));' \
  'let v = add_flat(p, mul_flat(q, tw));' \
  fft/mod.rs lde

control lde_bottom_hi fft/lde.rs '    fn fwd_bottom_into_exec(' \
  'out.set(at + stride, add_flat(v, q));' \
  'out.set(at + stride, v);' \
  fft/mod.rs lde

control lde_run_chain fft/lde.rs '    pub fn run(' \
  'self.chains[base + levels - 1]);' \
  'self.chains[base]);' \
  fft/mod.rs lde

control lde_run_lane0 fft/lde.rs '    pub fn run(' \
  'let row0 = lane0 + j * n * stride;' \
  'let row0 = j * n * stride;' \
  fft/mod.rs lde

control lde_tile_flush fft/lde.rs '    fn fwd_bottom_lanes_into_exec(' \
  'flush_tile_exec(&points, LANE_TILE, out, row0 + u0);' \
  'flush_tile_exec(&points, LANE_TILE, out, row0);' \
  fft/mod.rs lde

control halve_swapped fft/cantor.rs 'fn halve(' \
  'add_flat(p, mul_flat(q, tw))' \
  'add_flat(q, mul_flat(p, tw))' \
  fft/mod.rs cantor

control fold_right_tw fft/cantor.rs '    fn fold(' \
  'tw = add_flat(tw0, self.betas[0]);' \
  'tw = tw0;' \
  fft/mod.rs cantor

control inv8_chain inverse.rs 'pub open spec fn inv8_twin(' \
  '        x2,' \
  '        x4,'

control inv16_norm inverse.rs 'pub open spec fn inv16_twin(' \
  ' ^ square8_spread(l);' \
  ';'

control trn_phase8 flat/aarch64/promote.rs 'pub open spec fn phase8_m(' \
  'bytes64(vtrn1_m(lanes64(c[j]), lanes64(c[j + 8])))' \
  'bytes64(vtrn2_m(lanes64(c[j]), lanes64(c[j + 8])))' \
  flat/mod.rs aarch64::promote

control nib_mask flat/aarch64/promote.rs 'pub open spec fn lo_nib(' \
  'vdup_m8(0x0F, 16)' \
  'vdup_m8(0x07, 16)' \
  flat/mod.rs aarch64::promote

control uzp_hi_bytes flat/aarch64/promote.rs 'pub open spec fn hi_bytes_16(' \
  'vuzp2_m(bytes16' \
  'vuzp1_m(bytes16' \
  flat/mod.rs aarch64::promote

control tbl_plane flat/aarch64/promote.rs 'pub open spec fn planes_8(' \
  'vqtbl1_m(tbl[1][j], hi_nib(vals))' \
  'vqtbl1_m(tbl[0][j], hi_nib(vals))' \
  flat/mod.rs aarch64::promote

control uzp_byte4 flat/aarch64/promote.rs 'pub open spec fn byte_plane_64(' \
  'vuzp2_m(e0_lo, e0_hi)' \
  'vuzp1_m(e0_lo, e0_hi)' \
  flat/mod.rs aarch64::promote

control plane_table8 flat/planes.rs 'pub open spec fn plane_byte_8(' \
  'tbl[1][j][(v >> 4) as int]' \
  'tbl[0][j][(v >> 4) as int]' \
  flat/mod.rs planes

control plane_nib64 flat/planes.rs 'pub open spec fn plane_byte_64(' \
  'tbl[15][j][(b7 >> 4) as int]' \
  'tbl[15][j][(b6 >> 4) as int]' \
  flat/mod.rs planes

control mul8_bit7 tower/block8.rs 'pub fn mul8(' \
  '{ a7 } else { 0 });' \
  '{ a6 } else { 0 });'

control tau8_fold tower/block8.rs 'pub open spec fn mul_tau8(' \
  '(h1 << 3)' \
  '(h1 << 2)'

control k16_hi tower/block16.rs 'pub open spec fn mul16_k(' \
  'v0 ^ vs)' \
  'v1 ^ vs)'

control tau16_hi tower/block16.rs 'pub open spec fn mul_tau16(' \
  'mul_tau8(a0 ^ a1)' \
  'mul_tau8(a1)'

control k32_hi tower/block32.rs 'pub open spec fn mul32_k(' \
  'v0 ^ vs)' \
  'v1 ^ vs)'

control tau32_hi tower/block32.rs 'pub open spec fn mul_tau32(' \
  'mul_tau16(a0 ^ a1)' \
  'mul_tau16(a1)'

control k64_hi tower/block64.rs 'pub open spec fn mul64_k(' \
  'v0 ^ vs)' \
  'v1 ^ vs)'

control tau64_hi tower/block64.rs 'pub open spec fn mul_tau64(' \
  'mul_tau32(a0 ^ a1)' \
  'mul_tau32(a1)'

control k128_hi tower/block128.rs 'pub open spec fn mul128_k(' \
  'v0 ^ vs)' \
  'v1 ^ vs)'

control tau128_hi tower/block128.rs 'pub open spec fn mul_tau128(' \
  'mul_tau64(a0 ^ a1)' \
  'mul_tau64(a1)'

control k256_hi tower/block256.rs 'pub open spec fn mul256_k(' \
  'v0 ^ vs)' \
  'v1 ^ vs)'

control sq16_hi algebra.rs 'pub open spec fn square16_twin(' \
  'pack(l2 ^ mul_tau8(h2), h2)' \
  'pack(l2 ^ mul_tau8(h2), l2)'

control frob_mod15 algebra.rs 'pub open spec fn frobenius16_twin(' \
  '(k % 16)' \
  '(k % 15)'

control trace_shift algebra.rs 'pub open spec fn trace_iter16(' \
  '^ sq_iter16(x, (n - 1) as nat)' \
  '^ sq_iter16(x, n)'

control tau8_trace gf_model.rs 'pub open spec fn tau_tower(' \
  'if m == 8 {' \
  'if m == 9 {' \
  algebra.rs

control clmul64_shift flat/bridge.rs 'pub open spec fn clmul64(' \
  '(clmul64(a / 2, b) << 1)' \
  '(clmul64(a / 2, b) << 2)' \
  flat/mod.rs bridge

control pmull_shift flat/aarch64/neon_t.rs 'pub open spec fn vmull_p64_m(' \
  '(vmull_p64_m(a / 2, b) << 1)' \
  '(vmull_p64_m(a / 2, b) << 2)' \
  flat/mod.rs aarch64::mul

control tbl_range flat/aarch64/neon_t.rs 'pub open spec fn vqtbl1_m(' \
  'idx[i] < 16' \
  'idx[i] < 15' \
  flat/mod.rs aarch64::packed

control trn1_lane flat/aarch64/neon_t.rs 'pub open spec fn vtrn1_m<T>(' \
  'b[i - 1]' \
  'b[i]' \
  flat/mod.rs aarch64::promote

control bytes64_be flat/aarch64/neon_t.rs 'pub open spec fn bytes64(' \
  '(8 * (i % 8))' \
  '(8 * (7 - i % 8))' \
  flat/mod.rs aarch64::promote

control pmull2_lane flat/aarch64/neon_t.rs 'pub open spec fn vmull_high_p64_m(' \
  'vmull_p64_m(hi64(a), hi64(b))' \
  'vmull_p64_m(lo64(a), hi64(b))' \
  flat/mod.rs aarch64::mul

control ext_order flat/aarch64/neon_t.rs 'pub open spec fn vextq_m(' \
  '(a >> ((8 * n) as u128)) | (b << ((128 - 8 * n) as u128))' \
  '(b >> ((8 * n) as u128)) | (a << ((128 - 8 * n) as u128))' \
  flat/mod.rs aarch64::mul

control dup64_lane flat/aarch64/neon_t.rs 'pub open spec fn vdupq_n_p64_m(' \
  '(x as u128) | ((x as u128) << 64)' \
  '(x as u128)' \
  flat/mod.rs aarch64::mul

control dup64_exec flat/aarch64/neon_t.rs 'pub open spec fn vdupq_n_p64_m(' \
  '(x as u128) | ((x as u128) << 64)' \
  '(x as u128)' \
  flat/mod.rs aarch64::neon_exec

control x86_fold_0x87 flat/x86_64/mul.rs 'pub open spec fn mul_flat_128_twin(' \
  'movq_xmm_m(0x86)' \
  'movq_xmm_m(0x87)' \
  flat/mod.rs x86_64::mul

control x86_karatsuba flat/x86_64/mul.rs 'pub open spec fn mul_flat_128_twin(' \
  'let u = pxor_m(pxor_m(pxor_m(m, d0), d2), top);' \
  'let u = pxor_m(pxor_m(m, d0), top);' \
  flat/mod.rs x86_64::mul

control x86_top_sel flat/x86_64/mul.rs 'pub open spec fn mul_flat_128_twin(' \
  'let top = pclmulqdq_m(d2, k, 0x01);' \
  'let top = pclmulqdq_m(d2, k, 0x00);' \
  flat/mod.rs x86_64::mul

control x86_swap_drop flat/x86_64/mul.rs 'pub open spec fn mul_flat_128_twin(' \
  'let v = pxor_m(d2, pshufd_m(u, 0x4e));' \
  'let v = pxor_m(d2, u);' \
  flat/mod.rs x86_64::mul

control x86_fold64 flat/x86_64/mul.rs 'pub open spec fn mul_flat_64_twin(' \
  'movq_r64_m(pxor_m(pxor_m(prod, h_red), c_red))' \
  'movq_r64_m(pxor_m(prod, h_red))' \
  flat/mod.rs x86_64::mul

control x86_fold32 flat/x86_64/mul.rs 'pub open spec fn mul_flat_32_twin(' \
  'movd_r32_m(pxor_m(pxor_m(prod, h_red), c_red))' \
  'movd_r32_m(pxor_m(prod, h_red))' \
  flat/mod.rs x86_64::mul

control x86_shift32 flat/x86_64/mul.rs 'pub open spec fn mul_flat_32_twin(' \
  'let h_red = pclmulqdq_m(psrlq_m(prod, 32), rv, 0x00);' \
  'let h_red = pclmulqdq_m(psrlq_m(prod, 31), rv, 0x00);' \
  flat/mod.rs x86_64::mul

control x86_fold16 flat/x86_64/mul.rs 'pub open spec fn mul_flat_16_twin(' \
  'let rv = movd_xmm_m(0x2b);' \
  'let rv = movd_xmm_m(0x2d);' \
  flat/mod.rs x86_64::mul

control x86_carry16 flat/x86_64/mul.rs 'pub open spec fn mul_flat_16_twin(' \
  'let c = pxor_m(psrlq_m(prod, 29), psrlq_m(prod, 27));' \
  'let c = pxor_m(psrlq_m(prod, 29), psrlq_m(prod, 26));' \
  flat/mod.rs x86_64::mul

control x86_fold8 flat/x86_64/mul.rs 'pub open spec fn mul_8_twin(' \
  'let rv = movd_xmm_m(0x1b);' \
  'let rv = movd_xmm_m(0x1d);' \
  flat/mod.rs x86_64::mul

control x86_carry8 flat/x86_64/mul.rs 'pub open spec fn mul_8_twin(' \
  'let c = pxor_m(psrlq_m(prod, 13), psrlq_m(prod, 12));' \
  'let c = pxor_m(psrlq_m(prod, 13), psrlq_m(prod, 11));' \
  flat/mod.rs x86_64::mul

control x86_even_mask flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_32_twin(' \
  'let even = 0x0000_0000_ffff_ffff_0000_0000_ffff_ffffu128;' \
  'let even = 0x0000_0000_ffff_ffff_0000_0000_ffff_fffeu128;' \
  flat/mod.rs x86_64::packed

control x86_odd_sel flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_32_twin(' \
  'let v = pxor_m(pclmulqdq_m(ae, be, 0x11), pclmulqdq_m(ao, bo, 0x11));' \
  'let v = pxor_m(pclmulqdq_m(ae, be, 0x11), pclmulqdq_m(ao, bo, 0x10));' \
  flat/mod.rs x86_64::packed

control x86_carry_25 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_32_twin(' \
  'let c = pxor_m(pxor_m(psrld_m(h, 30), psrld_m(h, 29)), psrld_m(h, 25));' \
  'let c = pxor_m(pxor_m(psrld_m(h, 30), psrld_m(h, 29)), psrld_m(h, 24));' \
  flat/mod.rs x86_64::packed

control x86_mask16 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_16_twin(' \
  'let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_ffffu128;' \
  'let m02 = 0x0000_ffff_0000_ffff_0000_ffff_0000_fffeu128;' \
  flat/mod.rs x86_64::packed

control x86_blend16 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_16_twin(' \
  'pclmulqdq_m(a13, b13, 0x11), 0xcc);' \
  'pclmulqdq_m(a13, b13, 0x11), 0xc3);' \
  flat/mod.rs x86_64::packed

control x86_pack16 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_16_twin(' \
  'let h = packusdw_m(psrld_m(z_lo, 16), psrld_m(z_hi, 16));' \
  'let h = packusdw_m(psrld_m(z_lo, 16), psrld_m(z_hi, 15));' \
  flat/mod.rs x86_64::packed

control x86_carry_13 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_16_twin(' \
  'let c = pxor_m(psrlw_m(h, 11), psrlw_m(h, 13));' \
  'let c = pxor_m(psrlw_m(h, 11), psrlw_m(h, 12));' \
  flat/mod.rs x86_64::packed

control x86_mask8 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_8_twin(' \
  'let m137 = 0xff00_0000_ff00_ff00_ff00_0000_ff00_ff00u128;' \
  'let m137 = 0xff00_0000_ff00_ff00_ff00_0000_ff00_fe00u128;' \
  flat/mod.rs x86_64::packed

control x86_blend8 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_8_twin(' \
  'pclmulqdq_m(a137, b137, 0x00), 0x8a),' \
  'pclmulqdq_m(a137, b137, 0x00), 0x0a),' \
  flat/mod.rs x86_64::packed

control x86_sel8 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_8_twin(' \
  'pclmulqdq_m(a25, b25, 0x11),' \
  'pclmulqdq_m(a25, b25, 0x10),' \
  flat/mod.rs x86_64::packed

control x86_pack8 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_8_twin(' \
  'let h = packuswb_m(psrlw_m(z_lo, 8), psrlw_m(z_hi, 8));' \
  'let h = packuswb_m(psrlw_m(z_lo, 8), psrlw_m(z_hi, 7));' \
  flat/mod.rs x86_64::packed

control x86_nibble8 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_8_twin(' \
  'let h_hi = pand_m(psrlw_m(h, 4), m_nib);' \
  'let h_hi = pand_m(psrlw_m(h, 3), m_nib);' \
  flat/mod.rs x86_64::packed

control x86_tables8 flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_8_twin(' \
  'let r = pxor_m(pshufb_m(tbl_lo_8_m(), h), pshufb_m(tbl_hi_8_m(), h_hi));' \
  'let r = pxor_m(pshufb_m(tbl_hi_8_m(), h), pshufb_m(tbl_lo_8_m(), h_hi));' \
  flat/mod.rs x86_64::packed

control x86_tbl_entry flat/x86_64/packed.rs 'pub open spec fn tbl_hi_8_m(' \
  'tbl_hi_8(5),' \
  'tbl_hi_8(6),' \
  flat/mod.rs x86_64::packed

control x86_lane1_prod flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_64_twin(' \
  'let p1 = pclmulqdq_m(a, b, 0x11);' \
  'let p1 = pclmulqdq_m(a, b, 0x10);' \
  flat/mod.rs x86_64::packed

control x86_lane_join flat/x86_64/packed.rs 'pub open spec fn mul_flat_packed_64_twin(' \
  'punpcklqdq_m(r0, r1)' \
  'punpcklqdq_m(r1, r0)' \
  flat/mod.rs x86_64::packed

control x86_phase2 flat/x86_64/promote.rs 'pub open spec fn phase2_m(' \
  'punpcklwd_m(a[lo], a[lo + 2])' \
  'punpcklwd_m(a[lo], a[lo + 1])' \
  flat/mod.rs x86_64::promote

control x86_phase8 flat/x86_64/promote.rs 'pub open spec fn phase8_m(' \
  'punpckhqdq_m(c[lo], c[lo + 8])' \
  'punpcklqdq_m(c[lo], c[lo + 8])' \
  flat/mod.rs x86_64::promote

control x86_nib_mask flat/x86_64/promote.rs 'pub open spec fn lo_nib(' \
  'pand_m(v, 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128)' \
  'pand_m(v, 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f07u128)' \
  flat/mod.rs x86_64::promote

control x86_nib_shift flat/x86_64/promote.rs 'pub open spec fn hi_nib(' \
  'psrlw_m(v, 4)' \
  'psrlw_m(v, 3)' \
  flat/mod.rs x86_64::promote

control x86_tbl_plane flat/x86_64/promote.rs 'pub open spec fn planes_8(' \
  'pair(tbl[0][j], tbl[1][j], vals)' \
  'pair(tbl[1][j], tbl[0][j], vals)' \
  flat/mod.rs x86_64::promote

control x86_by_byte16 flat/x86_64/promote.rs 'pub open spec fn by_byte_16(' \
  'bytes(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15)' \
  'bytes(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 15, 13)' \
  flat/mod.rs x86_64::promote

control x86_hi_bytes flat/x86_64/promote.rs 'pub open spec fn hi_bytes_16(' \
  'punpckhqdq_m(split_16(raw[0]), split_16(raw[1]))' \
  'punpcklqdq_m(split_16(raw[0]), split_16(raw[1]))' \
  flat/mod.rs x86_64::promote

control x86_by_byte32 flat/x86_64/promote.rs 'pub open spec fn by_byte_32(' \
  'bytes(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)' \
  'bytes(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 14, 10, 3, 7, 11, 15)' \
  flat/mod.rs x86_64::promote

control x86_plane32 flat/x86_64/promote.rs 'pub open spec fn byte_plane_32(' \
  'let a23 = punpckhdq_m(split_32(raw[0]), split_32(raw[1]));' \
  'let a23 = punpckldq_m(split_32(raw[0]), split_32(raw[1]));' \
  flat/mod.rs x86_64::promote

control x86_by_byte64 flat/x86_64/promote.rs 'pub open spec fn by_byte_64(' \
  'bytes(0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15)' \
  'bytes(0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 7, 14, 15)' \
  flat/mod.rs x86_64::promote

control x86_plane64 flat/x86_64/promote.rs 'pub open spec fn byte_plane_64(' \
  'let cd45 = punpckldq_m(high_64(raw, 4), high_64(raw, 6));' \
  'let cd45 = punpckldq_m(high_64(raw, 4), low_64(raw, 6));' \
  flat/mod.rs x86_64::promote

control x86_tree64 flat/x86_64/promote.rs 'pub open spec fn planes_64(' \
  'pxor_m(pair_64(tbl, raw, 6, j), pair_64(tbl, raw, 7, j)),' \
  'pxor_m(pair_64(tbl, raw, 6, j), pair_64(tbl, raw, 6, j)),' \
  flat/mod.rs x86_64::promote

control zmm_fold_lane flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_128x4_twin(' \
  'let k = [0x86u128, 0x86u128, 0x86u128, 0x86u128];' \
  'let k = [0x86u128, 0x86u128, 0x86u128, 0x87u128];' \
  flat/mod.rs x86_64::avx512_mul

control zmm_cross_sel flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_128x4_twin(' \
  'let x1 = vpclmulqdq_zmm_m(a, b, 0x01);' \
  'let x1 = vpclmulqdq_zmm_m(a, b, 0x10);' \
  flat/mod.rs x86_64::avx512_mul

control zmm_top_sel flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_128x4_twin(' \
  'let top = vpclmulqdq_zmm_m(d2, k, 0x01);' \
  'let top = vpclmulqdq_zmm_m(d2, k, 0x00);' \
  flat/mod.rs x86_64::avx512_mul

control zmm_swap_drop flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_128x4_twin(' \
  'let v = vpxor_zmm_m(d2, vpshufd_zmm_m(u, 0x4e));' \
  'let v = vpxor_zmm_m(d2, u);' \
  flat/mod.rs x86_64::avx512_mul

control ymm_fold_lane flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_128x2_twin(' \
  'let k = [0x86u128, 0x86u128];' \
  'let k = [0x86u128, 0x87u128];' \
  flat/mod.rs x86_64::avx512_mul

control ymm_swap_drop flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_128x2_twin(' \
  'let v = vpxor_ymm_m(d2, vpshufd_ymm_m(u, 0x4e));' \
  'let v = vpxor_ymm_m(d2, u);' \
  flat/mod.rs x86_64::avx512_mul

control pair_hi_term flat/x86_64/avx512_mul.rs 'pub open spec fn mul_pair_twin(' \
  '(pxor_m(v0, v1_tau), pxor_m(v0, v_sum))' \
  '(pxor_m(v0, v1_tau), pxor_m(v1, v_sum))' \
  flat/mod.rs x86_64::avx512_mul

control pair_a_swap flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_256_twin(' \
  'let a_sw = vpermq_ymm_m(a, 0x4e);' \
  'let a_sw = vpermq_ymm_m(a, 0xee);' \
  flat/mod.rs x86_64::avx512_mul

control pair_v0_lanes flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_256_twin(' \
  'let v0_v0 = vpermq_ymm_m(v1_v0, 0xee);' \
  'let v0_v0 = vpermq_ymm_m(v1_v0, 0x4e);' \
  flat/mod.rs x86_64::avx512_mul

control pair_blend_imm flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_256_twin(' \
  'vpblendd_ymm_m(v1_v0, vpxor_ymm_m(a, a_sw), 0xf0);' \
  'vpblendd_ymm_m(v1_v0, vpxor_ymm_m(a, a_sw), 0x0f);' \
  flat/mod.rs x86_64::avx512_mul

control pair_tau_lane flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_256_twin(' \
  'let tau = [tau_flat, 0u128];' \
  'let tau = [0u128, tau_flat];' \
  flat/mod.rs x86_64::avx512_mul

control pair_v0_drop flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_256_twin(' \
  'vpxor_ymm_m(v0_v0, v1tau_vsum)' \
  'v1tau_vsum' \
  flat/mod.rs x86_64::avx512_mul

control zpair_b_swap flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_packed_256_twin(' \
  'let b_sw = vpermq_zmm_m(b, 0x4e);' \
  'let b_sw = vpermq_zmm_m(b, 0xee);' \
  flat/mod.rs x86_64::avx512_mul

control zpair_src flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_packed_256_twin(' \
  'vpblendmd_zmm_m(0xf0f0, v1_v0, vpxor_zmm_m(a, a_sw));' \
  'vpblendmd_zmm_m(0xf0f0, vpxor_zmm_m(a, a_sw), v1_v0);' \
  flat/mod.rs x86_64::avx512_mul

control zpair_mask flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_packed_256_twin(' \
  'vpblendmd_zmm_m(0xf0f0, tau, vpxor_zmm_m(b, b_sw));' \
  'vpblendmd_zmm_m(0xf000, tau, vpxor_zmm_m(b, b_sw));' \
  flat/mod.rs x86_64::avx512_mul

control zpair_tau_lane flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_packed_256_twin(' \
  'let tau = [tau_flat, 0u128, tau_flat, 0u128];' \
  'let tau = [tau_flat, 0u128, 0u128, 0u128];' \
  flat/mod.rs x86_64::avx512_mul

control gfni_operand8 flat/x86_64/avx512_mul.rs 'pub open spec fn mul_8_twin(' \
  'let prod = gf2p8mulb_m(movd_xmm_m(a as u32), movd_xmm_m(b as u32));' \
  'let prod = gf2p8mulb_m(movd_xmm_m(a as u32), movd_xmm_m(a as u32));' \
  flat/mod.rs x86_64::avx512_mul

control gfni_byte8 flat/x86_64/avx512_mul.rs 'pub open spec fn mul_8_twin(' \
  'movd_r32_m(prod) as u8' \
  '(movd_r32_m(prod) >> 8) as u8' \
  flat/mod.rs x86_64::avx512_mul

control gfni_packed8 flat/x86_64/avx512_mul.rs 'pub open spec fn mul_flat_packed_8_twin(' \
  'gf2p8mulb_m(a, b)' \
  'gf2p8mulb_m(a, a)' \
  flat/mod.rs x86_64::avx512_mul

control zmm_splat_lane flat/x86_64/avx512_promote.rs 'pub open spec fn x4(' \
  '[v, v, v, v]' \
  '[v, v, v, 0]' \
  flat/mod.rs x86_64::avx512_promote

control zmm_phase1 flat/x86_64/avx512_promote.rs 'pub open spec fn phase1x4_m(' \
  'vpunpckhbw_zmm_m(r[lo], r[lo + 1])' \
  'vpunpcklbw_zmm_m(r[lo], r[lo + 1])' \
  flat/mod.rs x86_64::avx512_promote

control zmm_phase2 flat/x86_64/avx512_promote.rs 'pub open spec fn phase2x4_m(' \
  'vpunpcklwd_zmm_m(a[lo], a[lo + 2])' \
  'vpunpcklwd_zmm_m(a[lo], a[lo + 1])' \
  flat/mod.rs x86_64::avx512_promote

control zmm_phase4 flat/x86_64/avx512_promote.rs 'pub open spec fn phase4x4_m(' \
  'vpunpckldq_zmm_m(b[lo], b[lo + 4])' \
  'vpunpckldq_zmm_m(b[lo + 4], b[lo])' \
  flat/mod.rs x86_64::avx512_promote

control zmm_phase8 flat/x86_64/avx512_promote.rs 'pub open spec fn phase8x4_m(' \
  'vpunpckhqdq_zmm_m(c[lo], c[lo + 8])' \
  'vpunpcklqdq_zmm_m(c[lo], c[lo + 8])' \
  flat/mod.rs x86_64::avx512_promote

control zmm_nib_mask flat/x86_64/avx512_promote.rs 'pub open spec fn lo_nib_x4(' \
  'x4(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0fu128)' \
  'x4(0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f07u128)' \
  flat/mod.rs x86_64::avx512_promote

control zmm_nib_shift flat/x86_64/avx512_promote.rs 'pub open spec fn hi_nib_x4(' \
  'vpsrlw_zmm_m(v, 4)' \
  'vpsrlw_zmm_m(v, 3)' \
  flat/mod.rs x86_64::avx512_promote

control zmm_store_group flat/x86_64/avx512_promote.rs 'pub open spec fn store_index(' \
  '4 * per * (i / per)' \
  '2 * per * (i / per)' \
  flat/mod.rs x86_64::avx512_promote

control zmm_store_lane flat/x86_64/avx512_promote.rs 'pub open spec fn store_index(' \
  '+ per * l' \
  '+ l' \
  flat/mod.rs x86_64::avx512_promote

control zmm_tbl_plane flat/x86_64/avx512_promote.rs 'pub open spec fn planes_8_x4(' \
  'pair_x4(tbl[0][j], tbl[1][j], vals)' \
  'pair_x4(tbl[1][j], tbl[0][j], vals)' \
  flat/mod.rs x86_64::avx512_promote

control zmm_split16 flat/x86_64/avx512_promote.rs 'pub open spec fn split_16_x4(' \
  'x4(by_byte_16())' \
  'x4(by_byte_32())' \
  flat/mod.rs x86_64::avx512_promote

control zmm_hi_bytes flat/x86_64/avx512_promote.rs 'pub open spec fn hi_bytes_16_x4(' \
  'vpunpckhqdq_zmm_m(split_16_x4(raw[0]), split_16_x4(raw[1]))' \
  'vpunpcklqdq_zmm_m(split_16_x4(raw[0]), split_16_x4(raw[1]))' \
  flat/mod.rs x86_64::avx512_promote

control zmm_planes16 flat/x86_64/avx512_promote.rs 'pub open spec fn planes_16_x4(' \
  'pair_x4(tbl[2][j], tbl[3][j], hi)' \
  'pair_x4(tbl[2][j], tbl[3][j], lo)' \
  flat/mod.rs x86_64::avx512_promote

control zmm_plane32 flat/x86_64/avx512_promote.rs 'pub open spec fn byte_plane_32_x4(' \
  'let a23 = vpunpckhdq_zmm_m(split_32_x4(raw[0]), split_32_x4(raw[1]));' \
  'let a23 = vpunpckldq_zmm_m(split_32_x4(raw[0]), split_32_x4(raw[1]));' \
  flat/mod.rs x86_64::avx512_promote

control zmm_pair32 flat/x86_64/avx512_promote.rs 'pub open spec fn pair_32_x4(' \
  'pair_x4(tbl[2 * k][j], tbl[2 * k + 1][j], byte_plane_32_x4(raw, k))' \
  'pair_x4(tbl[2 * k + 1][j], tbl[2 * k][j], byte_plane_32_x4(raw, k))' \
  flat/mod.rs x86_64::avx512_promote

control zmm_low64 flat/x86_64/avx512_promote.rs 'pub open spec fn low_64_x4(' \
  'vpunpcklwd_zmm_m(split_64_x4(raw[k]), split_64_x4(raw[k + 1]))' \
  'vpunpckhwd_zmm_m(split_64_x4(raw[k]), split_64_x4(raw[k + 1]))' \
  flat/mod.rs x86_64::avx512_promote

control zmm_plane64 flat/x86_64/avx512_promote.rs 'pub open spec fn byte_plane_64_x4(' \
  'let cd45 = vpunpckldq_zmm_m(high_64_x4(raw, 4), high_64_x4(raw, 6));' \
  'let cd45 = vpunpckldq_zmm_m(high_64_x4(raw, 4), low_64_x4(raw, 6));' \
  flat/mod.rs x86_64::avx512_promote

control zmm_tree64 flat/x86_64/avx512_promote.rs 'pub open spec fn planes_64_x4(' \
  'vpxor_zmm_m(pair_64_x4(tbl, raw, 6, j), pair_64_x4(tbl, raw, 7, j)),' \
  'vpxor_zmm_m(pair_64_x4(tbl, raw, 6, j), pair_64_x4(tbl, raw, 6, j)),' \
  flat/mod.rs x86_64::avx512_promote

control pclmul_window flat/x86_64/sse_t.rs 'pub open spec fn pclmul_dest_bit(' \
  'pclmul_tmp(t1, t2, i, i - 63, 64)' \
  'pclmul_tmp(t1, t2, i, i - 62, 64)' \
  flat/mod.rs x86_64::mul

control pclmul_sel4 flat/x86_64/sse_t.rs 'pub open spec fn pclmulqdq_m(' \
  'if imm & 0x10 == 0 { lo64(b) }' \
  'if imm & 0x01 == 0 { lo64(b) }' \
  flat/mod.rs x86_64::mul

control psrldq_bytes flat/x86_64/sse_t.rs 'pub open spec fn psrldq_m(' \
  'a >> ((8 * count) as u128)' \
  'a >> ((4 * count) as u128)' \
  flat/mod.rs x86_64::mul

control unpcklqdq_lane flat/x86_64/sse_t.rs 'pub open spec fn punpcklqdq_m(' \
  'qwords(lo64(a), lo64(b))' \
  'qwords(lo64(a), hi64(b))' \
  flat/mod.rs x86_64::packed

control psrlq_lane flat/x86_64/sse_t.rs 'pub open spec fn psrlq_m(' \
  'qwords(lo64(a) >> (count as u64), hi64(a) >> (count as u64))' \
  'qwords(hi64(a) >> (count as u64), lo64(a) >> (count as u64))' \
  flat/mod.rs x86_64::mul

control psrld_lane flat/x86_64/sse_t.rs 'pub open spec fn psrld_m(' \
  'dword(a, 1) >> (count as u32),' \
  'dword(a, 2) >> (count as u32),' \
  flat/mod.rs x86_64::views

control pslld_dir flat/x86_64/sse_t.rs 'pub open spec fn pslld_m(' \
  'dword(a, 3) << (count as u32),' \
  'dword(a, 3) >> (count as u32),' \
  flat/mod.rs x86_64::views

control shufps_src flat/x86_64/sse_t.rs 'pub open spec fn shufps_m(' \
  'dword(b, ((imm >> 4) & 3) as int),' \
  'dword(a, ((imm >> 4) & 3) as int),' \
  flat/mod.rs x86_64::views

control pshufd_field flat/x86_64/sse_t.rs 'pub open spec fn pshufd_m(' \
  'dword(a, ((imm >> 4) & 3) as int),' \
  'dword(a, ((imm >> 2) & 3) as int),' \
  flat/mod.rs x86_64::views

control pand_op flat/x86_64/sse_t.rs 'pub open spec fn pand_m(' \
  'a & b' \
  'a | b' \
  flat/mod.rs x86_64::packed

control psrlw_lane flat/x86_64/sse_t.rs 'pub open spec fn psrlw_m(' \
  'word(a, 1) >> (count as u16),' \
  'word(a, 2) >> (count as u16),' \
  flat/mod.rs x86_64::views

control psllw_dir flat/x86_64/sse_t.rs 'pub open spec fn psllw_m(' \
  'word(a, 7) << (count as u16),' \
  'word(a, 7) >> (count as u16),' \
  flat/mod.rs x86_64::views

control pblendw_bit flat/x86_64/sse_t.rs 'pub open spec fn pblendw_m(' \
  'if imm & 0x04 == 0 { word(a, 2) } else { word(b, 2) },' \
  'if imm & 0x04 == 0 { word(b, 2) } else { word(a, 2) },' \
  flat/mod.rs x86_64::packed

control packusdw_lane flat/x86_64/sse_t.rs 'pub open spec fn packusdw_m(' \
  'sat_u16(dword(b, 0)),' \
  'sat_u16(dword(b, 1)),' \
  flat/mod.rs x86_64::packed

control word_view flat/x86_64/sse_t.rs 'pub open spec fn word(' \
  '(a >> 80) as u16' \
  '(a >> 88) as u16' \
  flat/mod.rs x86_64::packed

control movq_exec flat/x86_64/sse_t.rs 'pub open spec fn movq_r64_m(' \
  'lo64(a)' \
  'hi64(a)' \
  flat/mod.rs x86_64::sse_exec

control movd_exec flat/x86_64/sse_t.rs 'pub open spec fn movd_r32_m(' \
  'dword(a, 0)' \
  'dword(a, 1)' \
  flat/mod.rs x86_64::sse_exec

control sat_u16_sign flat/x86_64/sse_t.rs 'pub open spec fn sat_u16(' \
  'if d >= 0x8000_0000 {' \
  'if d > 0x8000_0000 {' \
  flat/mod.rs x86_64::sse_exec

control pshufb_zero flat/x86_64/sse_t.rs 'pub open spec fn pshufb_lane(' \
  'if sel & 0x80 != 0 {' \
  'if sel & 0x40 != 0 {' \
  flat/mod.rs x86_64::packed

control pshufb_index flat/x86_64/sse_t.rs 'pub open spec fn pshufb_lane(' \
  'byte(a, (sel & 0x0f) as int)' \
  'byte(a, (sel & 0x07) as int)' \
  flat/mod.rs x86_64::packed

control pshufb_lane flat/x86_64/sse_t.rs 'pub open spec fn pshufb_m(' \
  'pshufb_lane(a, byte(b, 9)),' \
  'pshufb_lane(a, byte(b, 8)),' \
  flat/mod.rs x86_64::views

control gf2p8mulb_shift flat/x86_64/sse_t.rs 'pub open spec fn gf2p8_tword(' \
  'let t = if y & 0x08 != 0 { t ^ (s << 3) } else { t };' \
  'let t = if y & 0x08 != 0 { t ^ (s << 2) } else { t };' \
  flat/mod.rs x86_64::avx512_mul

control gf2p8mulb_select flat/x86_64/sse_t.rs 'pub open spec fn gf2p8_tword(' \
  'if y & 0x80 != 0 { t ^ (s << 7) } else { t }' \
  'if y & 0x40 != 0 { t ^ (s << 7) } else { t }' \
  flat/mod.rs x86_64::avx512_mul

control gf2p8mulb_poly flat/x86_64/sse_t.rs 'pub open spec fn gf2p8_reduce(' \
  'let t = if t & 0x1000 != 0 { t ^ (0x11bu16 << 4) } else { t };' \
  'let t = if t & 0x1000 != 0 { t ^ (0x11du16 << 4) } else { t };' \
  flat/mod.rs x86_64::avx512_mul

control gf2p8mulb_fold_bit flat/x86_64/sse_t.rs 'pub open spec fn gf2p8_reduce(' \
  'if t & 0x0100 != 0 { t ^ 0x11bu16 } else { t }' \
  'if t & 0x0200 != 0 { t ^ 0x11bu16 } else { t }' \
  flat/mod.rs x86_64::avx512_mul

control gf2p8mulb_lane flat/x86_64/sse_t.rs 'pub open spec fn gf2p8mulb_m(' \
  'gf2p8mul_byte(byte(a, 9), byte(b, 9)),' \
  'gf2p8mul_byte(byte(a, 9), byte(b, 8)),' \
  flat/mod.rs x86_64::views

control packuswb_lane flat/x86_64/sse_t.rs 'pub open spec fn packuswb_m(' \
  'sat_u8(word(b, 0)),' \
  'sat_u8(word(b, 1)),' \
  flat/mod.rs x86_64::packed

control byte_view flat/x86_64/sse_t.rs 'pub open spec fn byte(' \
  '(a >> 88) as u8' \
  '(a >> 80) as u8' \
  flat/mod.rs x86_64::views

control sat_u8_sign flat/x86_64/sse_t.rs 'pub open spec fn sat_u8(' \
  'if w >= 0x8000 {' \
  'if w > 0x8000 {' \
  flat/mod.rs x86_64::sse_exec

control unpcklbw_lane flat/x86_64/sse_t.rs 'pub open spec fn punpcklbw_m(' \
  'byte(b, 3),' \
  'byte(b, 2),' \
  flat/mod.rs x86_64::views

control unpckhbw_lane flat/x86_64/sse_t.rs 'pub open spec fn punpckhbw_m(' \
  'byte(a, 12),' \
  'byte(a, 4),' \
  flat/mod.rs x86_64::views

control unpcklwd_lane flat/x86_64/sse_t.rs 'pub open spec fn punpcklwd_m(' \
  'word(b, 1),' \
  'word(a, 1),' \
  flat/mod.rs x86_64::views

control unpckhwd_lane flat/x86_64/sse_t.rs 'pub open spec fn punpckhwd_m(' \
  'word(b, 6),' \
  'word(b, 5),' \
  flat/mod.rs x86_64::views

control unpckldq_lane flat/x86_64/sse_t.rs 'pub open spec fn punpckldq_m(' \
  'dwords(dword(a, 0), dword(b, 0), dword(a, 1), dword(b, 1))' \
  'dwords(dword(a, 0), dword(a, 1), dword(b, 0), dword(b, 1))' \
  flat/mod.rs x86_64::views

control unpckhdq_lane flat/x86_64/sse_t.rs 'pub open spec fn punpckhdq_m(' \
  'dwords(dword(a, 2), dword(b, 2), dword(a, 3), dword(b, 3))' \
  'dwords(dword(b, 2), dword(a, 2), dword(b, 3), dword(a, 3))' \
  flat/mod.rs x86_64::views

control unpckhqdq_lane flat/x86_64/sse_t.rs 'pub open spec fn punpckhqdq_m(' \
  'qwords(hi64(a), hi64(b))' \
  'qwords(hi64(a), lo64(b))' \
  flat/mod.rs x86_64::views

control vpclmul_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpclmulqdq_zmm_m(' \
  'pclmulqdq_m(a[3], b[3], imm),' \
  'pclmulqdq_m(a[3], b[2], imm),' \
  flat/mod.rs x86_64::avx512_mul

control vpxor_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpxor_zmm_m(' \
  'pxor_m(a[1], b[1])' \
  'pxor_m(a[1], b[0])' \
  flat/mod.rs x86_64::avx512_mul

control vpshufd_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpshufd_zmm_m(' \
  'pshufd_m(a[2], imm)' \
  'pshufd_m(a[1], imm)' \
  flat/mod.rs x86_64::avx512_mul

control vpclmul_ymm flat/x86_64/avx512_t.rs 'pub open spec fn vpclmulqdq_ymm_m(' \
  'pclmulqdq_m(a[1], b[1], imm)]' \
  'pclmulqdq_m(a[1], b[0], imm)]' \
  flat/mod.rs x86_64::avx512_mul

control vpxor_ymm flat/x86_64/avx512_t.rs 'pub open spec fn vpxor_ymm_m(' \
  'pxor_m(a[1], b[1])]' \
  'pxor_m(a[1], b[0])]' \
  flat/mod.rs x86_64::avx512_mul

control vpshufd_ymm flat/x86_64/avx512_t.rs 'pub open spec fn vpshufd_ymm_m(' \
  'pshufd_m(a[1], imm)]' \
  'pshufd_m(a[0], imm)]' \
  flat/mod.rs x86_64::avx512_mul

control vpermq_qword flat/x86_64/avx512_t.rs 'pub open spec fn qword_ymm(' \
  'lo64(a[1])' \
  'lo64(a[0])' \
  flat/mod.rs x86_64::avx512_views

control vpermq_field flat/x86_64/avx512_t.rs 'pub open spec fn vpermq_ymm_m(' \
  'qword_ymm(a, ((imm >> 4) & 3) as int)' \
  'qword_ymm(a, ((imm >> 2) & 3) as int)' \
  flat/mod.rs x86_64::avx512_views

control vpermq_half flat/x86_64/avx512_t.rs 'pub open spec fn vpermq_zmm_m(' \
  'let hi = vpermq_ymm_m([a[2], a[3]], imm);' \
  'let hi = vpermq_ymm_m([a[0], a[1]], imm);' \
  flat/mod.rs x86_64::avx512_views

control blendd_source flat/x86_64/avx512_t.rs 'pub open spec fn blendd_lane(' \
  'if sel & 0x1 == 0 { dword(a, 0) } else { dword(b, 0) },' \
  'if sel & 0x1 == 0 { dword(b, 0) } else { dword(a, 0) },' \
  flat/mod.rs x86_64::avx512_views

control vpblendd_shift flat/x86_64/avx512_t.rs 'pub open spec fn vpblendd_ymm_m(' \
  'blendd_lane(a[1], b[1], imm >> 4)]' \
  'blendd_lane(a[1], b[1], imm)]' \
  flat/mod.rs x86_64::avx512_views

control vpblendmd_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpblendmd_zmm_m(' \
  'blendd_lane(a[3], b[3], (k >> 12) as u8),' \
  'blendd_lane(a[3], b[3], (k >> 8) as u8),' \
  flat/mod.rs x86_64::avx512_views

control vpand_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpand_zmm_m(' \
  'pand_m(a[3], b[3])]' \
  'pand_m(a[2], b[3])]' \
  flat/mod.rs x86_64::avx512_promote

control vpsrlw_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpsrlw_zmm_m(' \
  'psrlw_m(a[3], count)]' \
  'psrlw_m(a[2], count)]' \
  flat/mod.rs x86_64::avx512_promote

control vpshufb_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpshufb_zmm_m(' \
  'pshufb_m(a[1], b[1])' \
  'pshufb_m(a[1], b[0])' \
  flat/mod.rs x86_64::avx512_promote

control vpunpcklbw_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpcklbw_zmm_m(' \
  'punpcklbw_m(a[2], b[2]),' \
  'punpcklbw_m(a[2], b[3]),' \
  flat/mod.rs x86_64::avx512_promote

control vpunpckhbw_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpckhbw_zmm_m(' \
  'punpckhbw_m(a[0], b[0]),' \
  'punpckhbw_m(a[1], b[0]),' \
  flat/mod.rs x86_64::avx512_promote

control vpunpcklwd_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpcklwd_zmm_m(' \
  'punpcklwd_m(a[1], b[1]),' \
  'punpcklwd_m(a[1], b[2]),' \
  flat/mod.rs x86_64::avx512_promote

control vpunpckhwd_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpckhwd_zmm_m(' \
  'punpckhwd_m(a[3], b[3]),' \
  'punpckhwd_m(a[0], b[3]),' \
  flat/mod.rs x86_64::avx512_promote

control vpunpckldq_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpckldq_zmm_m(' \
  'punpckldq_m(a[2], b[2]),' \
  'punpckldq_m(a[1], b[2]),' \
  flat/mod.rs x86_64::avx512_promote

control vpunpckhdq_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpckhdq_zmm_m(' \
  'punpckhdq_m(a[0], b[0]),' \
  'punpckhdq_m(a[0], b[1]),' \
  flat/mod.rs x86_64::avx512_promote

control vpunpcklqdq_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpcklqdq_zmm_m(' \
  'punpcklqdq_m(a[1], b[1]),' \
  'punpcklqdq_m(a[0], b[1]),' \
  flat/mod.rs x86_64::avx512_promote

control vpunpckhqdq_lane flat/x86_64/avx512_t.rs 'pub open spec fn vpunpckhqdq_zmm_m(' \
  'punpckhqdq_m(a[3], b[3]),' \
  'punpckhqdq_m(a[3], b[2]),' \
  flat/mod.rs x86_64::avx512_promote

if [ "$FAIL" -ne 0 ]; then
  exit 1
fi

echo "negative controls: $CONTROLS mutants, all red"
