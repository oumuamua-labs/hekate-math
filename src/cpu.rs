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

//! Start-up check that the CPU and OS run every target feature of
//! the build. The kernels' features alone are too few: `-C target-cpu`
//! makes LLVM emit that CPU's instructions in the crate's own loops.

/// Reports whether the CPU and OS run the instructions of every target
/// feature the build enables, of those stable in Rust 1.99. Checks x86_64
/// outside SGX and aarch64 on Linux and Android; elsewhere reports `true`.
#[must_use]
pub fn cpu_supported() -> bool {
    #[cfg(all(target_arch = "x86_64", not(target_env = "sgx")))]
    {
        cpuid::Features::read().covers(cpuid::BUILD)
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    ))]
    {
        hwcap::Features::read().covers(hwcap::BUILD)
    }

    #[cfg(not(any(
        all(target_arch = "x86_64", not(target_env = "sgx")),
        all(
            target_arch = "aarch64",
            any(target_os = "linux", target_os = "android")
        )
    )))]
    {
        true
    }
}

#[cfg(all(target_arch = "x86_64", not(target_env = "sgx")))]
mod cpuid {
    use core::arch::x86_64::{__cpuid_count, _xgetbv, CpuidResult};

    macro_rules! features {
        ($($name:tt: $leaf:ident[$bit:literal], $state:ident;)*) => {
            pub(super) const BUILD: Features = {
                let mut need = Features::NONE;

                $(
                    if cfg!(target_feature = $name) {
                        need.$leaf |= 1 << $bit;
                        need.xcr0 |= $state;
                    }
                )*

                need
            };

            #[cfg(all(test, feature = "std"))]
            const ROWS: &[(&str, Features, fn() -> bool)] = &[
                $((
                    $name,
                    Features {
                        $leaf: 1 << $bit,
                        xcr0: $state,
                        ..Features::NONE
                    },
                    || std::is_x86_feature_detected!($name),
                ),)*
            ];
        };
    }

    const OSXSAVE: u32 = 1 << 27;
    const KEY_LOCKER: u32 = 1 << 23;

    const XMM: u64 = 0;
    const YMM: u64 = 0x06;
    const ZMM: u64 = 0xe6;

    // Rows follow std_detect of Rust 1.99: a feature needs its CPUID
    // bit and its XCR0 state. Bits: Intel SDM vol. 2A, CPUID, leaves
    // 01H, 07H, 0DH.1, 19H and 80000001H; XCR0: vol. 1, section 13.3.
    features! {
        "sse3":               leaf01_ecx[0],    XMM;
        "pclmulqdq":          leaf01_ecx[1],    XMM;
        "ssse3":              leaf01_ecx[9],    XMM;
        "fma":                leaf01_ecx[12],   YMM;
        "cmpxchg16b":         leaf01_ecx[13],   XMM;
        "sse4.1":             leaf01_ecx[19],   XMM;
        "sse4.2":             leaf01_ecx[20],   XMM;
        "movbe":              leaf01_ecx[22],   XMM;
        "popcnt":             leaf01_ecx[23],   XMM;
        "aes":                leaf01_ecx[25],   XMM;
        "xsave":              leaf01_ecx[26],   YMM;
        "avx":                leaf01_ecx[28],   YMM;
        "f16c":               leaf01_ecx[29],   XMM;
        "rdrand":             leaf01_ecx[30],   XMM;
        // Skylake Pentium and Celeron report BMI1 and BMI2 and fault
        // on both (erratum SKL052, as std_detect's os/x86.rs cites).
        // They have no AVX: requiring YMM state rules them out.
        "bmi1":               leaf07_ebx[3],    YMM;
        "avx2":               leaf07_ebx[5],    YMM;
        "bmi2":               leaf07_ebx[8],    YMM;
        "avx512f":            leaf07_ebx[16],   ZMM;
        "avx512dq":           leaf07_ebx[17],   ZMM;
        "rdseed":             leaf07_ebx[18],   XMM;
        "adx":                leaf07_ebx[19],   XMM;
        "avx512ifma":         leaf07_ebx[21],   ZMM;
        "avx512cd":           leaf07_ebx[28],   ZMM;
        "sha":                leaf07_ebx[29],   XMM;
        "avx512bw":           leaf07_ebx[30],   ZMM;
        "avx512vl":           leaf07_ebx[31],   ZMM;
        "avx512vbmi":         leaf07_ecx[1],    ZMM;
        "avx512vbmi2":        leaf07_ecx[6],    ZMM;
        "gfni":               leaf07_ecx[8],    XMM;
        "vaes":               leaf07_ecx[9],    XMM;
        "vpclmulqdq":         leaf07_ecx[10],   XMM;
        "avx512vnni":         leaf07_ecx[11],   ZMM;
        "avx512bitalg":       leaf07_ecx[12],   ZMM;
        "avx512vpopcntdq":    leaf07_ecx[14],   ZMM;
        "avx512vp2intersect": leaf07_edx[8],    ZMM;
        "avx512fp16":         leaf07_edx[23],   ZMM;
        "sha512":             leaf07_1_eax[0],  YMM;
        "sm3":                leaf07_1_eax[1],  YMM;
        "sm4":                leaf07_1_eax[2],  YMM;
        "avxvnni":            leaf07_1_eax[4],  YMM;
        "avx512bf16":         leaf07_1_eax[5],  ZMM;
        "avxifma":            leaf07_1_eax[23], YMM;
        "avxvnniint8":        leaf07_1_edx[4],  YMM;
        "avxneconvert":       leaf07_1_edx[5],  YMM;
        "avxvnniint16":       leaf07_1_edx[10], YMM;
        "xsaveopt":           leaf0d_1_eax[0],  YMM;
        "xsavec":             leaf0d_1_eax[1],  YMM;
        "xsaves":             leaf0d_1_eax[3],  YMM;
        "kl":                 leaf19_ebx[0],    XMM;
        "widekl":             leaf19_ebx[2],    XMM;
        "lzcnt":              ext01_ecx[5],     XMM;
        // std_detect reads these two on AMD and Hygon only.
        // Intel reserves both bits.
        "sse4a":              ext01_ecx[6],     XMM;
        "tbm":                ext01_ecx[21],    XMM;
    }

    #[derive(Clone, Copy)]
    pub(super) struct Features {
        leaf01_ecx: u32,
        leaf07_ebx: u32,
        leaf07_ecx: u32,
        leaf07_edx: u32,
        leaf07_1_eax: u32,
        leaf07_1_edx: u32,
        leaf0d_1_eax: u32,
        leaf19_ebx: u32,
        ext01_ecx: u32,
        xcr0: u64,
    }

    impl Features {
        const NONE: Self = Self {
            leaf01_ecx: 0,
            leaf07_ebx: 0,
            leaf07_ecx: 0,
            leaf07_edx: 0,
            leaf07_1_eax: 0,
            leaf07_1_edx: 0,
            leaf0d_1_eax: 0,
            leaf19_ebx: 0,
            ext01_ecx: 0,
            xcr0: 0,
        };

        pub(super) fn read() -> Self {
            let max = cpuid(0, 0).eax;
            let ext_max = cpuid(0x8000_0000, 0).eax;

            let leaf01 = cpuid(1, 0);
            let leaf07 = leaf_or_zero(max >= 7, 7, 0);
            let leaf07_1 = leaf_or_zero(leaf07.eax >= 1, 7, 1);
            let leaf0d_1 = leaf_or_zero(max >= 0xd, 0xd, 1);
            let leaf19 = leaf_or_zero(max >= 0x19 && leaf07.ecx & KEY_LOCKER != 0, 0x19, 0);
            let ext01 = leaf_or_zero(ext_max >= 0x8000_0001, 0x8000_0001, 0);

            let xcr0 = if leaf01.ecx & OSXSAVE != 0 {
                // SAFETY:
                // CPUID.01H:ECX.OSXSAVE reports CR4.OSXSAVE,
                // the bit that makes XGETBV executable.
                unsafe { _xgetbv(0) }
            } else {
                0
            };

            Self {
                leaf01_ecx: leaf01.ecx,
                leaf07_ebx: leaf07.ebx,
                leaf07_ecx: leaf07.ecx,
                leaf07_edx: leaf07.edx,
                leaf07_1_eax: leaf07_1.eax,
                leaf07_1_edx: leaf07_1.edx,
                leaf0d_1_eax: leaf0d_1.eax,
                leaf19_ebx: leaf19.ebx,
                ext01_ecx: ext01.ecx,
                xcr0: usable_state(xcr0, cfg!(target_vendor = "apple")),
            }
        }

        pub(super) const fn covers(self, need: Self) -> bool {
            self.leaf01_ecx & need.leaf01_ecx == need.leaf01_ecx
                && self.leaf07_ebx & need.leaf07_ebx == need.leaf07_ebx
                && self.leaf07_ecx & need.leaf07_ecx == need.leaf07_ecx
                && self.leaf07_edx & need.leaf07_edx == need.leaf07_edx
                && self.leaf07_1_eax & need.leaf07_1_eax == need.leaf07_1_eax
                && self.leaf07_1_edx & need.leaf07_1_edx == need.leaf07_1_edx
                && self.leaf0d_1_eax & need.leaf0d_1_eax == need.leaf0d_1_eax
                && self.leaf19_ebx & need.leaf19_ebx == need.leaf19_ebx
                && self.ext01_ecx & need.ext01_ecx == need.ext01_ecx
                && self.xcr0 & need.xcr0 == need.xcr0
        }
    }

    // An Intel CPU answers a leaf above its maximum with the data
    // of its highest basic leaf (SDM vol. 2A, CPUID).
    fn leaf_or_zero(valid: bool, leaf: u32, sub: u32) -> CpuidResult {
        if valid {
            cpuid(leaf, sub)
        } else {
            CpuidResult {
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 0,
            }
        }
    }

    // `__cpuid_count` is an unsafe fn before Rust 1.94.
    #[allow(unused_unsafe)]
    fn cpuid(leaf: u32, sub: u32) -> CpuidResult {
        // SAFETY:
        // CPUID is in the x86_64 baseline, and this
        // module is compiled out for SGX enclaves.
        unsafe { __cpuid_count(leaf, sub) }
    }

    // XNU enables the AVX-512 state of a thread at its first
    // AVX-512 instruction (osfmk/i386/fpu.c); XCR0 omits it until
    // then. LLVM's host detection assumes the state on Darwin for
    // that reason (llvm/lib/TargetParser/Host.cpp). Darwin 19.6 to
    // 21.2 can corrupt K0 to K7 on signal return (golang/go#49233).
    const fn usable_state(xcr0: u64, zmm_on_first_use: bool) -> u64 {
        if zmm_on_first_use && xcr0 & YMM == YMM {
            xcr0 | ZMM
        } else {
            xcr0
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[cfg(feature = "std")]
        const BASELINE: [&str; 4] = ["fxsr", "sse", "sse2", "x87"];

        #[cfg(feature = "std")]
        const TOOLCHAIN: [&str; 1] = ["crt-static"];

        #[test]
        #[cfg(feature = "std")]
        fn rows_match_std() {
            let have = Features::read();
            // std_detect reads XCR0 as it is: on macOS it reports no
            // AVX-512 before the thread's first AVX-512 instruction.
            let wrong: Vec<&str> = ROWS
                .iter()
                .filter(|(_, need, _)| !cfg!(target_vendor = "apple") || need.xcr0 != ZMM)
                .filter(|(_, need, detected)| have.covers(*need) != detected())
                .map(|(name, ..)| *name)
                .collect();

            assert!(wrong.is_empty(), "{wrong:?}");
        }

        #[test]
        #[cfg(feature = "std")]
        fn rows_cover_build() {
            let unchecked: Vec<&str> = env!("HEKATE_MATH_TARGET_FEATURES")
                .split(',')
                .filter(|enabled| !BASELINE.contains(enabled) && !TOOLCHAIN.contains(enabled))
                .filter(|enabled| !ROWS.iter().any(|(name, ..)| name == enabled))
                .collect();

            assert!(unchecked.is_empty(), "{unchecked:?}");
        }

        #[test]
        #[cfg(feature = "std")]
        fn covers_needs_every_bit() {
            let all = Features {
                leaf01_ecx: u32::MAX,
                leaf07_ebx: u32::MAX,
                leaf07_ecx: u32::MAX,
                leaf07_edx: u32::MAX,
                leaf07_1_eax: u32::MAX,
                leaf07_1_edx: u32::MAX,
                leaf0d_1_eax: u32::MAX,
                leaf19_ebx: u32::MAX,
                ext01_ecx: u32::MAX,
                xcr0: u64::MAX,
            };
            let state_only = Features {
                xcr0: u64::MAX,
                ..Features::NONE
            };
            let no_state = Features { xcr0: XMM, ..all };
            let ymm_only = Features { xcr0: YMM, ..all };

            for (name, need, _) in ROWS {
                assert!(all.covers(*need), "{name}");
                assert!(!state_only.covers(*need), "{name}");
                assert_eq!(no_state.covers(*need), need.xcr0 == XMM, "{name}");
                assert_eq!(ymm_only.covers(*need), need.xcr0 != ZMM, "{name}");
            }
        }

        #[test]
        fn zmm_state_on_first_use() {
            assert_eq!(usable_state(0x07, true), 0xe7);
            assert_eq!(usable_state(0x07, false), 0x07);
            assert_eq!(usable_state(0x03, true), 0x03);
        }

        #[test]
        #[cfg(pclmul)]
        fn build_needs_pclmul() {
            let ecx = (1 << 1) | (1 << 19);

            assert_eq!(BUILD.leaf01_ecx & ecx, ecx);
        }

        #[test]
        #[cfg(avx512)]
        fn build_needs_avx512() {
            let ebx = (1 << 16) | (1 << 30) | (1 << 31);
            let ecx = (1 << 8) | (1 << 10);

            assert_eq!(BUILD.leaf07_ebx & ebx, ebx);
            assert_eq!(BUILD.leaf07_ecx & ecx, ecx);
            assert_eq!(BUILD.xcr0, ZMM);
        }
    }
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
mod hwcap {
    use core::ffi::c_ulong;

    macro_rules! features {
        ($($name:tt: $bits:expr;)*) => {
            pub(super) const BUILD: Features = {
                let mut need = 0;

                $(
                    if cfg!(target_feature = $name) {
                        need |= $bits;
                    }
                )*

                Features(need)
            };

            #[cfg(all(test, feature = "std"))]
            const ROWS: &[(&str, Features, fn() -> bool)] = &[
                $((
                    $name,
                    Features($bits),
                    || std::arch::is_aarch64_feature_detected!($name),
                ),)*
            ];
        };
    }

    // Linux include/uapi/linux/auxvec.h and
    // arch/arm64/include/uapi/asm/hwcap.h.
    const AT_HWCAP: c_ulong = 16;
    const AT_HWCAP2: c_ulong = 26;

    const FP: u64 = hwcap_bit(0);
    const ASIMD: u64 = hwcap_bit(1);
    const AES: u64 = hwcap_bit(3);
    const PMULL: u64 = hwcap_bit(4);
    const SHA1: u64 = hwcap_bit(5);
    const SHA2: u64 = hwcap_bit(6);
    const CRC32: u64 = hwcap_bit(7);
    const ATOMICS: u64 = hwcap_bit(8);
    const FPHP: u64 = hwcap_bit(9);
    const ASIMDHP: u64 = hwcap_bit(10);
    const ASIMDRDM: u64 = hwcap_bit(12);
    const JSCVT: u64 = hwcap_bit(13);
    const FCMA: u64 = hwcap_bit(14);
    const LRCPC: u64 = hwcap_bit(15);
    const DCPOP: u64 = hwcap_bit(16);
    const SHA3: u64 = hwcap_bit(17);
    const SM3: u64 = hwcap_bit(18);
    const SM4: u64 = hwcap_bit(19);
    const ASIMDDP: u64 = hwcap_bit(20);
    const SHA512: u64 = hwcap_bit(21);
    const SVE: u64 = hwcap_bit(22);
    const ASIMDFHM: u64 = hwcap_bit(23);
    const DIT: u64 = hwcap_bit(24);
    const ILRCPC: u64 = hwcap_bit(26);
    const FLAGM: u64 = hwcap_bit(27);
    const SSBS: u64 = hwcap_bit(28);
    const SB: u64 = hwcap_bit(29);
    const PACA: u64 = hwcap_bit(30);
    const PACG: u64 = hwcap_bit(31);

    const DCPODP: u64 = hwcap2_bit(0);
    const SVE2: u64 = hwcap2_bit(1);
    const SVEAES: u64 = hwcap2_bit(2);
    const SVEPMULL: u64 = hwcap2_bit(3);
    const SVEBITPERM: u64 = hwcap2_bit(4);
    const SVESHA3: u64 = hwcap2_bit(5);
    const SVESM4: u64 = hwcap2_bit(6);
    const FRINT: u64 = hwcap2_bit(8);
    const SVEF32MM: u64 = hwcap2_bit(10);
    const SVEF64MM: u64 = hwcap2_bit(11);
    const I8MM: u64 = hwcap2_bit(13);
    const BF16: u64 = hwcap2_bit(14);
    const RNG: u64 = hwcap2_bit(16);
    const BTI: u64 = hwcap2_bit(17);
    const MTE: u64 = hwcap2_bit(18);

    features! {
        "neon":         FP | ASIMD;
        "aes":          FP | ASIMD | AES | PMULL;
        "sha2":         FP | ASIMD | SHA1 | SHA2;
        "crc":          CRC32;
        "lse":          ATOMICS;
        "fp16":         FP | FPHP | ASIMDHP;
        "rdm":          ASIMDRDM;
        "jsconv":       FP | JSCVT;
        "fcma":         FP | ASIMD | FCMA;
        "rcpc":         LRCPC;
        "dpb":          DCPOP;
        "sha3":         FP | ASIMD | SHA1 | SHA2 | SHA3 | SHA512;
        "sm4":          FP | ASIMD | SM3 | SM4;
        "dotprod":      ASIMDDP;
        "sve":          FP | ASIMD | SVE;
        "fhm":          FPHP | ASIMDFHM;
        "dit":          DIT;
        "rcpc2":        LRCPC | ILRCPC;
        "flagm":        FLAGM;
        "ssbs":         SSBS;
        "sb":           SB;
        "paca":         PACA;
        "pacg":         PACG;
        "dpb2":         DCPODP;
        "sve2":         FP | ASIMD | SVE | SVE2;
        "sve2-aes":     FP | ASIMD | AES | SVE | SVE2 | SVEAES | SVEPMULL;
        "sve2-bitperm": SVE2 | SVEBITPERM;
        "sve2-sha3":    FP | ASIMD | SHA1 | SHA2 | SHA3 | SHA512 | SVE | SVE2 | SVESHA3;
        "sve2-sm4":     FP | ASIMD | SM3 | SM4 | SVE | SVE2 | SVESM4;
        "frintts":      FRINT;
        "f32mm":        FP | ASIMD | SVE | SVEF32MM;
        "f64mm":        FP | ASIMD | SVE | SVEF64MM;
        "i8mm":         I8MM;
        "bf16":         BF16;
        "rand":         RNG;
        "bti":          BTI;
        "mte":          MTE;
    }

    #[derive(Clone, Copy)]
    pub(super) struct Features(u64);

    impl Features {
        pub(super) fn read() -> Self {
            // The rows name bits 0 to 31 of each word.
            let hwcap = getauxval(AT_HWCAP) as u32;
            let hwcap2 = getauxval(AT_HWCAP2) as u32;

            Self(u64::from(hwcap) | (u64::from(hwcap2) << 32))
        }

        pub(super) const fn covers(self, need: Self) -> bool {
            self.0 & need.0 == need.0
        }
    }

    // SAFETY:
    // getauxval(3) takes any key and touches no caller memory.
    unsafe extern "C" {
        safe fn getauxval(key: c_ulong) -> c_ulong;
    }

    const fn hwcap_bit(bit: u32) -> u64 {
        (1u32 << bit) as u64
    }

    const fn hwcap2_bit(bit: u32) -> u64 {
        ((1u32 << bit) as u64) << 32
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[cfg(feature = "std")]
        const TOOLCHAIN: [&str; 2] = ["crt-static", "outline-atomics"];

        #[cfg(feature = "std")]
        const SYSTEM: [&str; 6] = ["lor", "pan", "pmuv3", "ras", "spe", "vh"];

        #[test]
        #[cfg(feature = "std")]
        fn rows_match_std() {
            let have = Features::read();
            let wrong: Vec<&str> = ROWS
                .iter()
                .filter(|(_, need, detected)| have.covers(*need) != detected())
                .map(|(name, ..)| *name)
                .collect();

            assert!(wrong.is_empty(), "{wrong:?}");
        }

        #[test]
        #[cfg(feature = "std")]
        fn rows_cover_build() {
            let unchecked: Vec<&str> = env!("HEKATE_MATH_TARGET_FEATURES")
                .split(',')
                .filter(|enabled| !TOOLCHAIN.contains(enabled) && !SYSTEM.contains(enabled))
                .filter(|enabled| !ROWS.iter().any(|(name, ..)| name == enabled))
                .collect();

            assert!(unchecked.is_empty(), "{unchecked:?}");
        }

        #[test]
        #[cfg(feature = "std")]
        fn covers_needs_every_bit() {
            for (name, need, _) in ROWS {
                assert!(Features(u64::MAX).covers(*need), "{name}");

                for bit in (0..64).filter(|bit| (need.0 >> bit) & 1 == 1) {
                    assert!(!Features(!(1 << bit)).covers(*need), "{name} bit {bit}");
                }
            }
        }

        #[test]
        #[cfg(pmull)]
        fn build_needs_pmull() {
            assert!(BUILD.covers(Features(AES | PMULL)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_runs_build() {
        assert!(cpu_supported());
    }

    #[test]
    #[ignore = "older-cpu: needs a CPU that lacks a target feature of the build"]
    fn older_cpu_rejected() {
        assert!(!cpu_supported());
    }
}
