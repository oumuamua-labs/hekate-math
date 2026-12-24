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

//! Twins of the x86_64 kernels (`mod x86` in src/towers/,
//! src/x86_64/) over the instruction models `sse_t` and `avx512_t`.

pub mod avx512_exec;
pub mod avx512_mul;
pub mod avx512_promote;
pub mod avx512_t;
pub mod avx512_views;
pub mod mul;
pub mod packed;
pub mod promote;
pub mod sse_exec;
pub mod sse_t;
pub mod views;
