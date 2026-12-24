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

//! Twins of the flat-basis path, one unit. An architecture folder
//! transcribes its kernels over its instruction model. `lanes` and
//! `planes` hold forms of the multiplies and promotes that name no
//! instruction, each proven equal to the field model once for every
//! target. `bridge` ties machine words to that model, and `convert`
//! twins the constant-time basis maps (`map_ct_N`, `lift_ct`).

use vstd::prelude::*;

pub mod aarch64;
pub mod bridge;
pub mod convert;
pub mod lanes;
pub mod planes;
pub mod x86_64;

verus! {

fn main() {}

}
