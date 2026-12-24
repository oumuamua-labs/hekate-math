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

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const REGISTER: &str = include_str!("../TRUSTED_AXIOMS.md");

const SURFACES: [Surface; 2] = [
    Surface {
        kernels: "src/aarch64",
        rows: "verus/exec/rows_aarch64.rs",
        is_intrinsic: is_neon,
    },
    Surface {
        kernels: "src/x86_64",
        rows: "verus/exec/rows_x86_64.rs",
        is_intrinsic: is_x86,
    },
];

struct Surface {
    kernels: &'static str,
    rows: &'static str,
    is_intrinsic: fn(&str) -> bool,
}

fn is_neon(name: &str) -> bool {
    let Some((op, lane)) = name.rsplit_once('_') else {
        return false;
    };

    let bits = lane.trim_start_matches(['p', 'u', 's', 'f']);

    op.starts_with('v') && bits.len() + 1 == lane.len() && bits.parse::<u8>().is_ok()
}

fn is_x86(name: &str) -> bool {
    name.starts_with("_mm")
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap_or_else(|e| panic!("{}: {e}", dir.display())))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect()
}

fn tokens_of(file: &Path) -> TokenStream {
    fs::read_to_string(file)
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()))
        .parse()
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

fn mentions(tokens: TokenStream, is_intrinsic: fn(&str) -> bool, found: &mut BTreeSet<String>) {
    for tree in tokens {
        match tree {
            TokenTree::Group(group) => mentions(group.stream(), is_intrinsic, found),
            TokenTree::Ident(ident) if is_intrinsic(&ident.to_string()) => {
                found.insert(ident.to_string());
            }
            _ => {}
        }
    }
}

fn calls(tokens: TokenStream, is_intrinsic: fn(&str) -> bool, found: &mut BTreeSet<String>) {
    let mut tokens = tokens.into_iter().peekable();

    while let Some(tree) = tokens.next() {
        let ident = match tree {
            TokenTree::Group(group) => {
                calls(group.stream(), is_intrinsic, found);
                continue;
            }
            TokenTree::Ident(ident) => ident.to_string(),
            _ => continue,
        };

        let called = match tokens.peek() {
            Some(TokenTree::Group(args)) => args.delimiter() == Delimiter::Parenthesis,
            Some(TokenTree::Punct(p)) => p.as_char() == ':' && p.spacing() == Spacing::Joint,
            _ => false,
        };

        if called && is_intrinsic(&ident) {
            found.insert(ident);
        }
    }
}

fn kernel_calls(root: &Path, surface: &Surface) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for dir in ["src/towers", surface.kernels] {
        for file in rust_files(&root.join(dir)) {
            calls(tokens_of(&file), surface.is_intrinsic, &mut found);
        }
    }

    found
}

fn expand(span: &str) -> Vec<String> {
    let Some((head, rest)) = span.split_once('{') else {
        return vec![span.to_string()];
    };

    let Some((lanes, tail)) = rest.split_once('}') else {
        return vec![span.to_string()];
    };

    lanes
        .split(',')
        .map(|lane| format!("{head}{lane}{tail}"))
        .collect()
}

fn registered(is_intrinsic: fn(&str) -> bool) -> BTreeSet<String> {
    REGISTER
        .split('`')
        .skip(1)
        .step_by(2)
        .flat_map(expand)
        .filter(|name| is_intrinsic(name))
        .collect()
}

#[test]
fn intrinsics_have_row_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for surface in &SURFACES {
        let mut tested = BTreeSet::new();

        mentions(
            tokens_of(&root.join(surface.rows)),
            surface.is_intrinsic,
            &mut tested,
        );

        let called = kernel_calls(root, surface);
        let untested: Vec<_> = called.difference(&tested).collect();

        assert!(
            untested.is_empty(),
            "{}: no row test for {untested:?}",
            surface.rows
        );
    }
}

#[test]
fn census_lists_called_intrinsics() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for surface in &SURFACES {
        let called = kernel_calls(root, surface);
        let listed = registered(surface.is_intrinsic);
        let drift: Vec<_> = called.symmetric_difference(&listed).collect();

        assert!(
            drift.is_empty(),
            "verus/TRUSTED_AXIOMS.md: the census and the calls under {} differ at {drift:?}",
            surface.kernels
        );
    }
}

#[test]
fn lane_suffix_marks_neon() {
    assert!(is_neon("vmull_high_p64"));
    assert!(is_neon("vqtbl1q_u8"));
    assert!(!is_neon("vmull_p64_m"));
    assert!(!is_neon("veor_m8"));
    assert!(!is_neon("values_u"));
    assert!(!is_neon("mul_flat_packed_8"));
}

#[test]
fn braces_expand_per_lane() {
    assert_eq!(
        expand("vtrn1q_{u8,u16}"),
        ["vtrn1q_u8".to_string(), "vtrn1q_u16".to_string()]
    );
    assert_eq!(expand("pxor_m"), ["pxor_m".to_string()]);
}
