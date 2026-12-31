// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `bitcoin2050-validation` beside the library nodes run: the same blocks, the same verdicts and the
//! same files (`tests/`), and the time each takes (`cargo run --release`).

pub mod ours;
pub mod reference;

/// The block files that both sides write, one for the blocks and one for the coins they spent.
pub const BLOCK_FILE_NAME: &str = "blk00000.dat";
/// See [`BLOCK_FILE_NAME`].
pub const UNDO_FILE_NAME: &str = "rev00000.dat";
