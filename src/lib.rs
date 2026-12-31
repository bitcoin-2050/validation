// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Is this block valid? The rules of Bitcoin applied to whole blocks and to whole chains, on all the
//! cores of the machine.
//!
//! A block goes through four stages: checked alone ([`check`]), connected to the set of unspent
//! coins ([`OrderedSet`]), verified with the coins it spends ([`verify`]), then confirmed.
//! [`validate_in_pipeline`] runs them for many blocks at once and gives the verdict one thread alone
//! would give ([`validate_sequentially`]): the same blocks confirmed, the same first invalid one,
//! the same coins.
//!
//! - From files to unspent coins, in one call: [`from_files::validate_block_files`].
//! - A chain that comes in batches, from peers for instance: [`chain::ChainValidator`].
//! - A few blocks, with what undoing them needs: [`validate_in_pipeline`], then
//!   [`disconnect_blocks`].
//! - A block just received: [`check::check_block_mutation`], then [`check::check_decoded_block`].
//!
//! [`ScriptVerifier`] judges the scripts, with `bitcoin2050-script`. The coins are in memory
//! ([`prepared_set::PreparedSet`]), in a store of `bitcoin2050-utxo-store` ([`OrderedStore`]), or in
//! a set of your own ([`OrderedSet`]).
//!
//! # What is left to you
//!
//! Some rules need more than the block and its coins. They are in `bitcoin2050-consensus`, and **a
//! chain is not valid without them**:
//!
//! - the place of a header in its chain (difficulty, time, version): `check_header`;
//! - the height the coinbase writes (BIP34) and the lock times (BIP113): `check_contextual_block`;
//! - which chain has the most work.
//!
//! [`from_files::validate_block_files`] applies the first two itself, on the chain whose tip you name, and
//! on a signet the signature that its blocks carry ([`signet::check_signet_block_solution`]).

#![warn(missing_debug_implementations)]

pub mod block_times;
pub mod chain;
pub mod check;
mod connect;
mod crew;
mod execution_error;
pub mod from_files;
mod in_order;
mod input_checks;
mod job_queue;
mod outcome;
pub mod pipeline;
pub mod prepared_set;
mod script_verifier;
mod segment;
mod sequential;
pub mod signet;
mod slices;
mod stage_times;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod verify;

pub use connect::{ConnectedTogether, OrderedSet, OrderedStore, disconnect_blocks};
pub use crew::{Crew, SharedTask};
pub use execution_error::{ExecutionError, OrderedCount};
pub use in_order::ReleaseError;
pub use outcome::{
    BlockError, BlockFailure, ChainOutcome, ExecutionReport, UndoRecord, UndoRetention,
};
pub use pipeline::{OrderedThreadRole, PipelineOptions, ScriptsLeftToVerify, validate_in_pipeline};
pub use script_verifier::{ScriptVerifier, VerifierCounts};
pub use segment::ChainSegment;
pub use sequential::validate_sequentially;
pub use stage_times::{StageTimes, TimedStage};

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
