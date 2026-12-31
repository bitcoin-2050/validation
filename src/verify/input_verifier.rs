// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Who judges the scripts. The verify stage hands each transaction to an [`InputVerifier`], with the
//! coins it spends and the rules of its block.

use std::ops::Range;

use std::fmt;

use bitcoin2050_primitives::{Transaction, Wtxid};
use bitcoin2050_script::sighash::{TransactionDigests, TransactionHashes};
use bitcoin2050_script::{
    InputError, ScriptFlags, SpentOutputRef, SpentOutputSource, SpentOutputs,
};
use bitcoin2050_utxo_store::{Coin, OutPoint};

/// One input to judge, with everything a script or signature check may need.
#[derive(Debug, Clone, Copy)]
pub struct InputToVerify<'block> {
    /// The spending transaction.
    pub transaction: &'block Transaction,
    /// Position of the input in it.
    pub input_index: usize,
    /// The coin spent by every input of the transaction, in input order: BIP341 signs
    /// them all.
    pub spent: &'block [(OutPoint, Coin)],
    /// Height of the block holding the transaction.
    pub height: u32,
    /// The script rules of that block.
    pub rules: ScriptFlags,
}

/// What an [`InputVerifier`] says of one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputVerdict {
    /// Scripts and signatures verified.
    Valid,
    /// The verifier does not handle this kind of script: nothing was verified, and the
    /// input is counted as such. It never makes a block invalid.
    NotCovered,
    /// The input breaks a script or signature rule.
    Invalid {
        /// The rule.
        error: InputError,
    },
}

/// Some of a transaction's inputs, one after the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputRange {
    /// The first.
    pub start: usize,
    /// The one after the last.
    pub end: usize,
}

impl InputRange {
    /// Every input of `transaction`.
    #[must_use]
    pub fn whole(transaction: &Transaction) -> InputRange {
        InputRange {
            start: 0,
            end: transaction.inputs.len(),
        }
    }

    /// Their positions.
    #[must_use]
    pub fn positions(self) -> Range<usize> {
        self.start..self.end
    }

    /// How many they are.
    #[must_use]
    pub fn count(self) -> usize {
        self.end.saturating_sub(self.start)
    }
}

/// A transaction some inputs of which are to be judged, with the coin each input spends.
#[derive(Debug, Clone, Copy)]
pub struct TransactionToVerify<'block> {
    /// The spending transaction.
    pub transaction: &'block Transaction,
    /// The coin spent by every input, in input order.
    pub spent: &'block [(OutPoint, Coin)],
    /// The inputs to judge: all of them, but for a large transaction that several threads share.
    pub inputs: InputRange,
    /// Height of the block holding the transaction.
    pub height: u32,
    /// The script rules of that block.
    pub rules: ScriptFlags,
    /// Its wtxid, when the caller hashed it already: a verifier that remembers the transactions
    /// whose scripts passed finds them by it. `None` reads as a transaction never seen.
    pub wtxid: Option<Wtxid>,
    /// The hashes its signatures share, when other threads judge other inputs of it at the same
    /// time; `None` when it is judged whole.
    pub shared_hashes: Option<&'block TransactionHashes>,
}

impl<'block> TransactionToVerify<'block> {
    /// Its signature hashes, over `coins`, the ones it spends ([`LentCoins`]).
    ///
    /// # Errors
    ///
    /// [`InputError::SpentOutputCount`]: the coins are not one per input.
    pub fn digests<'call>(
        &self,
        coins: &'call LentCoins<'block>,
    ) -> Result<TransactionDigests<'call>, InputError>
    where
        'block: 'call,
    {
        let spent_outputs = SpentOutputs::from_source(coins);
        let digests = TransactionDigests::with_spent(self.transaction, spent_outputs).map_err(
            |_mismatch| InputError::SpentOutputCount {
                input_count: self.transaction.inputs.len(),
                spent_output_count: coins.0.len(),
            },
        )?;
        Ok(digests.sharing(self.shared_hashes))
    }
}

/// The coins a transaction spends, one per input, lent to the signature checks.
#[derive(Debug, Clone, Copy)]
pub struct LentCoins<'block>(pub &'block [(OutPoint, Coin)]);

impl SpentOutputSource for LentCoins<'_> {
    fn output_count(&self) -> usize {
        self.0.len()
    }

    fn output_at(&self, input_index: usize) -> Option<SpentOutputRef<'_>> {
        let (_, coin) = self.0.get(input_index)?;
        Some(SpentOutputRef {
            amount_sats: coin.amount_sats,
            script_pubkey: &coin.script_pubkey,
        })
    }
}

/// How many inputs of a transaction were verified, and how many were not covered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputCounts {
    /// Inputs judged valid.
    pub verified_inputs: u64,
    /// Inputs the verifier does not cover.
    pub uncovered_inputs: u64,
}

impl InputCounts {
    /// One more input verified; a count saturates instead of wrapping (statistics only).
    pub fn count_verified(&mut self) {
        self.verified_inputs = self.verified_inputs.saturating_add(1);
    }

    /// One more input not covered; saturating as well.
    pub fn count_uncovered(&mut self) {
        self.uncovered_inputs = self.uncovered_inputs.saturating_add(1);
    }
}

/// The first input of a transaction the verifier refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputRejection {
    /// Its position in the transaction.
    pub input_index: usize,
    /// The rule it breaks.
    pub error: InputError,
}

impl fmt::Display for InputRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "input {}: {}", self.input_index, self.error)
    }
}

impl std::error::Error for InputRejection {}

/// Judges the scripts of the inputs of a block. Every thread shares it, hence `Sync`.
///
/// [`ScriptVerifier`](crate::ScriptVerifier) is the one to use. Write another to put a cache in
/// front of it, or to test something else than the scripts.
pub trait InputVerifier: Sync {
    /// The verdict on one input, under the script rules it carries.
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict;

    /// Whether it judges the scripts of the block at `height`: yes by default. It decides how a
    /// block is cut into jobs, and no verdict: without its scripts, what is left to check of a
    /// block takes less time than waking the threads that would share it.
    fn judges_scripts_at(&self, _height: u32) -> bool {
        true
    }

    /// The inputs to judge of a transaction, in order, up to the first one refused: what the verify
    /// stage calls.
    ///
    /// By default, each goes through [`InputVerifier::verify_input`]. A verifier that shares work
    /// between the inputs of a transaction does it here, and must reach the same verdicts.
    ///
    /// # Errors
    ///
    /// The first input refused.
    fn verify_inputs(
        &self,
        transaction: &TransactionToVerify<'_>,
    ) -> Result<InputCounts, InputRejection> {
        let mut counts = InputCounts::default();
        for input_index in transaction.inputs.positions() {
            let input = InputToVerify {
                transaction: transaction.transaction,
                input_index,
                spent: transaction.spent,
                height: transaction.height,
                rules: transaction.rules,
            };
            match self.verify_input(&input) {
                InputVerdict::Valid => counts.count_verified(),
                InputVerdict::NotCovered => counts.count_uncovered(),
                InputVerdict::Invalid { error } => {
                    return Err(InputRejection { input_index, error });
                }
            }
        }
        Ok(counts)
    }
}

/// The verifier that judges nothing: every input is [`InputVerdict::NotCovered`]. Only the amounts
/// and the other rules are then applied. It is for a chain whose scripts are known to be valid, or
/// for a test.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoScriptVerification;

impl InputVerifier for NoScriptVerification {
    fn verify_input(&self, _input: &InputToVerify<'_>) -> InputVerdict {
        InputVerdict::NotCovered
    }
}
