// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verifier that judges every script of every input.

use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin2050_script::sighash::TransactionDigests;
use bitcoin2050_script::{
    Coverage, InputError, ScriptFlags, SignatureVerifier, VerificationFlags, verify_common_form,
    verify_input_with_flags,
};

use crate::verify::{
    InputCounts, InputRange, InputRejection, InputToVerify, InputVerdict, InputVerifier, LentCoins,
    TransactionToVerify,
};

/// Judges the scripts of every input, with `bitcoin2050-script`: the usual ones directly, the
/// others by running them. It leaves no input without a verdict.
///
/// Make one for the whole program: every thread shares it, and it counts for all of them.
#[derive(Debug, Default)]
pub struct ScriptVerifier {
    signature_verifier: SignatureVerifier,
    direct_inputs: AtomicU64,
    interpreted_inputs: AtomicU64,
}

/// The inputs a [`ScriptVerifier`] found valid so far, on every thread.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifierCounts {
    /// Those whose script has a usual form, verified directly.
    pub direct_inputs: u64,
    /// Those whose scripts were run.
    pub interpreted_inputs: u64,
}

impl ScriptVerifier {
    /// A verifier that has judged nothing yet.
    #[must_use]
    pub fn new() -> ScriptVerifier {
        ScriptVerifier::default()
    }

    /// The inputs found valid so far. While threads are at work, the two counts may not be of the
    /// same instant.
    #[must_use]
    pub fn counts(&self) -> VerifierCounts {
        VerifierCounts {
            direct_inputs: self.direct_inputs.load(Ordering::Relaxed),
            interpreted_inputs: self.interpreted_inputs.load(Ordering::Relaxed),
        }
    }

    fn judge(
        &self,
        digests: &TransactionDigests<'_>,
        input_index: usize,
        rules: ScriptFlags,
    ) -> Result<(), InputError> {
        let verdict = verify_common_form(&self.signature_verifier, digests, input_index, rules)?;
        match verdict.coverage {
            Coverage::Verified(_) => {
                self.direct_inputs.fetch_add(1, Ordering::Relaxed);
            }
            Coverage::NotCovered => {
                let flags = VerificationFlags::from(rules);
                verify_input_with_flags(&self.signature_verifier, digests, input_index, flags)?;
                self.interpreted_inputs.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }
}

impl InputVerifier for ScriptVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let alone = TransactionToVerify {
            transaction: input.transaction,
            spent: input.spent,
            inputs: InputRange {
                start: input.input_index,
                end: input.input_index.saturating_add(1),
            },
            height: input.height,
            rules: input.rules,
            wtxid: None,
            shared_hashes: None,
        };
        match self.verify_inputs(&alone) {
            Ok(_counts) => InputVerdict::Valid,
            Err(rejection) => InputVerdict::Invalid {
                error: rejection.error,
            },
        }
    }

    /// What the signatures of the transaction share is hashed once for all its inputs.
    fn verify_inputs(
        &self,
        transaction: &TransactionToVerify<'_>,
    ) -> Result<InputCounts, InputRejection> {
        let spent_coins = LentCoins(transaction.spent);
        let digests = transaction
            .digests(&spent_coins)
            .map_err(|error| InputRejection {
                input_index: transaction.inputs.start,
                error,
            })?;
        let mut counts = InputCounts::default();
        for input_index in transaction.inputs.positions() {
            self.judge(&digests, input_index, transaction.rules)
                .map_err(|error| InputRejection { input_index, error })?;
            counts.count_verified();
        }
        Ok(counts)
    }
}

#[cfg(test)]
mod tests;
