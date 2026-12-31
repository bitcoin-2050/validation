// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verifier of the generated chains, whose inputs carry no real signature.

use bitcoin2050_script::{InputError, ScriptError};

use crate::verify::{InputToVerify, InputVerdict, InputVerifier};

/// An input whose signature script starts with these bytes is refused by
/// [`MarkerVerifier`]: the generated stand-in for an invalid signature.
pub const REJECTED_INPUT_MARKER: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
/// What [`MarkerVerifier`] says of such an input.
pub const REJECTED_INPUT_ERROR: InputError = InputError::Script(ScriptError::EvalFalse);

/// Refuses every input whose signature script starts with [`REJECTED_INPUT_MARKER`],
/// and accepts every other: the verifier of generated chains.
#[derive(Debug, Clone, Copy, Default)]
pub struct MarkerVerifier;

impl InputVerifier for MarkerVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let script_sig = input
            .transaction
            .inputs
            .get(input.input_index)
            .map_or(&[][..], |spending_input| {
                spending_input.script_sig.as_slice()
            });
        if script_sig.starts_with(&REJECTED_INPUT_MARKER) {
            return InputVerdict::Invalid {
                error: REJECTED_INPUT_ERROR,
            };
        }
        InputVerdict::Valid
    }
}
