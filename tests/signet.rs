// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The signet block solution (BIP325) on real blocks of the default signet, kept in
//! `tests/data/signet/`, and on copies of them changed one way at a time.

use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{Block, BlockHash, BlockView};
use bitcoin2050_script::InputError;

use bitcoin2050_script::ScriptError;
use bitcoin2050_validation::signet::{
    SIGNET_HEADER, SignetSolution, SignetSolutionError, SolutionDecodeError,
    check_signet_block_solution, decode_solution, encode_solution, signet_transactions,
};

const BLOCK_269206_HEX: &str = include_str!("data/signet/block-269206.hex");
const BLOCK_269221_HEX: &str = include_str!("data/signet/block-269221.hex");

fn bytes_of_hex(hex: &str) -> Vec<u8> {
    let digits = hex.trim().as_bytes();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn block_of_hex(hex: &str) -> (Block, BlockHash) {
    let bytes = bytes_of_hex(hex);
    let view = BlockView::decode_exact(&bytes).unwrap();
    let identified = view.to_identified_block();
    let block = identified.block().clone();
    let block_hash = block.header.block_hash();
    (block, block_hash)
}

fn challenge() -> &'static [u8] {
    ChainParameters::SIGNET.signet_challenge().unwrap()
}

fn genesis() -> BlockHash {
    ChainParameters::SIGNET.genesis_block_hash()
}

/// The position of the coinbase output that carries the signet push, and where the push's header
/// starts in its script.
fn signet_push_of(block: &Block) -> (usize, usize) {
    let coinbase = &block.transactions[0];
    for (output_index, output) in coinbase.outputs.iter().enumerate() {
        let script = &output.script_pubkey;
        if let Some(position) = script
            .windows(SIGNET_HEADER.len())
            .position(|window| window == SIGNET_HEADER)
        {
            return (output_index, position);
        }
    }
    panic!("no signet push in the coinbase");
}

/// The block with its solution replaced by `solution_bytes`, the commitment script written again
/// around it.
fn with_solution_bytes(block: &Block, solution_bytes: &[u8]) -> Block {
    let (output_index, header_position) = signet_push_of(block);
    let mut changed = block.clone();
    let mut script = changed.transactions[0].outputs[output_index]
        .script_pubkey
        .to_vec();
    // The push's opcode and length sit just before the header: one byte for a direct push, two for
    // OP_PUSHDATA1, as every signet miner writes it.
    let push_start = if script[header_position - 2] == 0x4c {
        header_position - 2
    } else {
        header_position - 1
    };
    script.truncate(push_start);
    let mut data = SIGNET_HEADER.to_vec();
    data.extend_from_slice(solution_bytes);
    if data.len() < 0x4c {
        script.push(u8::try_from(data.len()).unwrap());
    } else {
        script.push(0x4c);
        script.push(u8::try_from(data.len()).unwrap());
    }
    script.extend_from_slice(&data);
    changed.transactions[0].outputs[output_index].script_pubkey = script.into();
    changed
}

/// The solution of `block`, as its coinbase carries it.
fn solution_of(block: &Block) -> SignetSolution {
    let (output_index, header_position) = signet_push_of(block);
    let script = &block.transactions[0].outputs[output_index].script_pubkey;
    decode_solution(&script[header_position + SIGNET_HEADER.len()..]).unwrap()
}

#[test]
fn passing_real_signet_blocks_satisfy_the_default_challenge() {
    for hex in [BLOCK_269206_HEX, BLOCK_269221_HEX] {
        let (block, block_hash) = block_of_hex(hex);

        let checked = check_signet_block_solution(&block, block_hash, genesis(), challenge());

        assert_eq!(checked, Ok(()), "{block_hash}");
    }
}

/// One byte of the signature changed: the digest is the same (it leaves the solution out), the
/// signature no longer verifies.
#[test]
fn breaking_a_changed_signature_byte_fails_the_challenge() {
    let (block, block_hash) = block_of_hex(BLOCK_269206_HEX);
    let mut solution = solution_of(&block);
    // Script signature: OP_0, a push of the DER signature; byte 10 lies inside `r`.
    solution.script_sig[10] ^= 0x01;
    let changed = with_solution_bytes(&block, &encode_solution(&solution));

    let refused = check_signet_block_solution(&changed, block_hash, genesis(), challenge());

    assert!(
        matches!(
            refused,
            Err(SignetSolutionError::ChallengeNotSatisfied(
                InputError::Script(ScriptError::EvalFalse)
            ))
        ),
        "{refused:?}"
    );
}

#[test]
fn breaking_a_solution_with_bytes_after_its_witness_is_undecodable() {
    let (block, block_hash) = block_of_hex(BLOCK_269221_HEX);
    let mut solution_bytes = encode_solution(&solution_of(&block));
    solution_bytes.push(0x00);
    let changed = with_solution_bytes(&block, &solution_bytes);

    let refused = check_signet_block_solution(&changed, block_hash, genesis(), challenge());

    assert_eq!(
        refused,
        Err(SignetSolutionError::UndecodableSolution(
            SolutionDecodeError::TrailingBytes {
                trailing_byte_count: 1
            }
        ))
    );
}

#[test]
fn breaking_a_coinbase_without_witness_commitment_is_refused() {
    let (mut block, block_hash) = block_of_hex(BLOCK_269221_HEX);
    let (output_index, _) = signet_push_of(&block);
    block.transactions[0].outputs.remove(output_index);

    let refused = check_signet_block_solution(&block, block_hash, genesis(), challenge());

    assert_eq!(refused, Err(SignetSolutionError::NoWitnessCommitment));
}

#[test]
fn breaking_a_block_without_transactions_has_no_coinbase() {
    let (mut block, block_hash) = block_of_hex(BLOCK_269221_HEX);
    block.transactions.clear();

    let refused = check_signet_block_solution(&block, block_hash, genesis(), challenge());

    assert_eq!(refused, Err(SignetSolutionError::NoCoinbase));
}

/// A block without any signet push gives an empty solution, which the multisig challenge refuses:
/// only a challenge such as `OP_TRUE` takes it (BIP325).
#[test]
fn breaking_a_block_without_signet_push_fails_the_challenge() {
    let (mut block, block_hash) = block_of_hex(BLOCK_269221_HEX);
    let (output_index, header_position) = signet_push_of(&block);
    let script = &mut block.transactions[0].outputs[output_index].script_pubkey;
    *script = script[..header_position - 1].into();

    let refused = check_signet_block_solution(&block, block_hash, genesis(), challenge());

    let is_refused = matches!(
        refused,
        Err(SignetSolutionError::ChallengeNotSatisfied(
            InputError::Script(_)
        ))
    );
    assert!(is_refused, "{refused:?}");
}

/// The genesis block carries no solution and needs none.
#[test]
fn neutral_the_genesis_block_needs_no_solution() {
    let (block, _) = block_of_hex(BLOCK_269221_HEX);

    let checked = check_signet_block_solution(&block, genesis(), genesis(), challenge());

    assert_eq!(checked, Ok(()));
}

/// The digest leaves the solution out: another solution gives the same `to_spend`.
#[test]
fn neutral_the_solution_does_not_change_what_is_signed() {
    let (block, _) = block_of_hex(BLOCK_269206_HEX);
    let mut solution = solution_of(&block);
    solution.script_sig[10] ^= 0x01;
    let changed = with_solution_bytes(&block, &encode_solution(&solution));

    let original = signet_transactions(&block, challenge()).unwrap();
    let resigned = signet_transactions(&changed, challenge()).unwrap();

    assert_eq!(original.to_spend, resigned.to_spend);
    assert_ne!(original.to_sign, resigned.to_sign);
}

#[test]
fn inverse_a_solution_encodes_back_to_its_bytes() {
    for hex in [BLOCK_269206_HEX, BLOCK_269221_HEX] {
        let (block, _) = block_of_hex(hex);
        let (output_index, header_position) = signet_push_of(&block);
        let script = &block.transactions[0].outputs[output_index].script_pubkey;
        let solution_bytes = &script[header_position + SIGNET_HEADER.len()..];

        let decoded = decode_solution(solution_bytes).unwrap();

        assert_eq!(encode_solution(&decoded), solution_bytes);
    }
}

/// `to_spend` commits to the block in a script signature of `OP_0` and a push of 72 bytes;
/// `to_sign` spends its only output and pays nothing to `OP_RETURN`.
#[test]
fn derived_the_two_transactions_have_bip325s_shape() {
    let (block, _) = block_of_hex(BLOCK_269221_HEX);

    let transactions = signet_transactions(&block, challenge()).unwrap();

    let script_sig = &transactions.to_spend.inputs[0].script_sig;
    assert_eq!(script_sig.len(), 2 + 72);
    assert_eq!(&script_sig[..2], &[0x00, 0x48]);
    assert_eq!(&script_sig[2..6], &block.header.version.to_le_bytes());
    assert_eq!(transactions.to_spend.outputs[0].script_pubkey, challenge());
    let spent = transactions.to_sign.inputs[0].previous_output;
    assert_eq!(spent.txid, transactions.to_spend.txid());
    assert_eq!(spent.output_index, 0);
    assert_eq!(transactions.to_sign.outputs[0].script_pubkey, vec![0x6a]);
}

#[test]
fn derived_a_length_past_the_bytes_left_is_refused_before_any_allocation() {
    let claims_a_megabyte = [0xfe, 0x00, 0x00, 0x10, 0x00];

    let refused = decode_solution(&claims_a_megabyte);

    assert!(matches!(refused, Err(SolutionDecodeError::Malformed(_))));
}

/// How a script writes the length of the data it pushes.
#[derive(Debug, Clone, Copy)]
enum LengthForm {
    /// `OP_PUSHDATA1`: one byte.
    OneByte,
    /// `OP_PUSHDATA2`: two bytes.
    TwoBytes,
    /// `OP_PUSHDATA4`: four bytes.
    FourBytes,
}

fn push_of(data: &[u8], form: LengthForm) -> Vec<u8> {
    let size = u32::try_from(data.len()).unwrap().to_le_bytes();
    let (opcode, width) = match form {
        LengthForm::OneByte => (0x4c, 1),
        LengthForm::TwoBytes => (0x4d, 2),
        LengthForm::FourBytes => (0x4e, 4),
    };
    [&[opcode], &size[..width], data].concat()
}

/// The block whose commitment script ends with `pushes` in the place of its signet push.
fn with_pushes(block: &Block, pushes: &[Vec<u8>]) -> Block {
    let (output_index, header_position) = signet_push_of(block);
    let mut changed = block.clone();
    let script = &mut changed.transactions[0].outputs[output_index].script_pubkey;
    let push_start = header_position
        - if script[header_position - 2] == 0x4c {
            2
        } else {
            1
        };
    *script = [&script[..push_start], &pushes.concat()].concat().into();
    changed
}

/// A solution of many signatures passes 255 bytes, and any of the three long forms may push it: each
/// is read, and none changes what is signed.
#[test]
fn passing_a_solution_is_read_from_a_push_of_any_length() {
    let (block, _) = block_of_hex(BLOCK_269206_HEX);
    let signed = signet_transactions(&block, challenge()).unwrap().to_spend;
    let forms = [
        (10, LengthForm::OneByte),
        (200, LengthForm::OneByte),
        (10, LengthForm::TwoBytes),
        (300, LengthForm::TwoBytes),
        (10, LengthForm::FourBytes),
        (70_000, LengthForm::FourBytes),
    ];
    for (script_sig_size, form) in forms {
        let solution = SignetSolution {
            script_sig: vec![0x51; script_sig_size],
            witness_items: vec![vec![7; 40], Vec::new()],
        };
        let data = [&SIGNET_HEADER[..], &encode_solution(&solution)].concat();
        let changed = with_pushes(&block, &[push_of(&data, form)]);

        let transactions = signet_transactions(&changed, challenge()).unwrap();

        assert_eq!(transactions.to_spend, signed, "{form:?}");
        let input = &transactions.to_sign.inputs[0];
        assert_eq!(input.script_sig, solution.script_sig);
        assert_eq!(input.witness.items().count(), 2);
    }
}

/// What the script pushes after the solution is signed as it is written, whatever its size: the
/// shortest length form for each.
#[test]
fn neutral_the_other_pushes_of_the_commitment_are_signed_as_they_are() {
    let (block, _) = block_of_hex(BLOCK_269206_HEX);
    let solution = encode_solution(&solution_of(&block));
    let with_solution = [&SIGNET_HEADER[..], &solution].concat();
    for (size, form) in [
        (0x4c, LengthForm::OneByte),
        (255, LengthForm::OneByte),
        (256, LengthForm::TwoBytes),
        (65_535, LengthForm::TwoBytes),
        (65_536, LengthForm::FourBytes),
    ] {
        let other = push_of(&vec![9; size], form);
        let header_alone = [&[4], &SIGNET_HEADER[..]].concat();
        let solved = with_pushes(
            &block,
            &[push_of(&with_solution, LengthForm::OneByte), other.clone()],
        );
        let to_solve = with_pushes(&block, &[header_alone, other]);

        let signed = signet_transactions(&solved, challenge()).unwrap().to_spend;

        let before = signet_transactions(&to_solve, challenge())
            .unwrap()
            .to_spend;
        assert_eq!(signed, before, "a push of {size} bytes");
    }
}

/// Outputs after the commitment that only look like one, long without its header or with its header
/// and cut short, do not take its place: the solution is still read from it.
#[test]
fn breaking_an_output_that_looks_like_the_commitment_does_not_take_its_place() {
    let (block, _block_hash) = block_of_hex(BLOCK_269206_HEX);
    let expected = signet_transactions(&block, challenge()).unwrap();
    let (commitment_index, _) = signet_push_of(&block);
    let commitment = &block.transactions[0].outputs[commitment_index].script_pubkey;
    let cut_short = commitment[..37].to_vec();

    for look_alike in [vec![0x51; 40], cut_short] {
        let mut changed = block.clone();
        let mut output = changed.transactions[0].outputs[commitment_index].clone();
        output.script_pubkey = look_alike.into();
        changed.transactions[0].outputs.push(output);

        let found = signet_transactions(&changed, challenge()).unwrap();

        assert_eq!(
            found.to_sign.inputs[0].script_sig,
            expected.to_sign.inputs[0].script_sig
        );
        assert_eq!(
            found.to_sign.inputs[0].witness,
            expected.to_sign.inputs[0].witness
        );
    }
}
