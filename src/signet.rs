// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The signature that the blocks of a signet carry (BIP325): a script, the challenge of the signet, that
//! each block must satisfy.

use std::fmt;

use crate::check::WITNESS_COMMITMENT_HEADER;
use bitcoin2050_primitives::{
    Block, BlockHash, ByteReader, DecodeError, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Txid, Witness, compute_merkle_root, write_compact_size,
};
use bitcoin2050_script::sighash::{SignatureHashError, TransactionDigests};
use bitcoin2050_script::{
    InputError, ScriptFlags, ScriptRule, SignatureVerifier, SpentOutput, verify_input,
};

/// The four bytes that open the push carrying a signet solution (`SIGNET_HEADER`).
pub const SIGNET_HEADER: [u8; 4] = [0xec, 0xc7, 0xda, 0xa2];

/// The smallest witness commitment output script: `OP_RETURN`, a push of 36 bytes, the four-byte
/// header and the 32-byte commitment.
const MINIMUM_WITNESS_COMMITMENT_BYTES: usize = 38;

/// The rules the solution is checked under.
const SOLUTION_RULES: [ScriptRule; 4] = [
    ScriptRule::PayToScriptHash,
    ScriptRule::Witness,
    ScriptRule::StrictDer,
    ScriptRule::NullDummy,
];

/// `OP_0`, the first byte of `to_spend`'s script signature.
const OP_0: u8 = 0x00;
/// `OP_RETURN`, the script of `to_sign`'s output.
const OP_RETURN: u8 = 0x6a;
/// The largest push whose length fits in its opcode.
const OP_PUSHBYTES_MAX: u8 = 0x4b;
/// A push whose length follows in one byte.
const OP_PUSHDATA1: u8 = 0x4c;
/// A push whose length follows in two bytes.
const OP_PUSHDATA2: u8 = 0x4d;
/// A push whose length follows in four bytes.
const OP_PUSHDATA4: u8 = 0x4e;
/// The version of both transactions.
const SIGNET_TRANSACTION_VERSION: i32 = 0;
/// The sequence of both transactions' inputs, and the lock time of both.
const SIGNET_SEQUENCE_AND_LOCK_TIME: u32 = 0;
/// Both transactions' outputs pay nothing.
const SIGNET_OUTPUT_VALUE: SerializedAmount = SerializedAmount(0);
/// Bytes of the block data `to_spend` commits to: version, previous hash, signet merkle root, time.
const BLOCK_DATA_SIZE_BYTES: usize = 4 + 32 + 32 + 4;

/// Why the signet solution of a block is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignetSolutionError {
    /// The block has no transaction.
    NoCoinbase,
    /// The coinbase has no witness commitment, which every signet block needs.
    NoWitnessCommitment,
    /// The solution does not decode as a script signature then a witness stack, or has bytes after
    /// them.
    UndecodableSolution(SolutionDecodeError),
    /// The solution does not satisfy the challenge.
    ChallengeNotSatisfied(InputError),
    /// The solution's signature hashes cannot be computed.
    DigestsRefused(SignatureHashError),
}

impl SignetSolutionError {
    /// The reject reason, for every case.
    #[must_use]
    pub const fn reject_reason(&self) -> &'static str {
        "bad-signet-blksig"
    }
}

impl fmt::Display for SignetSolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignetSolutionError::NoCoinbase => formatter.write_str("the block has no coinbase"),
            SignetSolutionError::NoWitnessCommitment => {
                formatter.write_str("the coinbase has no witness commitment")
            }
            SignetSolutionError::UndecodableSolution(decode_error) => {
                write!(
                    formatter,
                    "the signet solution does not decode: {decode_error}"
                )
            }
            SignetSolutionError::ChallengeNotSatisfied(input_error) => {
                write!(
                    formatter,
                    "the signet solution fails the challenge: {input_error}"
                )
            }
            SignetSolutionError::DigestsRefused(hash_error) => {
                write!(
                    formatter,
                    "the signet solution cannot be hashed for its signatures: {hash_error}"
                )
            }
        }
    }
}

impl std::error::Error for SignetSolutionError {}

/// Why the bytes of a solution do not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolutionDecodeError {
    /// A length, a count or bytes run past the end, or a length is not in its shortest form.
    Malformed(DecodeError),
    /// Bytes remain after the witness stack.
    TrailingBytes {
        /// How many.
        trailing_byte_count: usize,
    },
}

impl fmt::Display for SolutionDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SolutionDecodeError::Malformed(decode_error) => write!(formatter, "{decode_error}"),
            SolutionDecodeError::TrailingBytes {
                trailing_byte_count,
            } => write!(formatter, "{trailing_byte_count} bytes after the witness"),
        }
    }
}

impl std::error::Error for SolutionDecodeError {}

/// A block's signet solution: the script signature and witness that spend the challenge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignetSolution {
    /// The script signature of `to_sign`'s input.
    pub script_sig: Vec<u8>,
    /// The witness stack of `to_sign`'s input.
    pub witness_items: Vec<Vec<u8>>,
}

/// Decodes the bytes of a solution: a script (a length then its bytes), a witness stack (a count,
/// then each item as a length then its bytes), then nothing.
///
/// # Errors
///
/// [`SolutionDecodeError`].
pub fn decode_solution(bytes: &[u8]) -> Result<SignetSolution, SolutionDecodeError> {
    let mut reader = ByteReader::new(bytes);
    let script_sig = read_sized_bytes(&mut reader)?;
    let item_count = reader
        .read_size_or_count()
        .map_err(SolutionDecodeError::Malformed)?;
    let mut witness_items = Vec::new();
    for _ in 0..item_count {
        witness_items.push(read_sized_bytes(&mut reader)?);
    }
    let trailing_byte_count = reader.unread_byte_count();
    if trailing_byte_count > 0 {
        return Err(SolutionDecodeError::TrailingBytes {
            trailing_byte_count,
        });
    }
    Ok(SignetSolution {
        script_sig,
        witness_items,
    })
}

/// A length then that many bytes; the read fails, before any allocation, when the bytes are not
/// there.
fn read_sized_bytes(reader: &mut ByteReader<'_>) -> Result<Vec<u8>, SolutionDecodeError> {
    let size_bytes = reader
        .read_size_or_count()
        .map_err(SolutionDecodeError::Malformed)?;
    let bytes = reader
        .read_bytes(size_bytes)
        .map_err(SolutionDecodeError::Malformed)?;
    Ok(bytes.to_vec())
}

/// The bytes of `solution` as a signet miner writes them: the inverse of [`decode_solution`].
#[must_use]
pub fn encode_solution(solution: &SignetSolution) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_sized_bytes(&mut bytes, &solution.script_sig);
    write_compact_size(&mut bytes, size_as_u64(solution.witness_items.len()));
    for item in &solution.witness_items {
        write_sized_bytes(&mut bytes, item);
    }
    bytes
}

fn write_sized_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(output, size_as_u64(bytes.len()));
    output.extend_from_slice(bytes);
}

/// A size as the 64-bit number the encoding writes; a size past it cannot be held.
fn size_as_u64(size: usize) -> u64 {
    u64::try_from(size).unwrap_or(u64::MAX)
}

/// One operation of a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptOperation<'script> {
    /// An opcode that pushes `data`, possibly empty.
    Push { opcode: u8, data: &'script [u8] },
    /// Any other opcode.
    Other { opcode: u8 },
}

/// The next operation of `script`, and what follows it; `None` at the end, or where a push runs
/// past the end.
fn next_operation(script: &[u8]) -> Option<(ScriptOperation<'_>, &[u8])> {
    let (&opcode, after_opcode) = script.split_first()?;
    let (size_bytes, after_size) = match opcode {
        0..=OP_PUSHBYTES_MAX => (usize::from(opcode), after_opcode),
        OP_PUSHDATA1 => read_push_length::<1>(after_opcode)?,
        OP_PUSHDATA2 => read_push_length::<2>(after_opcode)?,
        OP_PUSHDATA4 => read_push_length::<4>(after_opcode)?,
        _ => return Some((ScriptOperation::Other { opcode }, after_opcode)),
    };
    let (data, rest) = after_size.split_at_checked(size_bytes)?;
    Some((ScriptOperation::Push { opcode, data }, rest))
}

/// A little-endian push length of `WIDTH` bytes, and what follows it.
fn read_push_length<const WIDTH: usize>(script: &[u8]) -> Option<(usize, &[u8])> {
    let (length_bytes, rest) = script.split_at_checked(WIDTH)?;
    let mut padded = [0_u8; 8];
    let padded_prefix = padded.get_mut(..WIDTH)?;
    padded_prefix.copy_from_slice(length_bytes);
    let length = usize::try_from(u64::from_le_bytes(padded)).ok()?;
    Some((length, rest))
}

/// Appends a push of `data`: the shortest of the four length forms, never the small-integer
/// opcodes.
fn write_push(output: &mut Vec<u8>, data: &[u8]) {
    let size = data.len();
    if let Ok(size_byte) = u8::try_from(size)
        && size_byte < OP_PUSHDATA1
    {
        output.push(size_byte);
    } else if let Ok(size_byte) = u8::try_from(size) {
        output.extend_from_slice(&[OP_PUSHDATA1, size_byte]);
    } else if let Ok(size_u16) = u16::try_from(size) {
        output.push(OP_PUSHDATA2);
        output.extend_from_slice(&size_u16.to_le_bytes());
    } else {
        let size_u32 = u32::try_from(size).unwrap_or(u32::MAX);
        output.push(OP_PUSHDATA4);
        output.extend_from_slice(&size_u32.to_le_bytes());
    }
    output.extend_from_slice(data);
}

/// The witness commitment cut of its signet solution: the script written again op by op, and the
/// solution's bytes; `None` when no push carries the header and more.
fn fetch_and_clear_solution(commitment_script: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut replacement = Vec::with_capacity(commitment_script.len());
    let mut solution: Option<Vec<u8>> = None;
    let mut rest = commitment_script;
    while let Some((operation, after)) = next_operation(rest) {
        rest = after;
        match operation {
            ScriptOperation::Other { opcode } | ScriptOperation::Push { opcode, data: [] } => {
                replacement.push(opcode);
            }
            ScriptOperation::Push { data, .. } => {
                let carried = solution_in_push(data).filter(|_| solution.is_none());
                let Some((header, solution_bytes)) = carried else {
                    write_push(&mut replacement, data);
                    continue;
                };
                solution = Some(solution_bytes.to_vec());
                write_push(&mut replacement, header);
            }
        }
    }
    solution.map(|solution_bytes| (replacement, solution_bytes))
}

/// The header and the solution of a push that starts with the signet header and holds more; `None`
/// otherwise.
fn solution_in_push(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (header, solution_bytes) = data.split_at_checked(SIGNET_HEADER.len())?;
    if header != SIGNET_HEADER || solution_bytes.is_empty() {
        return None;
    }
    Some((header, solution_bytes))
}

/// The position of the coinbase's witness commitment: its last output whose script opens with
/// `OP_RETURN`, a push of 36 bytes and the commitment header.
fn witness_commitment_index(coinbase: &Transaction) -> Option<usize> {
    let mut found = None;
    for (index, output) in coinbase.outputs.iter().enumerate() {
        let script = &output.script_pubkey;
        let is_long_enough = script.len() >= MINIMUM_WITNESS_COMMITMENT_BYTES;
        if is_long_enough && script.starts_with(&WITNESS_COMMITMENT_HEADER) {
            found = Some(index);
        }
    }
    found
}

/// The two transactions of BIP325 for a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignetTransactions {
    /// Pays nothing to the challenge, from a script signature that commits to the block.
    pub to_spend: Transaction,
    /// Spends `to_spend` with the block's solution.
    pub to_sign: Transaction,
}

/// Builds `to_spend` and `to_sign` for `block` and `challenge`.
///
/// # Errors
///
/// [`SignetSolutionError::NoCoinbase`], [`SignetSolutionError::NoWitnessCommitment`], or
/// [`SignetSolutionError::UndecodableSolution`].
pub fn signet_transactions(
    block: &Block,
    challenge: &[u8],
) -> Result<SignetTransactions, SignetSolutionError> {
    let coinbase = block
        .transactions
        .first()
        .ok_or(SignetSolutionError::NoCoinbase)?;
    let commitment_index =
        witness_commitment_index(coinbase).ok_or(SignetSolutionError::NoWitnessCommitment)?;
    let mut modified_coinbase = coinbase.clone();
    let mut solution = SignetSolution::default();
    let commitment_output = modified_coinbase
        .outputs
        .get_mut(commitment_index)
        .ok_or(SignetSolutionError::NoWitnessCommitment)?;
    if let Some((cleared_script, solution_bytes)) =
        fetch_and_clear_solution(&commitment_output.script_pubkey)
    {
        commitment_output.script_pubkey = cleared_script.into();
        solution =
            decode_solution(&solution_bytes).map_err(SignetSolutionError::UndecodableSolution)?;
    }
    let signet_merkle_root = modified_merkle_root(&modified_coinbase, block);
    let to_spend = to_spend_transaction(block, &signet_merkle_root, challenge);
    let to_sign = to_sign_transaction(&to_spend, solution);
    Ok(SignetTransactions { to_spend, to_sign })
}

/// The merkle root of the block's transactions with the coinbase replaced by `modified_coinbase`.
fn modified_merkle_root(modified_coinbase: &Transaction, block: &Block) -> [u8; 32] {
    let mut txids: Vec<Txid> = Vec::with_capacity(block.transactions.len());
    txids.push(modified_coinbase.txid());
    for transaction in block.transactions.iter().skip(1) {
        txids.push(transaction.txid());
    }
    *compute_merkle_root(&txids).root().as_hash().as_bytes()
}

/// `to_spend`: version 0, one input from the null outpoint whose script signature is `OP_0` then a
/// push of the block's version, previous hash, signet merkle root and time.
fn to_spend_transaction(
    block: &Block,
    signet_merkle_root: &[u8; 32],
    challenge: &[u8],
) -> Transaction {
    let header = &block.header;
    let mut block_data = Vec::with_capacity(BLOCK_DATA_SIZE_BYTES);
    block_data.extend_from_slice(&header.version.to_le_bytes());
    block_data.extend_from_slice(header.previous_block_hash.as_hash().as_bytes());
    block_data.extend_from_slice(signet_merkle_root);
    block_data.extend_from_slice(&header.time.to_le_bytes());
    let mut script_sig = vec![OP_0];
    write_push(&mut script_sig, &block_data);
    Transaction {
        version: SIGNET_TRANSACTION_VERSION,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: SIGNET_SEQUENCE_AND_LOCK_TIME,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SIGNET_OUTPUT_VALUE,
            script_pubkey: challenge.into(),
        }],
        lock_time: SIGNET_SEQUENCE_AND_LOCK_TIME,
    }
}

/// `to_sign`: version 0, one input spending `to_spend`'s output with the solution; one output of
/// nothing to `OP_RETURN`; lock time 0.
fn to_sign_transaction(to_spend: &Transaction, solution: SignetSolution) -> Transaction {
    Transaction {
        version: SIGNET_TRANSACTION_VERSION,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: to_spend.txid(),
                output_index: 0,
            },
            script_sig: solution.script_sig,
            sequence: SIGNET_SEQUENCE_AND_LOCK_TIME,
            witness: Witness::from_items(solution.witness_items),
        }],
        outputs: vec![TransactionOutput {
            value: SIGNET_OUTPUT_VALUE,
            script_pubkey: [OP_RETURN].into(),
        }],
        lock_time: SIGNET_SEQUENCE_AND_LOCK_TIME,
    }
}

/// Checks the signet solution of `block`, whose hash is `block_hash`, against `challenge`; the
/// genesis block, `genesis_hash`, needs none.
///
/// # Errors
///
/// [`SignetSolutionError`]: `bad-signet-blksig`.
pub fn check_signet_block_solution(
    block: &Block,
    block_hash: BlockHash,
    genesis_hash: BlockHash,
    challenge: &[u8],
) -> Result<(), SignetSolutionError> {
    if block_hash == genesis_hash {
        return Ok(());
    }
    let transactions = signet_transactions(block, challenge)?;
    let spent_output = SpentOutput {
        amount_sats: 0,
        script_pubkey: challenge.to_vec(),
    };
    let flags = ScriptFlags::from_rules(&SOLUTION_RULES).unwrap_or(ScriptFlags::POST_TAPROOT);
    let digests =
        TransactionDigests::new(&transactions.to_sign, std::slice::from_ref(&spent_output))
            .map_err(SignetSolutionError::DigestsRefused)?;
    verify_input(&SignatureVerifier::new(), &digests, 0, flags)
        .map_err(SignetSolutionError::ChallengeNotSatisfied)
}
