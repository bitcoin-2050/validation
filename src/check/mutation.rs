// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Is this copy of a block the block its header names? A peer can send the right header with other
//! transactions. Such a copy says nothing of the block, only of who sent it: ask another peer, and
//! never remember the block as invalid.

use std::panic::resume_unwind;
use std::thread::{self, Builder};

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    BlockView, IdentifiedBlock, Transaction, TransactionEncoding, TransactionIdentifiers,
    TransactionView,
};

use super::{
    BlockPlace, CheckError, CommitmentFacts, HeaderCheck, check_merkle_root,
    check_witness_commitment,
};

/// The size of an inner node of the Merkle tree: two hashes of 32 bytes. A transaction of this size
/// without its witnesses could pass for one ("Weaknesses in Bitcoin's Merkle Root Construction",
/// section 3.1).
const MERKLE_INNER_NODE_BYTES: usize = 64;
/// From here on, the two trees of a block are made at once: each takes longer than starting a thread, and the miners wait for
/// both.
const TREES_AT_ONCE_FROM_TRANSACTIONS: usize = 1_000;

/// Whether `identified`, a copy of the block at `height` of `network`, was tampered with: the
/// Merkle root first, and whether the tree repeats transactions; then the witness commitment, or
/// no witness at all where the block commits to none. For a block that does not start with a
/// coinbase, only that no transaction has 64 bytes.
///
/// # Errors
///
/// The first rule the copy breaks: one of [`CheckError::MerkleRootMismatch`],
/// [`CheckError::MutatedMerkleTree`], [`CheckError::WitnessReservedValueSize`],
/// [`CheckError::WitnessCommitmentMismatch`], [`CheckError::UnexpectedWitness`] and
/// [`CheckError::SixtyFourByteTransaction`].
pub fn check_block_mutation(
    identified: &IdentifiedBlock,
    network: Network,
    height: u32,
) -> Result<(), CheckError> {
    let block = identified.block();
    let check_transactions_tree = || check_merkle_root(&block.header, identified.identifiers());
    let check_witnesses_tree = || {
        let sizes_bytes = block.transactions.iter().map(size_without_witnesses);
        check_facts(
            CommitmentFacts::of_block(identified),
            sizes_bytes,
            network,
            height,
        )
    };
    if block.transactions.len() < TREES_AT_ONCE_FROM_TRANSACTIONS {
        check_transactions_tree()?;
        return check_witnesses_tree();
    }
    thread::scope(|scope| {
        let beside = Builder::new()
            .name("witness-tree".to_owned())
            .spawn_scoped(scope, check_witnesses_tree);
        // The first rule broken is the one told, whichever ends first.
        check_transactions_tree()?;
        match beside {
            Ok(thread) => thread.join().unwrap_or_else(|panic| resume_unwind(panic)),
            // The system has no thread to give: the tree is made here.
            Err(_no_thread) => check_witnesses_tree(),
        }
    })
}

/// The same on a copy decoded in place, whose transactions have `identifiers`, in block order: a node
/// that will not need the block for a while need not own a second form of it.
///
/// # Errors
///
/// Those of [`check_block_mutation`], for the same copies.
pub fn check_view_mutation(
    view: &BlockView<'_>,
    identifiers: &[TransactionIdentifiers],
    network: Network,
    height: u32,
) -> Result<(), CheckError> {
    check_merkle_root(&view.header, identifiers)?;
    let transactions = &view.transactions;
    let first_transaction = transactions
        .first()
        .map(TransactionView::to_owned_transaction);
    let facts = CommitmentFacts {
        first_transaction: first_transaction.as_ref(),
        identifiers,
        has_any_witness: transactions.iter().any(TransactionView::has_witness),
    };
    let sizes_bytes = transactions
        .iter()
        .map(|transaction| size_without_witnesses(&transaction.to_owned_transaction()));
    check_facts(facts, sizes_bytes, network, height)
}

/// The rules after the Merkle root; `sizes_bytes` gives the size of each transaction without its
/// witnesses, only read for a block that does not start with a coinbase.
fn check_facts(
    facts: CommitmentFacts<'_>,
    sizes_bytes: impl Iterator<Item = usize>,
    network: Network,
    height: u32,
) -> Result<(), CheckError> {
    let starts_with_coinbase = facts
        .first_transaction
        .is_some_and(Transaction::is_coinbase);
    if !starts_with_coinbase {
        return check_no_sixty_four_byte_transaction(sizes_bytes);
    }
    let place = BlockPlace {
        network,
        height,
        header_check: HeaderCheck::AlreadyValidated,
    };
    check_witness_commitment(facts, place)
}

fn size_without_witnesses(transaction: &Transaction) -> usize {
    transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness)
}

/// The 64-byte rule of a block without a coinbase first.
fn check_no_sixty_four_byte_transaction(
    sizes_bytes: impl Iterator<Item = usize>,
) -> Result<(), CheckError> {
    for (transaction_position, size_bytes) in sizes_bytes.enumerate() {
        if size_bytes == MERKLE_INNER_NODE_BYTES {
            return Err(CheckError::SixtyFourByteTransaction {
                transaction_position,
            });
        }
    }
    Ok(())
}
