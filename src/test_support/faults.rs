// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The faults a generated block may hold.

/// A fault placed in a generated block. Each makes the block invalid at a known stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlannedFault {
    /// A transaction spends an output that never existed (connect stage).
    MissingCoin,
    /// A transaction spends an output an earlier block spent (connect stage). In the
    /// first block, where nothing was spent before, it spends one twice in the block.
    DoubleSpendAcrossBlocks,
    /// Two transactions of the block spend the same output (connect stage).
    DoubleSpendInBlock,
    /// One transaction lists the same input twice (check stage, CVE-2018-17144).
    DuplicateInputInTransaction,
    /// A transaction's outputs exceed its inputs (verify stage).
    OutputsExceedInputs,
    /// A coinbase output spent one block after its creation (verify stage).
    PrematureCoinbaseSpend,
    /// The coinbase claims one satoshi more than allowed (verify stage, block level).
    CoinbaseRewardTooHigh,
    /// The header's Merkle root is wrong (check stage).
    BadMerkleRoot,
    /// The witness commitment is wrong (check stage).
    BadWitnessCommitment,
    /// An input carries [`REJECTED_INPUT_MARKER`](super::REJECTED_INPUT_MARKER) (verify stage).
    RejectedByVerifier,
}

impl PlannedFault {
    /// Every fault, for tests that place each one.
    pub const ALL: [PlannedFault; 10] = [
        PlannedFault::MissingCoin,
        PlannedFault::DoubleSpendAcrossBlocks,
        PlannedFault::DoubleSpendInBlock,
        PlannedFault::DuplicateInputInTransaction,
        PlannedFault::OutputsExceedInputs,
        PlannedFault::PrematureCoinbaseSpend,
        PlannedFault::CoinbaseRewardTooHigh,
        PlannedFault::BadMerkleRoot,
        PlannedFault::BadWitnessCommitment,
        PlannedFault::RejectedByVerifier,
    ];
}

/// A fault of [`generate_chain_with_placed_faults`](super::generate_chain_with_placed_faults),
/// several to a block if asked; a transaction it adds goes at a place drawn from the seed, not
/// always last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacedFault {
    /// One of the [`PlannedFault`]s; the block-level ones count once per block.
    Planned(PlannedFault),
    /// A transaction spending the first output of a transaction placed after it in the
    /// same block (connect stage: the coin does not exist yet).
    SpendCreatedLaterInBlock,
    /// A transaction of two inputs, the first present and the second missing (connect
    /// stage, after a spend that must be undone).
    SecondInputMissing,
    /// The coinbase repeats the previous block's, whose output is still unspent: a
    /// duplicate creation (connect stage, BIP30). Both blocks are then built without
    /// witness nor commitment, the only way a coinbase's txid can repeat. With no such
    /// previous coinbase (the first block, or a previous block that must keep its
    /// commitment), it is a [`PlacedFault::SecondInputMissing`].
    RepeatedCoinbase,
}

impl PlacedFault {
    /// Every placed fault.
    pub const ALL: [PlacedFault; 13] = [
        PlacedFault::Planned(PlannedFault::MissingCoin),
        PlacedFault::Planned(PlannedFault::DoubleSpendAcrossBlocks),
        PlacedFault::Planned(PlannedFault::DoubleSpendInBlock),
        PlacedFault::Planned(PlannedFault::DuplicateInputInTransaction),
        PlacedFault::Planned(PlannedFault::OutputsExceedInputs),
        PlacedFault::Planned(PlannedFault::PrematureCoinbaseSpend),
        PlacedFault::Planned(PlannedFault::CoinbaseRewardTooHigh),
        PlacedFault::Planned(PlannedFault::BadMerkleRoot),
        PlacedFault::Planned(PlannedFault::BadWitnessCommitment),
        PlacedFault::Planned(PlannedFault::RejectedByVerifier),
        PlacedFault::SpendCreatedLaterInBlock,
        PlacedFault::SecondInputMissing,
        PlacedFault::RepeatedCoinbase,
    ];
}
