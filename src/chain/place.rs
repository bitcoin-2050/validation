// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules a block follows for its place in the chain: the block it names before it, the difficulty,
//! the time and the version of its header, the height its coinbase writes, its lock times. They read
//! the headers before it, which the stages of the validation do not keep: they are checked here, as
//! the blocks come. So is the signature that a block of a signet carries.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_consensus::{
    AncestorHeader, BlockCheckError, BlockContext, BlockHeight, BlockRuleViolation,
    ChainParameters, HeaderCheckError, HeaderContext, NetworkParameters, UnixTimeSeconds,
    check_contextual_block, check_header, median_time_past,
};
use bitcoin2050_primitives::{BlockHash, BlockHeader, BlockView};

use super::{BatchSource, ReceivedBatch, SourceWaker};
use crate::check::{BlockPlace, is_refused_wherever_it_stands};
use crate::signet::{SignetSolutionError, check_signet_block_solution};

/// A block refused for its place in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfPlace {
    /// The height it was given for.
    pub height: u32,
    /// Its hash.
    pub block_hash: BlockHash,
    /// What is wrong.
    pub fault: PlaceFault,
}

/// What is wrong with a block in its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceFault {
    /// It does not follow the last block, whose hash this is: a fault of the source, not of the block.
    AfterAnotherBlock {
        /// The last block.
        last_block_hash: BlockHash,
    },
    /// Its header: its difficulty, its time or its version.
    Header(HeaderCheckError),
    /// A lock time that has not passed, or a coinbase that does not start with the height.
    Block(BlockRuleViolation),
    /// It does not carry the signature that its signet asks for.
    SignetSolution(SignetSolutionError),
}

impl OutOfPlace {
    /// The reason nodes give when they refuse a block for this; `None` when it is no verdict on the
    /// block.
    #[must_use]
    pub fn reject_reason(&self) -> Option<String> {
        match &self.fault {
            PlaceFault::Header(HeaderCheckError::Invalid(violation)) => {
                Some(violation.reject_reason())
            }
            PlaceFault::Block(violation) => Some(violation.reject_reason().to_owned()),
            PlaceFault::SignetSolution(error) => Some(error.reject_reason().to_owned()),
            PlaceFault::AfterAnotherBlock { .. }
            | PlaceFault::Header(HeaderCheckError::Context(_)) => None,
        }
    }
}

impl fmt::Display for OutOfPlace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "block {} at height {}: {}",
            self.block_hash, self.height, self.fault
        )
    }
}

impl std::error::Error for OutOfPlace {}

impl fmt::Display for PlaceFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlaceFault::AfterAnotherBlock { last_block_hash } => {
                write!(
                    formatter,
                    "it does not follow {last_block_hash}, the last one"
                )
            }
            PlaceFault::Header(error) => formatter.write_str(&error.explanation()),
            PlaceFault::Block(violation) => write!(formatter, "{violation}"),
            PlaceFault::SignetSolution(error) => write!(formatter, "{error}"),
        }
    }
}

/// Why [`PlacedBatches`] gives no batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacedError<SourceError> {
    /// The source could not bring one.
    Source(SourceError),
    /// A block is refused for its place.
    OutOfPlace(OutOfPlace),
}

impl<SourceError: fmt::Display> fmt::Display for PlacedError<SourceError> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlacedError::Source(error) => write!(formatter, "{error}"),
            PlacedError::OutOfPlace(refusal) => write!(formatter, "{refusal}"),
        }
    }
}

impl<SourceError: fmt::Debug + fmt::Display> std::error::Error for PlacedError<SourceError> {}

/// The batches of a source, each block checked against the blocks before it: the rules that a
/// [`ChainValidator`](super::ChainValidator) cannot check, and without which a chain is not valid.
///
/// No block may be more than two hours ahead of the clock of this machine.
///
/// A batch stops before a block that is out of place, which is refused at the next call: the blocks
/// before it are validated first, so that the first invalid block of the chain is the one named.
pub struct PlacedBatches<Source> {
    source: Source,
    places: PlaceChecker,
    refused: Option<OutOfPlace>,
}

impl<Source> fmt::Debug for PlacedBatches<Source> {
    /// Without the headers before: a chain has a million.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PlacedBatches")
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl<Source: BatchSource> PlacedBatches<Source> {
    /// The batches of `source`, whose first block follows the last of the blocks already validated:
    /// `genesis`, then those of `later_headers`, none for a chain that starts.
    #[must_use]
    pub fn after(
        genesis: &BlockHeader,
        later_headers: &[BlockHeader],
        source: Source,
        parameters: &ChainParameters,
    ) -> PlacedBatches<Source> {
        let genesis_hash = genesis.block_hash();
        let mut headers = Vec::with_capacity(later_headers.len().saturating_add(1));
        headers.push(AncestorHeader::from_header(genesis));
        for header in later_headers {
            headers.push(AncestorHeader::from_header(header));
        }
        PlacedBatches {
            source,
            places: PlaceChecker {
                network: parameters.consensus(),
                signet_challenge: parameters.signet_challenge(),
                current_time: clock(),
                genesis_hash,
                last_block_hash: later_headers
                    .last()
                    .map_or(genesis_hash, BlockHeader::block_hash),
                headers,
            },
            refused: None,
        }
    }

    /// The blocks of `received` before the first one out of place, that one kept for the next call; its
    /// refusal at once when it is the first of the batch.
    fn placed_part_of(&mut self, mut received: ReceivedBatch) -> Result<ReceivedBatch, OutOfPlace> {
        self.places.current_time = clock();
        let batch = &received.batch;
        let named_headers = batch.headers().iter().zip(batch.block_hashes());
        let mut placed_count = 0_usize;
        for ((header, block_hash), block_bytes) in named_headers.zip(batch.blocks()) {
            match self.places.check(header, *block_hash, block_bytes) {
                Ok(()) => placed_count = placed_count.saturating_add(1),
                Err(refusal) if placed_count == 0 => return Err(refusal),
                Err(refusal) => {
                    self.refused = Some(refusal);
                    break;
                }
            }
        }
        drop(received.split_off(placed_count));
        Ok(received)
    }
}

impl<Source: BatchSource> BatchSource for PlacedBatches<Source> {
    type Error = PlacedError<Source::Error>;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Self::Error>> {
        if let Some(refusal) = self.refused.take() {
            return Some(Err(PlacedError::OutOfPlace(refusal)));
        }
        let received = match self.source.next_batch()? {
            Ok(received) => received,
            Err(error) => return Some(Err(PlacedError::Source(error))),
        };
        Some(
            self.placed_part_of(received)
                .map_err(PlacedError::OutOfPlace),
        )
    }

    fn tends_while_waiting(&self) -> bool {
        self.source.tends_while_waiting()
    }

    fn tend(&mut self) {
        self.source.tend();
    }

    fn waker(&self) -> Option<SourceWaker> {
        self.source.waker()
    }
}

/// The headers of the chain so far, and what judges the next block after them.
struct PlaceChecker {
    network: &'static NetworkParameters,
    /// The script that every block of a signet must satisfy.
    signet_challenge: Option<&'static [u8]>,
    current_time: UnixTimeSeconds,
    genesis_hash: BlockHash,
    last_block_hash: BlockHash,
    /// The genesis block first.
    headers: Vec<AncestorHeader>,
}

impl PlaceChecker {
    /// Checks the block after the last one, and keeps its header.
    fn check(
        &mut self,
        header: &BlockHeader,
        block_hash: BlockHash,
        block_bytes: &[u8],
    ) -> Result<(), OutOfPlace> {
        let height = u32::try_from(self.headers.len()).unwrap_or(u32::MAX);
        self.check_at(height, header, block_hash, block_bytes)
            .map_err(|fault| OutOfPlace {
                height,
                block_hash,
                fault,
            })?;
        self.headers.push(AncestorHeader::from_header(header));
        self.last_block_hash = block_hash;
        Ok(())
    }

    fn check_at(
        &self,
        height: u32,
        header: &BlockHeader,
        block_hash: BlockHash,
        block_bytes: &[u8],
    ) -> Result<(), PlaceFault> {
        if header.previous_block_hash != self.last_block_hash {
            return Err(PlaceFault::AfterAnotherBlock {
                last_block_hash: self.last_block_hash,
            });
        }
        check_header(header, &self.context_before(height)).map_err(PlaceFault::Header)?;
        // A block that does not decode is refused by the validation, which says why.
        let Ok(block) = BlockView::decode_exact(block_bytes) else {
            return Ok(());
        };
        let placed = self
            .check_block(&block, height)
            .and_then(|()| self.check_signet_solution(&block, block_hash));
        let place = BlockPlace::new(self.network.network(), height);
        if placed.is_err() && is_refused_wherever_it_stands(place, &block, block_bytes.len()) {
            // The validation refuses it, and names that rule: nodes check it first. The fault may be
            // of this copy alone, its transactions changed on the way, and not of the block.
            return Ok(());
        }
        placed
    }

    fn check_block(&self, block: &BlockView<'_>, height: u32) -> Result<(), PlaceFault> {
        let parent_median_time = median_time_past(&self.context_before(height))
            .map_err(|error| PlaceFault::Header(HeaderCheckError::Context(error)))?;
        let context = BlockContext {
            network: self.network,
            height: BlockHeight::new(height),
            block_time: UnixTimeSeconds::new(i64::from(block.header.time)),
            parent_median_time_past: Some(UnixTimeSeconds::new(i64::from(parent_median_time))),
        };
        check_contextual_block(block, &context).map_err(fault_of_block)
    }

    /// The signature of the block, when its chain is a signet.
    fn check_signet_solution(
        &self,
        block: &BlockView<'_>,
        block_hash: BlockHash,
    ) -> Result<(), PlaceFault> {
        let Some(challenge) = self.signet_challenge else {
            return Ok(());
        };
        let identified = block.to_identified_block();
        check_signet_block_solution(identified.block(), block_hash, self.genesis_hash, challenge)
            .map_err(PlaceFault::SignetSolution)
    }

    /// What the block at `height` is judged with: the headers before it.
    fn context_before(&self, height: u32) -> HeaderContext<'_, [AncestorHeader]> {
        HeaderContext {
            network: self.network,
            parent_height: BlockHeight::new(height.saturating_sub(1)),
            ancestry: self.headers.as_slice(),
            current_time: self.current_time,
        }
    }
}

/// The clock of the machine, in seconds since the Unix epoch: no block may be far ahead of it.
fn clock() -> UnixTimeSeconds {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    UnixTimeSeconds::new(i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX))
}

/// The rule that a block breaks, or what the headers before it lack to judge it, which is no fault of
/// the block.
fn fault_of_block(error: BlockCheckError) -> PlaceFault {
    match error {
        BlockCheckError::Invalid(violation) => PlaceFault::Block(violation),
        BlockCheckError::Context(missing) => PlaceFault::Header(HeaderCheckError::Context(missing)),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_consensus::{
        AncestorHeader, BlockCheckError, BlockHeight, ChainParameters, ContextError,
        check_proof_of_work_of_hash,
    };
    use bitcoin2050_primitives::{
        Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount,
        Transaction, TransactionEncoding, TransactionInput, TransactionOutput, Witness,
    };
    use bitcoin2050_script::{InputError, ScriptError};

    use std::convert::Infallible;

    use bitcoin2050_consensus::UnixTimeSeconds;

    use super::{OutOfPlace, PlaceChecker, PlaceFault, PlacedBatches, clock, fault_of_block};
    use crate::chain::{BatchSource, BlockBatch, ReceivedBatch};
    use crate::check::WITNESS_COMMITMENT_HEADER;
    use crate::signet::SignetSolutionError;

    const OP_TRUE: u8 = 0x51;
    const OP_FALSE: u8 = 0x00;
    /// The easiest target, one hash in two.
    const REGTEST_BITS: u32 = 0x207f_ffff;
    const GENESIS_TIME: u32 = 1_700_000_000;

    fn mined(mut header: BlockHeader) -> BlockHeader {
        let network = ChainParameters::REGTEST.consensus();
        while check_proof_of_work_of_hash(header.block_hash(), header.bits, network).is_err() {
            header.nonce += 1;
        }
        header
    }

    fn header_after(previous_block_hash: BlockHash, time: u32) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            previous_block_hash,
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([0; 32])),
            time,
            bits: REGTEST_BITS,
            nonce: 0,
        }
    }

    /// The block of height 1 after `genesis`, with its witness commitment and no signature.
    fn first_block(genesis: &BlockHeader) -> Block {
        // The coinbase is alone: its place in the witness tree is zero, and so is the reserved value.
        let witness_root_and_reserved_value = [0; 64];
        let committed = Hash256::double_sha256(&witness_root_and_reserved_value);
        let commitment = [WITNESS_COMMITMENT_HEADER.as_slice(), committed.as_bytes()].concat();
        let coinbase = Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint::NULL,
                script_sig: vec![OP_TRUE, OP_TRUE],
                sequence: u32::MAX,
                witness: Witness::from_items(vec![vec![0; 32]]),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: commitment.into(),
            }],
            lock_time: 0,
        };
        let mut block = Block {
            header: header_after(genesis.block_hash(), GENESIS_TIME + 600),
            transactions: vec![coinbase],
        };
        block.header.merkle_root = block.compute_merkle_root().root();
        block.header = mined(block.header);
        block
    }

    /// What the check of the first block answers on a chain whose blocks must satisfy `challenge`.
    fn verdict_under(challenge: Option<&'static [u8]>) -> Result<(), OutOfPlace> {
        let genesis = header_after(BlockHash::default(), GENESIS_TIME);
        let block = first_block(&genesis);
        let mut places = PlaceChecker {
            network: ChainParameters::REGTEST.consensus(),
            signet_challenge: challenge,
            current_time: clock(),
            genesis_hash: genesis.block_hash(),
            last_block_hash: genesis.block_hash(),
            headers: vec![AncestorHeader::from_header(&genesis)],
        };
        let block_bytes = block.encode(TransactionEncoding::WithWitness);
        places.check(&block.header, block.block_hash(), &block_bytes)
    }

    /// A chain that is not a signet asks nothing, and a challenge that anybody satisfies takes the
    /// block without a signature.
    #[test]
    fn neutral_a_block_outside_a_signet_needs_no_signature() {
        assert_eq!(verdict_under(None), Ok(()));
        assert_eq!(verdict_under(Some(&[OP_TRUE])), Ok(()));
    }

    /// The files of a signet are not valid when one block does not carry what the challenge asks.
    #[test]
    fn breaking_a_block_that_does_not_satisfy_its_signet_is_refused() {
        let refusal = verdict_under(Some(&[OP_FALSE])).unwrap_err();
        assert_eq!(
            refusal.reject_reason().as_deref(),
            Some("bad-signet-blksig")
        );
        assert_eq!(refusal.height, 1);
        let unsatisfied =
            SignetSolutionError::ChallengeNotSatisfied(InputError::Script(ScriptError::EvalFalse));
        assert_eq!(refusal.fault, PlaceFault::SignetSolution(unsatisfied));
    }

    /// A source that has nothing more to give.
    struct NothingMore;

    impl BatchSource for NothingMore {
        type Error = Infallible;

        fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Infallible>> {
            None
        }
    }

    /// The clock is read at each batch: a program started long ago, here at the first second of
    /// 1970, takes a block of today. Read once, at the start, the clock would have it refuse every
    /// block made more than two hours after it started.
    #[test]
    fn derived_a_block_of_today_is_placed_by_a_program_started_long_ago() {
        let genesis = header_after(BlockHash::default(), GENESIS_TIME);
        let block = first_block(&genesis);
        let mut placed =
            PlacedBatches::after(&genesis, &[], NothingMore, &ChainParameters::REGTEST);
        placed.places.current_time = UnixTimeSeconds::new(0);
        let mut batch = BlockBatch::starting_at(1);
        batch
            .push(block.encode(TransactionEncoding::WithWitness))
            .unwrap();

        let placed_part = placed.placed_part_of(batch.into()).unwrap();

        assert_eq!(placed_part.batch.len(), 1);
        assert!(placed.places.current_time > UnixTimeSeconds::new(i64::from(GENESIS_TIME)));
    }

    /// Without the times of the blocks before, nothing is said of the block: there is no reason to refuse it, and the
    /// message says what is missing.
    #[test]
    fn neutral_a_block_that_cannot_be_judged_is_refused_for_no_rule() {
        let height = 800_000;
        let missing = ContextError::MissingParentMedianTime {
            height: BlockHeight::new(height),
        };
        let not_judged = OutOfPlace {
            height,
            block_hash: BlockHash::default(),
            fault: fault_of_block(BlockCheckError::Context(missing)),
        };
        assert_eq!(not_judged.reject_reason(), None);
        assert!(
            not_judged.to_string().ends_with(&missing.to_string()),
            "{not_judged}"
        );
    }
}
