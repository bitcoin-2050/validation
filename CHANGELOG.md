# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Applies the rules of Bitcoin to whole blocks and whole chains, on all the cores of a machine, and keeps the coins they leave.

### From the files of a node

- Validate the chain that a node keeps in its block files, and get the unspent coins in memory: `validate_block_files`.
- Do the same with the coins in a set of your choice, on the disk for instance: `validate_block_files_into`.
- Stop at the chain with the most work, or at a block that you name: `ChainEnd`, `ChainTip`.
- Know where the chain ends, and how many blocks nothing links to it: `ValidatedFiles`.
- Order the blocks of the files, and read them in batches, for a program of yours: `plan_chain`, `ChainPlan`, `BatchReader`.
- Check the proof of work of the blocks that are off the chain: `check_off_chain_headers`.

### Blocks that arrive

- Validate a chain batch after batch, from its first block: `ChainValidator::starting_at_genesis`.
- Go on from a chain that is already validated: `ChainValidator::resuming`, `BlockTimes`.
- Bring the blocks from where you like: `BatchSource`, `BlockBatch`, `ReceivedBatch`, `BatchLimits`.
- Check each block against the headers before it, as it comes: `PlacedBatches`.
- Keep each batch once it is valid: `ValidatedBatchStore`, `ChainValidator::validate_every_batch_into`.
- Validate one batch at a time, on every thread or on yours alone: `ChainValidator::validate_batch`, `ChainValidator::validate_batch_on_this_thread`.

### A few blocks

- Validate blocks one after the other, on one thread: `validate_sequentially`, `ChainSegment`.
- Validate them on several threads, with the same verdict: `validate_in_pipeline`, `PipelineOptions`.
- Undo blocks, with the records that you asked to keep: `disconnect_blocks`, `UndoRecord`, `UndoRetention`.
- Spare what was done before: headers validated, blocks decoded or checked on receipt: `ChainSegment::with_validated_headers`, `DecodedBlocks`, `ReceiptChecks`.
- Tell a copy that was changed on the way from the block itself: `check_block_mutation`, `check_view_mutation`.
- Check a block alone, without its coins, from its bytes or decoded: `check_block_at`, `check_block_after_receipt`, `check_decoded_block`.
- Verify a block with the coins that it spends, by parts if you like: `verify_transactions`, `finish_block_verification`, `ConnectedBlock`.

### Rules of a block

- Its header has its proof of work: `CheckError::ProofOfWork`.
- Its Merkle root is that of its transactions, and none is repeated: `CheckError::MerkleRootMismatch`, `CheckError::MutatedMerkleTree`.
- It has one coinbase, the first transaction: `CheckError::FirstTransactionNotCoinbase`, `CheckError::SecondCoinbase`.
- It commits to its witnesses (BIP141): `CheckError::WitnessCommitmentMismatch`, `CheckError::UnexpectedWitness`, `witness_commitment_of`.
- Its size, its weight and its signature operations are within the limits: `CheckError::SizeLimits`, `CheckError::WeightTooHigh`, `VerifyError::SigOpCostTooHigh`.
- Its coinbase takes no more than the subsidy and the fees: `VerifyError::CoinbaseRewardTooHigh`.

### Rules of its transactions

- Each has inputs and outputs, possible amounts, and spends no output twice: `check_transaction`, `TransactionFault`.
- Each coin spent exists, and is spent once: `BlockError::Connect`.
- No unspent coin is made again, but in the two old blocks that did so (BIP30): `coinbase_creation_rule`.
- None pays more than it spends, nor spends a coinbase too early: `check_amounts`, `COINBASE_MATURITY_BLOCKS`.
- The relative lock times have passed (BIP68): `SequenceLocks`.
- The scripts pass under the rules of the block, from P2SH (BIP16) to taproot (BIP341, BIP342): `ScriptVerifier`, `CheckedBlock::script_flags`.

### Rules of its place in the chain

- It follows the last block, with the difficulty, the time and the version that its height asks for: `PlaceFault::Header`.
- Its coinbase starts with its height (BIP34), and its lock times have passed (BIP113): `PlaceFault::Block`.
- On a signet, it carries the signature that the challenge asks for (BIP325): `check_signet_block_solution`.
- Read and write the signature of a signet block, and build the transactions that it signs: `decode_solution`, `encode_solution`, `signet_transactions`.

### Refusals

- Know the first invalid block, and why, by the reason that nodes give: `BlockFailure`, `BlockError::reject_reason`, `InvalidBlock`.
- Get the refused block for your records, whatever brought it: `FeedError::refused_block`, `RefusedBlock`.
- Know whether to remember the block as invalid, or to try another copy or another moment: `RefusedBlock::scope`, `RefusalScope`.
- Tell a fault of the program, a thread or a store from a verdict on a block: `ExecutionError`, `ExecutionError::leaves_the_set_unknown`.

### Sets of coins

- Keep the coins in memory, in one table or in shards that several threads work on: `PreparedSet`, `PreparedSet::new_in_shards`.
- Go through the coins that a chain leaves: `PreparedSet::coins`, `PreparedSet::coins_of_strand`.
- Use any store of `bitcoin2050-utxo-store`: `OrderedStore`.
- Bring a set of your own: `OrderedSet`, `ConnectedTogether`, `Crew`.
- Build a cache of coins over a larger set, and move coins between the two: `PreparedSet::take_in`, `PreparedSet::move_all_into`, `CoinsBeneath`.
- Connect several blocks to a set at once, and take them back: `PreparedSet::link`, `PreparedSet::unlink`, `BlocksToLink`.
- Estimate the memory that a set takes: `PreparedSet::table_bytes`, `PreparedSet::script_heap_bytes`, `script_heap_bytes_of`.
- Hash the outpoints of a block once for several sets that share a salt: `KeyPreparer`, `KeyedOutPoints`, `OutPointSet`.

### Scripts, threads and times

- Judge the scripts with a verifier of your own, or not at all: `InputVerifier`, `NoScriptVerification`.
- Count the inputs whose scripts passed: `ScriptVerifier::counts`, `VerifierCounts`.
- Choose the number of threads, and bound the blocks held in memory: `PipelineOptions::with_threads`, `PipelineOptions::window_blocks`.
- Wake the other threads only for blocks whose scripts are worth it: `ChainValidator::validate_batch_on_this_thread_while_cheap`.
- Know where the time went, stage by stage: `StageTimes`, `FeedTimes`, `ExecutionReport`.

### Tests and limits

- Draw chains from a seed for the tests of your program, with the feature `test-support`.
- A `ChainValidator` does not see the headers before a block: give it its blocks through `PlacedBatches`.
- `validate_sequentially` and `validate_in_pipeline` leave you the rules that need these headers: `bitcoin2050-consensus` has them.
- A `ChainValidator` only goes forward: to follow another branch, undo the blocks and open another one with `ChainValidator::resuming`.
- Rust 1.89 or later, on Linux, macOS and Windows. No `unsafe` code in this crate; the curve is a C library, so a C compiler has to be there.
