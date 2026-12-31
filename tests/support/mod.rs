// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Small regtest chains with real signatures and real proof of work, written to block files as
//! nodes write them. They are built with rust-bitcoin, so that an error of this crate cannot hide
//! in its own test data.

#![allow(
    dead_code,
    reason = "each test file includes this module and uses part of it"
)]

pub(crate) mod rare_spend;
mod test_folders;

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use bitcoin::block::{Header, Version};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::hashes::Hash;
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{All, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    Amount, Block, CompactTarget, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Witness, absolute, opcodes, transaction,
};
use bitcoin2050_block_files::{BlockDirectory, NetworkMagic, ObfuscationKey, encode_record};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::{Coin, OutPoint as StoreOutPoint};
use bitcoin2050_validation::PipelineOptions;
use bitcoin2050_validation::chain::{BatchLimits, ChainTip, FeedError};
use bitcoin2050_validation::from_files::{
    BlockFilesError, ChainEnd, FilesToValidate, ValidatedFiles, validate_block_files,
};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::verify::InputVerifier;

/// The easiest target of regtest.
const REGTEST_BITS: u32 = 0x207f_ffff;
/// Regtest's subsidy before its first halving at 150.
pub(crate) const SUBSIDY_SATS: u64 = 5_000_000_000;
/// The fee of the generated spends.
pub(crate) const FEE_SATS: u64 = 10_000;
/// Blocks between two regtest blocks' times, in seconds.
const BLOCK_SPACING_SECONDS: u32 = 600;
/// The obfuscation key of the test block files: not zero, so that the reading path
/// removes it.
const OBFUSCATION_KEY: [u8; 8] = [0x5a, 0x17, 0xc3, 0x09, 0xee, 0x41, 0x72, 0x9d];
/// The version of the generated blocks: the top bits of BIP9.
const BLOCK_VERSION: i32 = 0x2000_0000;
/// The size of the witness reserved value of the coinbase (BIP141).
const WITNESS_RESERVED_VALUE_BYTES: usize = 32;
/// The first bytes of a witness commitment output's push (BIP141).
const WITNESS_COMMITMENT_HEADER: [u8; 4] = [0xaa, 0x21, 0xa9, 0xed];

/// What a coinbase of the chain claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoinbaseClaim {
    /// The subsidy, no more.
    Subsidy,
    /// The subsidy plus one satoshi: `bad-cb-amount` when no fee covers it.
    OneSatoshiTooMany,
}

/// A regtest chain, genesis first, whose coinbases pay one key.
pub(crate) struct RegtestChain {
    pub(crate) blocks: Vec<Block>,
    secp: Secp256k1<All>,
    secret_key: SecretKey,
    public_key: CompressedPublicKey,
    /// Every output created so far, for signing its spends.
    outputs: BTreeMap<OutPoint, TxOut>,
}

impl RegtestChain {
    /// The regtest genesis block alone.
    pub(crate) fn new() -> RegtestChain {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[0x21; 32]).unwrap();
        let public_key = CompressedPublicKey(secret_key.public_key(&secp));
        RegtestChain {
            blocks: vec![genesis_block(Network::Regtest)],
            secp,
            secret_key,
            public_key,
            outputs: BTreeMap::new(),
        }
    }

    /// The height of the last block.
    pub(crate) fn tip_height(&self) -> u32 {
        u32::try_from(self.blocks.len() - 1).unwrap()
    }

    /// The tip as the assembly names it.
    pub(crate) fn tip(&self) -> ChainTip {
        chain_tip_of(&self.blocks[self.blocks.len() - 1], self.tip_height())
    }

    /// The script every coinbase pays: P2WPKH, a usual form.
    pub(crate) fn key_script(&self) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&self.public_key.wpubkey_hash())
    }

    /// `<key> OP_CHECKSIG` inside P2WSH: nobody writes that, so it has no usual form and is run.
    pub(crate) fn rare_witness_script(&self) -> ScriptBuf {
        Builder::new()
            .push_slice(self.public_key.to_bytes())
            .push_opcode(opcodes::all::OP_CHECKSIG)
            .into_script()
    }

    /// The coinbase output of the block at `height`.
    pub(crate) fn coinbase_outpoint(&self, height: u32) -> OutPoint {
        let height_index = usize::try_from(height).unwrap();
        OutPoint {
            txid: self.blocks[height_index].txdata[0].compute_txid(),
            vout: 0,
        }
    }

    /// Mines `height` blocks of a coinbase alone.
    pub(crate) fn mine_empty_blocks(&mut self, count: u32) {
        for _ in 0..count {
            self.mine(Vec::new(), CoinbaseClaim::Subsidy);
        }
    }

    /// Mines a block of a coinbase then `transactions`, on the tip, and returns it.
    pub(crate) fn mine(&mut self, transactions: Vec<Transaction>, claim: CoinbaseClaim) -> Block {
        let block = self.block_on_tip(transactions, claim);
        self.record_outputs(&block);
        self.blocks.push(block.clone());
        block
    }

    /// A block on the tip, not added to the chain: for a stale branch.
    pub(crate) fn block_on_tip(
        &self,
        transactions: Vec<Transaction>,
        claim: CoinbaseClaim,
    ) -> Block {
        let height = self.tip_height() + 1;
        let previous = &self.blocks[self.blocks.len() - 1];
        let reward_sats = match claim {
            CoinbaseClaim::Subsidy => SUBSIDY_SATS,
            CoinbaseClaim::OneSatoshiTooMany => SUBSIDY_SATS + 1,
        };
        let coinbase = self.coinbase(height, reward_sats);
        let mut txdata = vec![coinbase];
        txdata.extend(transactions);
        let time = previous.header.time + BLOCK_SPACING_SECONDS;
        build_block(previous.block_hash(), time, txdata)
    }

    fn record_outputs(&mut self, block: &Block) {
        for transaction in &block.txdata {
            let txid = transaction.compute_txid();
            for (vout, output) in transaction.output.iter().enumerate() {
                let outpoint = OutPoint {
                    txid,
                    vout: u32::try_from(vout).unwrap(),
                };
                self.outputs.insert(outpoint, output.clone());
            }
        }
    }

    /// A coinbase at `height` claiming `reward_sats`, with BIP34's height and an `OP_0`;
    /// `build_block` adds its witness commitment.
    fn coinbase(&self, height: u32, reward_sats: u64) -> Transaction {
        let script_sig = Builder::new()
            .push_int(i64::from(height))
            .push_opcode(opcodes::OP_0)
            .into_script();
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig,
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[[0_u8; WITNESS_RESERVED_VALUE_BYTES]]),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(reward_sats),
                script_pubkey: self.key_script(),
            }],
        }
    }

    /// A transaction spending `spent` (outputs of this chain paying the key, P2WPKH, or
    /// the P2WSH script that is run) to `outputs`, every input signed.
    pub(crate) fn spend(&self, spent: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
        self.signed(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: spent
                .iter()
                .map(|outpoint| TxIn {
                    previous_output: *outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs,
        })
    }

    /// Spends the coinbase of the block at `coinbase_height` into one output, once `lock_time` has
    /// passed.
    pub(crate) fn locked_spend(
        &self,
        coinbase_height: u32,
        lock_time: absolute::LockTime,
        amount_sats: u64,
    ) -> Transaction {
        let outputs = vec![self.output_to_key(amount_sats)];
        let mut spending = self.spend(&[self.coinbase_outpoint(coinbase_height)], outputs);
        spending.lock_time = lock_time;
        spending.input[0].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
        self.signed(spending)
    }

    /// `spending` with every input signed, whatever its witnesses were.
    pub(crate) fn signed(&self, mut spending: Transaction) -> Transaction {
        let mut witnesses = Vec::new();
        for (input_index, input) in spending.input.iter().enumerate() {
            let spent_output = &self.outputs[&input.previous_output];
            witnesses.push(self.witness_for(&spending, input_index, spent_output));
        }
        for (input, witness) in spending.input.iter_mut().zip(witnesses) {
            input.witness = witness;
        }
        spending
    }

    fn witness_for(&self, spending: &Transaction, input_index: usize, spent: &TxOut) -> Witness {
        let mut cache = SighashCache::new(spending);
        let witness_script = self.rare_witness_script();
        let is_rare = spent.script_pubkey == ScriptBuf::new_p2wsh(&witness_script.wscript_hash());
        let sighash = if is_rare {
            cache
                .p2wsh_signature_hash(
                    input_index,
                    &witness_script,
                    spent.value,
                    EcdsaSighashType::All,
                )
                .unwrap()
        } else {
            cache
                .p2wpkh_signature_hash(
                    input_index,
                    &spent.script_pubkey,
                    spent.value,
                    EcdsaSighashType::All,
                )
                .unwrap()
        };
        let message = Message::from_digest(sighash.to_byte_array());
        let signature = self.secp.sign_ecdsa(&message, &self.secret_key);
        let mut signature_bytes = signature.serialize_der().to_vec();
        signature_bytes.push(u8::try_from(EcdsaSighashType::All.to_u32()).unwrap());
        if is_rare {
            Witness::from_slice(&[signature_bytes, witness_script.to_bytes()])
        } else {
            Witness::from_slice(&[signature_bytes, self.public_key.to_bytes().to_vec()])
        }
    }

    /// An output of `amount_sats` paying the key.
    pub(crate) fn output_to_key(&self, amount_sats: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: self.key_script(),
        }
    }

    /// An output of `amount_sats` paying the P2WSH script that is run.
    pub(crate) fn output_to_rare_script(&self, amount_sats: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: ScriptBuf::new_p2wsh(&self.rare_witness_script().wscript_hash()),
        }
    }
}

/// A block of `txdata` on `previous_hash`, with its witness commitment, Merkle root and
/// a nonce that meets regtest's target.
pub(crate) fn build_block(
    previous_hash: bitcoin::BlockHash,
    time: u32,
    mut txdata: Vec<Transaction>,
) -> Block {
    add_witness_commitment(&mut txdata);
    mine_again(Block {
        header: Header {
            version: Version::from_consensus(BLOCK_VERSION),
            prev_blockhash: previous_hash,
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        },
        txdata,
    })
}

/// `block`, changed since it was mined: its Merkle root, then a nonce that meets its target.
pub(crate) fn mine_again(mut block: Block) -> Block {
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while !block.header.target().is_met_by(block.block_hash()) {
        block.header.nonce += 1;
    }
    block
}

/// Adds the coinbase output committing to the block's witnesses (BIP141).
fn add_witness_commitment(txdata: &mut [Transaction]) {
    let probe = Block {
        header: genesis_block(Network::Regtest).header,
        txdata: txdata.to_vec(),
    };
    let witness_root = probe.witness_root().unwrap();
    let reserved_value = [0_u8; WITNESS_RESERVED_VALUE_BYTES];
    let commitment = Block::compute_witness_commitment(&witness_root, &reserved_value);
    let mut pushed = WITNESS_COMMITMENT_HEADER.to_vec();
    pushed.extend_from_slice(commitment.as_byte_array());
    let script_pubkey = Builder::new()
        .push_opcode(opcodes::all::OP_RETURN)
        .push_slice(PushBytesBuf::try_from(pushed).unwrap())
        .into_script();
    txdata[0].output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey,
    });
}

/// The same block with a byte of its transaction at `transaction_position`'s first
/// signature flipped, everything recomputed around it (commitment, root, nonce): only
/// the signature is wrong.
pub(crate) fn with_altered_signature(block: &Block, transaction_position: usize) -> Block {
    let mut txdata = block.txdata.clone();
    txdata[0].output.pop();
    let input = &mut txdata[transaction_position].input[0];
    let mut items: Vec<Vec<u8>> = input.witness.iter().map(<[u8]>::to_vec).collect();
    // A byte inside the DER `r` value: the encoding stays valid, the signature does not.
    items[0][10] ^= 0x01;
    input.witness = Witness::from_slice(&items);
    build_block(block.header.prev_blockhash, block.header.time, txdata)
}

/// The assembly's tip for `block` at `height`.
pub(crate) fn chain_tip_of(block: &Block, height: u32) -> ChainTip {
    ChainTip {
        height,
        block_hash: our_block_hash(block.block_hash()),
    }
}

/// The block hash of rust-bitcoin as ours.
pub(crate) fn our_block_hash(block_hash: bitcoin::BlockHash) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes(block_hash.to_byte_array()))
}

/// A directory removed when dropped.
pub(crate) struct TestDirectory {
    pub(crate) path: PathBuf,
}

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

impl TestDirectory {
    pub(crate) fn new(name: &str) -> TestDirectory {
        let number = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = test_folders::own_folder().join(format!(
            "bitcoin2050-validation-{}-{name}-{number}",
            std::process::id()
        ));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TestDirectory { path }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        // A temporary directory that cannot be removed fails no test: the system's
        // temporary space is cleaned anyway.
        let _left_behind = std::fs::remove_dir_all(&self.path);
    }
}

/// Writes `blocks`, in this order, into `blk00000.dat` of `directory`, masked by `xor.dat`.
pub(crate) fn write_block_files(directory: &Path, blocks: &[&Block]) {
    let mut file_bytes = Vec::new();
    for block in blocks {
        let block_bytes = bitcoin::consensus::serialize(*block);
        file_bytes.extend(encode_record(NetworkMagic::REGTEST, &block_bytes).unwrap());
    }
    let key = ObfuscationKey::from_bytes(OBFUSCATION_KEY);
    key.apply(&mut file_bytes, 0);
    std::fs::write(directory.join("xor.dat"), OBFUSCATION_KEY).unwrap();
    std::fs::write(directory.join("blk00000.dat"), file_bytes).unwrap();
}

pub(crate) fn options(thread_count: usize) -> PipelineOptions {
    PipelineOptions::with_threads(NonZeroUsize::new(thread_count).unwrap())
}

/// The chain validated from `blocks`, written to files in that order, up to `tip`; in small batches,
/// so that a short chain spans several of them.
pub(crate) fn validate_files_of(
    blocks: &[&Block],
    end: impl Into<ChainEnd>,
    verifier: &dyn InputVerifier,
    thread_count: usize,
) -> Result<ValidatedFiles, FeedError<BlockFilesError>> {
    let temporary = TestDirectory::new("blocks");
    write_block_files(&temporary.path, blocks);
    let directory = BlockDirectory::open(&temporary.path, NetworkMagic::REGTEST).unwrap();
    let files = FilesToValidate {
        directory: &directory,
        parameters: &ChainParameters::REGTEST,
        end: end.into(),
        batch_limits: BatchLimits {
            target_bytes: 4_096,
            max_blocks: 16,
        },
    };
    validate_block_files(&files, verifier, options(thread_count))
}

/// A coin as the tests compare them: outpoint, then height, coinbase flag, amount, script.
pub(crate) type CoinEntry = (([u8; 32], u32), (u32, bool, u64, Vec<u8>));

/// The coins of `set`, in outpoint order.
pub(crate) fn coins_of(set: &PreparedSet) -> Vec<CoinEntry> {
    let mut coins = Vec::new();
    for (outpoint, coin) in set.coins() {
        coins.push(coin_entry(outpoint, coin));
    }
    coins.sort();
    coins
}

pub(crate) fn coin_entry(outpoint: &StoreOutPoint, coin: &Coin) -> CoinEntry {
    (
        (outpoint.txid, outpoint.output_index),
        (
            coin.height,
            coin.is_coinbase,
            coin.amount_sats,
            coin.script_pubkey.to_vec(),
        ),
    )
}

/// The coins `blocks` leave, genesis first: every output but those of the genesis block and those
/// that can never be spent, less the spent ones, in outpoint order.
pub(crate) fn expected_coins(blocks: &[Block]) -> Vec<CoinEntry> {
    let mut coins = BTreeMap::new();
    for (height, block) in blocks.iter().enumerate().skip(1) {
        for (position, transaction) in block.txdata.iter().enumerate() {
            let is_coinbase = position == 0;
            if !is_coinbase {
                for input in &transaction.input {
                    let spent = (
                        input.previous_output.txid.to_byte_array(),
                        input.previous_output.vout,
                    );
                    coins.remove(&spent).unwrap();
                }
            }
            let txid = transaction.compute_txid().to_byte_array();
            for (vout, output) in transaction.output.iter().enumerate() {
                if output.script_pubkey.is_op_return() {
                    continue;
                }
                coins.insert(
                    (txid, u32::try_from(vout).unwrap()),
                    (
                        u32::try_from(height).unwrap(),
                        is_coinbase,
                        output.value.to_sat(),
                        output.script_pubkey.to_bytes(),
                    ),
                );
            }
        }
    }
    coins.into_iter().collect()
}

/// A chain of 101 empty blocks: the coinbase of block 1 is mature at 101, so the next
/// block may spend it.
pub(crate) fn mature_chain() -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(101);
    chain
}

/// Every block of `chain`, genesis first, as the file writer takes them.
pub(crate) fn all_blocks(chain: &RegtestChain) -> Vec<&Block> {
    chain.blocks.iter().collect()
}

/// A mature chain with a coin paying the P2WSH script that is run (block 102), spent at block 103.
pub(crate) fn chain_spending_a_rare_script() -> RegtestChain {
    let mut chain = mature_chain();
    let to_rare = chain.spend(
        &[chain.coinbase_outpoint(1)],
        vec![chain.output_to_rare_script(SUBSIDY_SATS - FEE_SATS)],
    );
    let txid = to_rare.compute_txid();
    chain.mine(vec![to_rare], CoinbaseClaim::Subsidy);
    let from_rare = chain.spend(
        &[OutPoint { txid, vout: 0 }],
        vec![chain.output_to_key(SUBSIDY_SATS - 2 * FEE_SATS)],
    );
    chain.mine(vec![from_rare], CoinbaseClaim::Subsidy);
    chain
}
