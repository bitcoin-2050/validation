// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A regtest chain whose coins all pay one key (P2WPKH), every input signed: what a block costs to
//! validate is mostly its signatures. Made with rust-bitcoin, always the same.

use std::collections::VecDeque;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::OP_0;
use bitcoin::script::Builder;
use bitcoin::secp256k1::{All, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Witness, consensus,
};

use crate::support::build_block;

/// Seconds between two blocks.
const BLOCK_SPACING_SECONDS: u32 = 600;
/// What the coinbase of block 1 claims, and every other coin comes from. The next ones claim nothing.
const FUNDING_SATS: u64 = 5_000_000_000;
/// A coinbase is spent in the hundredth block after its own.
const BLOCKS_TO_MATURITY: usize = 100;
/// What each transaction pays.
const FEE_SATS: u64 = 200;
const WITNESS_RESERVED_VALUE: [u8; 32] = [0; 32];

/// A coin of the chain, not spent yet.
struct UnspentCoin {
    outpoint: OutPoint,
    amount_sats: u64,
}

/// The chain, from block 1 on, and what the next block needs.
pub(crate) struct SignedChain {
    /// The encoded blocks, block 1 first.
    pub(crate) blocks: Vec<Vec<u8>>,
    tip: Block,
    /// The oldest first: a transaction spends the coins that waited the longest.
    unspent: VecDeque<UnspentCoin>,
    secp: Secp256k1<All>,
    secret_key: SecretKey,
    public_key: CompressedPublicKey,
}

impl SignedChain {
    /// A chain with `coin_count` coins ready to be spent.
    pub(crate) fn with_coins(coin_count: usize) -> SignedChain {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[0x21; 32]).unwrap();
        let public_key = CompressedPublicKey(secret_key.public_key(&secp));
        let mut chain = SignedChain {
            blocks: Vec::new(),
            tip: genesis_block(Network::Regtest),
            unspent: VecDeque::new(),
            secp,
            secret_key,
            public_key,
        };
        chain.mine(FUNDING_SATS, Vec::new());
        chain.unspent.push_back(UnspentCoin {
            outpoint: OutPoint::new(chain.tip.txdata[0].compute_txid(), 0),
            amount_sats: FUNDING_SATS,
        });
        for _ in 1..BLOCKS_TO_MATURITY {
            chain.mine(0, Vec::new());
        }
        let split = chain.signed_transaction(1, coin_count);
        chain.mine(0, vec![split]);
        chain
    }

    /// Adds a block of `transaction_count` transactions of two inputs and two outputs.
    pub(crate) fn mine_spending(&mut self, transaction_count: usize) {
        let mut transactions = Vec::with_capacity(transaction_count);
        for _ in 0..transaction_count {
            transactions.push(self.signed_transaction(2, 2));
        }
        self.mine(0, transactions);
    }

    pub(crate) fn tip_weight_units(&self) -> u64 {
        self.tip.weight().to_wu()
    }

    fn mine(&mut self, claimed_sats: u64, transactions: Vec<Transaction>) {
        let mut txdata = vec![self.coinbase(claimed_sats)];
        txdata.extend(transactions);
        let time = self.tip.header.time + BLOCK_SPACING_SECONDS;
        self.tip = build_block(self.tip.block_hash(), time, txdata);
        self.blocks.push(consensus::serialize(&self.tip));
    }

    /// The coinbase of the next block, its height first (BIP34).
    fn coinbase(&self, claimed_sats: u64) -> Transaction {
        let height = i64::try_from(self.blocks.len() + 1).unwrap();
        let input = TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new()
                .push_int(height)
                .push_opcode(OP_0)
                .into_script(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[WITNESS_RESERVED_VALUE]),
        };
        self.transaction(vec![input], vec![claimed_sats])
    }

    /// Spends the `input_count` oldest coins into `output_count` equal ones, which wait in turn.
    fn signed_transaction(&mut self, input_count: usize, output_count: usize) -> Transaction {
        let spent: Vec<UnspentCoin> = self.unspent.drain(..input_count).collect();
        let mut inputs = Vec::with_capacity(input_count);
        for coin in &spent {
            inputs.push(TxIn {
                previous_output: coin.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            });
        }
        let spent_sats: u64 = spent.iter().map(|coin| coin.amount_sats).sum();
        let output_sats = (spent_sats - FEE_SATS) / u64::try_from(output_count).unwrap();
        let unsigned = self.transaction(inputs, vec![output_sats; output_count]);
        let signed = self.signed(unsigned, &spent);
        let txid = signed.compute_txid();
        for (output_index, _) in (0..).zip(&signed.output) {
            self.unspent.push_back(UnspentCoin {
                outpoint: OutPoint::new(txid, output_index),
                amount_sats: output_sats,
            });
        }
        signed
    }

    fn signed(&self, unsigned: Transaction, spent: &[UnspentCoin]) -> Transaction {
        let mut cache = SighashCache::new(unsigned);
        for (input_index, coin) in spent.iter().enumerate() {
            let hash = cache.p2wpkh_signature_hash(
                input_index,
                &self.key_script(),
                Amount::from_sat(coin.amount_sats),
                EcdsaSighashType::All,
            );
            let message = Message::from_digest(hash.unwrap().to_byte_array());
            let signature = bitcoin::ecdsa::Signature {
                signature: self.secp.sign_ecdsa(&message, &self.secret_key),
                sighash_type: EcdsaSighashType::All,
            };
            let witness = Witness::p2wpkh(&signature, &self.public_key.0);
            *cache.witness_mut(input_index).unwrap() = witness;
        }
        cache.into_transaction()
    }

    fn transaction(&self, inputs: Vec<TxIn>, output_amounts_sats: Vec<u64>) -> Transaction {
        let mut outputs = Vec::with_capacity(output_amounts_sats.len());
        for amount_sats in output_amounts_sats {
            outputs.push(TxOut {
                value: Amount::from_sat(amount_sats),
                script_pubkey: self.key_script(),
            });
        }
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs,
            output: outputs,
        }
    }

    fn key_script(&self) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&self.public_key.wpubkey_hash())
    }
}
