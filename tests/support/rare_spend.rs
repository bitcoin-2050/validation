// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Spends of scripts that have no usual form, without a chain: a P2WSH script and a tapscript leaf,
//! both of plain arithmetic, so that every byte of the witness decides the verdict.

use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_ADD, OP_EQUAL};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, absolute,
    consensus, transaction,
};
use bitcoin2050_script::{ScriptFlags, ScriptRule};
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::verify::{
    InputCounts, InputRange, InputRejection, InputVerifier, TransactionToVerify,
};

/// A coin and the output it is.
pub(crate) type SpentCoin = (bitcoin2050_utxo_store::OutPoint, Coin);

/// Height of the coin spent.
const COIN_HEIGHT: u32 = 800_000;

/// What the spent coin holds, and what the spend pays on.
const SPENT_SATS: u64 = 100_000;
const PAID_SATS: u64 = 90_000;
/// The two numbers the scripts add, and the sum they ask for.
const FIRST_NUMBER: u8 = 2;
const SECOND_NUMBER: u8 = 3;
const EXPECTED_SUM: i64 = 5;
/// The secret of the tapscript output's internal key: any valid one.
const INTERNAL_KEY_SECRET: [u8; 32] = [0x11; 32];
/// The bit an altered witness byte differs by.
const ALTERED_BIT: u8 = 0x01;

/// A transaction of one input, with the output it spends.
#[derive(Debug, Clone)]
pub(crate) struct RareSpend {
    transaction: Transaction,
    spent_output: TxOut,
}

/// Every rule but taproot: those of a mainnet block between segwit and taproot.
pub(crate) fn rules_before_taproot() -> ScriptFlags {
    let mut rules = ScriptRule::ALL.to_vec();
    rules.retain(|rule| *rule != ScriptRule::Taproot);
    ScriptFlags::from_rules(&rules).unwrap()
}

/// `OP_ADD <sum> OP_EQUAL`: true for two numbers of that sum.
fn sum_script() -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_ADD)
        .push_int(EXPECTED_SUM)
        .push_opcode(OP_EQUAL)
        .into_script()
}

impl RareSpend {
    /// The sum script behind a P2WSH output.
    pub(crate) fn witness_script() -> RareSpend {
        let script = sum_script();
        let script_pubkey = ScriptBuf::new_p2wsh(&script.wscript_hash());
        let witness = [vec![FIRST_NUMBER], vec![SECOND_NUMBER], script.into_bytes()];
        RareSpend::spending(script_pubkey, &witness)
    }

    /// The sum script as the only leaf of a taproot output.
    pub(crate) fn tapscript() -> RareSpend {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&INTERNAL_KEY_SECRET).unwrap();
        let (internal_key, _) = secret.x_only_public_key(&secp);
        let script = sum_script();
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, script.clone())
            .unwrap()
            .finalize(&secp, internal_key)
            .unwrap();
        let leaf = (script.clone(), LeafVersion::TapScript);
        let control_block = spend_info.control_block(&leaf).unwrap().serialize();
        let witness = [
            vec![FIRST_NUMBER],
            vec![SECOND_NUMBER],
            script.into_bytes(),
            control_block,
        ];
        RareSpend::spending(
            ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
            &witness,
        )
    }

    fn spending(script_pubkey: ScriptBuf, witness: &[Vec<u8>]) -> RareSpend {
        let input = TxIn {
            previous_output: OutPoint {
                txid: Txid::all_zeros(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(witness),
        };
        let paid = TxOut {
            value: Amount::from_sat(PAID_SATS),
            script_pubkey: script_pubkey.clone(),
        };
        RareSpend {
            transaction: Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![input],
                output: vec![paid],
            },
            spent_output: TxOut {
                value: Amount::from_sat(SPENT_SATS),
                script_pubkey,
            },
        }
    }

    /// The witness, item by item.
    pub(crate) fn witness_items(&self) -> Vec<Vec<u8>> {
        self.transaction.input[0].witness.to_vec()
    }

    /// The same spend with `items` as its witness.
    pub(crate) fn with_witness(&self, items: &[Vec<u8>]) -> RareSpend {
        let mut changed = self.clone();
        changed.transaction.input[0].witness = Witness::from_slice(items);
        changed
    }

    /// The spend itself, then one copy per byte of its witness, that byte altered.
    pub(crate) fn with_every_witness_byte_altered(&self) -> Vec<RareSpend> {
        let items = self.witness_items();
        let mut cases = vec![self.clone()];
        for (item_index, item) in items.iter().enumerate() {
            for byte_index in 0..item.len() {
                let mut altered = items.clone();
                altered[item_index][byte_index] ^= ALTERED_BIT;
                cases.push(self.with_witness(&altered));
            }
        }
        cases
    }

    /// The transaction and the coins it spends, as the verifier takes them.
    pub(crate) fn decoded(&self) -> (bitcoin2050_primitives::Transaction, Vec<SpentCoin>) {
        let encoded = consensus::serialize(&self.transaction);
        let transaction = bitcoin2050_primitives::Transaction::decode_exact(&encoded).unwrap();
        let coin = Coin {
            height: COIN_HEIGHT,
            is_coinbase: false,
            amount_sats: self.spent_output.value.to_sat(),
            script_pubkey: self.spent_output.script_pubkey.to_bytes().into(),
        };
        let outpoint = transaction.inputs[0].previous_output.into();
        (transaction, vec![(outpoint, coin)])
    }

    /// `verifier`'s verdict on the spend, in a block of these `rules`.
    pub(crate) fn verdict_of(
        &self,
        verifier: &ScriptVerifier,
        rules: ScriptFlags,
    ) -> Result<InputCounts, InputRejection> {
        let (transaction, spent) = self.decoded();
        verifier.verify_inputs(&whole_transaction(&transaction, &spent, rules))
    }
}

/// `transaction`, all its inputs to judge.
pub(crate) fn whole_transaction<'spend>(
    transaction: &'spend bitcoin2050_primitives::Transaction,
    spent: &'spend [SpentCoin],
    rules: ScriptFlags,
) -> TransactionToVerify<'spend> {
    TransactionToVerify {
        transaction,
        spent,
        inputs: InputRange::whole(transaction),
        height: COIN_HEIGHT + 1,
        rules,
        wtxid: None,
        shared_hashes: None,
    }
}
