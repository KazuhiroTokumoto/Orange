//! ウォレットの RPC (`oag-wallet serve`) が持つ帳簿 (`docs/SPEC.md` §16.10)。
//!
//! # 何を持つのか
//!
//! 自分のアドレスに触れた出力と取引だけを持つ。**使い終わった出力も消さ
//! ない。** 入出金の履歴 (`listtransactions`、`gettransaction`) を答える
//! ためであり、リオーグで取り消すときに「誰が使っていたか」を戻すためで
//! ある。
//!
//! # リオーグ
//!
//! [`CoinTracker`](crate::scan::CoinTracker) は、取り消したブロックの
//! 入力が使っていた出力を戻せない (その出力は別のブロックにあるため)。
//! ここは使い終わった出力も持っているので、**ブロックを引き直さずに、高さ
//! だけで正確に戻せる。** 戻すのは先端の 1 ブロックずつで、呼び出し側は
//! ノードと食い違わなくなるまで [`Ledger::disconnect_tip`] を呼ぶ。
//!
//! 覚えている先端からの深さは [`KEEP_BLOCKS`] までである。それより深い
//! リオーグは、呼び出し側が [`Ledger::reset_chain`] で最初から追い直す。
//!
//! # 入出金の分け方
//!
//! Bitcoin Core と同じ分け方をする。
//!
//! - 自分の出力を使っていない取引で、自分宛の出力 → `receive`
//!   (コインベースなら `generate`、成熟前は `immature`)
//! - 自分の出力を使った取引で、他人宛の出力 → `send`
//! - 自分の出力を使った取引で、番号 1 以降の自分宛の出力 → `receive`
//!   (自分への送金)
//! - 番号 0 のアドレスは**おつり専用**である。自分の出力を使った取引の中の
//!   番号 0 宛はおつりとして数えず、入出金に出さない。`getnewaddress` は
//!   番号 0 を配らない。

use crate::build::Coin;
use oag_consensus::lock::Lock;
use oag_consensus::params::COINBASE_MATURITY;
use oag_consensus::tx::OutPoint;
use oag_consensus::{Block, Transaction, TxOutput};
use oag_primitives::{Address, Amount, Hash, Network};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// 覚えておく直近のブロックの数。これより深いリオーグは最初から追い直す。
///
/// 1 日分 (1,440) あれば、今のハッシュレートで現実に起きうる深さを
/// 十分に覆う。
pub const KEEP_BLOCKS: usize = 1_440;

/// 取り消された取引を覚えておく数。`listsinceblock` の `removed` に使う。
const KEEP_REMOVED: usize = 10_000;

/// 保存形式の版数。形が変わったら上げる。
const FORMAT: u32 = 1;

/// 帳簿の誤り。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    /// 保存形式が違う、または壊れている。
    #[error("the wallet state cannot be read: {0}")]
    Malformed(String),
    /// 作り置きのアドレスが尽きた。
    #[error("the address pool ran out; unlock the wallet (walletpassphrase) to refill it")]
    PoolExhausted,
    /// 覚えている深さより深いところへ戻ろうとした。
    #[error("the reorg is deeper than the {KEEP_BLOCKS} blocks the wallet remembers")]
    TooDeep,
}

/// 入出金の種類 (Bitcoin Core の `category`)。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// 受け取った。
    Receive,
    /// 送った。
    Send,
    /// 採掘の報酬 (成熟済み)。
    Generate,
    /// 採掘の報酬 (成熟前)。保存はしない。答えるときに [`Category::Generate`]
    /// から決める。
    Immature,
}

/// 入出金の 1 行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// 種類。
    pub category: Category,
    /// 相手 (`send`) か自分 (`receive`) のアドレス。
    pub address: String,
    /// 金額。`send` でも正の数で持つ。答えるときに符号を付ける。
    #[serde(with = "atomic")]
    pub amount: Amount,
    /// 取引の中の出力の番号。
    pub vout: u32,
}

/// ブロックに入った、自分に関わる取引。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletTx {
    /// txid。
    #[serde(with = "hexhash")]
    pub txid: Hash,
    /// 入ったブロックの高さ。
    pub height: u64,
    /// 入ったブロック。
    #[serde(with = "hexhash")]
    pub blockhash: Hash,
    /// ブロックの時刻 (Unix 秒)。
    pub time: i64,
    /// 入出金。
    pub entries: Vec<Entry>,
    /// 手数料。入力が全部自分のものだったときだけ分かる。
    #[serde(with = "atomic_opt")]
    pub fee: Option<Amount>,
    /// コインベースか。
    pub coinbase: bool,
}

/// 自分で送って、まだブロックに入っていない取引。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTx {
    /// txid。
    #[serde(with = "hexhash")]
    pub txid: Hash,
    /// 送った取引の 16 進。送り直しに使う。
    pub hex: String,
    /// 使った出力 (`txid:vout`)。
    pub inputs: Vec<String>,
    /// 送った時刻 (Unix 秒)。
    pub time: i64,
    /// 入出金。
    pub entries: Vec<Entry>,
    /// 手数料。
    #[serde(with = "atomic")]
    pub fee: Amount,
}

/// リオーグで取り消された取引。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedTx {
    /// 取り消されたときの中身。
    pub tx: WalletTx,
    /// 取り消しで戻った先の高さ (共通の祖先)。
    pub fork_height: u64,
}

/// 自分の出力。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Output {
    #[serde(with = "atomic")]
    amount: Amount,
    /// 何番目のアドレスか。
    index: u32,
    height: u64,
    coinbase: bool,
    /// 使った取引。ブロックに入ったものか、[`PendingTx`] のもの。
    #[serde(with = "hexhash_opt")]
    spent_by: Option<Hash>,
}

/// 覚えている 1 ブロック。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Link {
    height: u64,
    #[serde(with = "hexhash")]
    hash: Hash,
    time: i64,
}

/// 帳簿。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ledger {
    format: u32,
    network: String,
    /// 導出済みのアドレス。番号の順。
    addresses: Vec<String>,
    /// 次に `getnewaddress` で配る番号。0 はおつり専用なので 1 から。
    next: u32,
    /// 直近のブロック。古い順。
    chain: Vec<Link>,
    /// 自分の出力。鍵は `txid:vout`。
    outputs: BTreeMap<String, Output>,
    /// ブロックに入った取引。
    txs: BTreeMap<String, WalletTx>,
    /// まだブロックに入っていない、自分で送った取引。
    pending: BTreeMap<String, PendingTx>,
    /// 取り消された取引。古い順。
    removed: Vec<RemovedTx>,
    /// 取り消されたブロック → (高さ, 戻った先の高さ)。
    orphaned: BTreeMap<String, (u64, u64)>,
    /// アドレス → 番号。保存しない。
    #[serde(skip)]
    locks: HashMap<Lock, u32>,
}

impl Ledger {
    /// 空の帳簿。`addresses` は番号 0 からの導出済みのアドレス。
    ///
    /// `next` は次に配る番号である。CLI で既に使った分を飛ばすため、
    /// キーストアの導出済みの数を渡す (最小 1)。
    pub fn new(network: Network, addresses: Vec<Address>, next: u32) -> Ledger {
        let mut ledger = Ledger {
            format: FORMAT,
            network: network.to_string(),
            addresses: Vec::new(),
            next: next.max(1),
            chain: Vec::new(),
            outputs: BTreeMap::new(),
            txs: BTreeMap::new(),
            pending: BTreeMap::new(),
            removed: Vec::new(),
            orphaned: BTreeMap::new(),
            locks: HashMap::new(),
        };
        ledger.extend_addresses(addresses);
        ledger
    }

    /// 保存したものから読み戻す。
    pub fn from_json(text: &str, network: Network) -> Result<Ledger, LedgerError> {
        let mut ledger: Ledger =
            serde_json::from_str(text).map_err(|e| LedgerError::Malformed(e.to_string()))?;
        if ledger.format != FORMAT {
            return Err(LedgerError::Malformed(format!(
                "format {} but this build reads {FORMAT}; delete it to scan again",
                ledger.format
            )));
        }
        if ledger.network != network.to_string() {
            return Err(LedgerError::Malformed(format!(
                "it is for {} but the wallet runs on {network}",
                ledger.network
            )));
        }
        for (index, text) in ledger.addresses.iter().enumerate() {
            let address = Address::decode_on(network, text)
                .map_err(|e| LedgerError::Malformed(format!("address {text}: {e}")))?;
            ledger
                .locks
                .insert(Lock::from_address(&address), index as u32);
        }
        Ok(ledger)
    }

    /// 保存する形にする。
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("the ledger is always serialisable")
    }

    // ━━━━━━━━ アドレス ━━━━━━━━

    /// 導出済みのアドレスを足す。`addresses` は今ある数の続きの番号から。
    pub fn extend_addresses(&mut self, addresses: Vec<Address>) {
        for address in addresses {
            let index = self.addresses.len() as u32;
            self.locks.insert(Lock::from_address(&address), index);
            self.addresses.push(address.to_string());
        }
    }

    /// 導出済みのアドレスの数。
    pub fn derived(&self) -> u32 {
        self.addresses.len() as u32
    }

    /// 次に配る番号。
    pub fn next_index(&self) -> u32 {
        self.next
    }

    /// 作り置きの残り。
    pub fn pool_left(&self) -> u32 {
        self.derived().saturating_sub(self.next)
    }

    /// 新しい受取用のアドレスを 1 つ配る。
    pub fn new_address(&mut self) -> Result<String, LedgerError> {
        let address = self
            .addresses
            .get(self.next as usize)
            .cloned()
            .ok_or(LedgerError::PoolExhausted)?;
        self.next += 1;
        Ok(address)
    }

    /// おつりの受取先 (番号 0)。
    pub fn change_address(&self) -> &str {
        &self.addresses[0]
    }

    /// このアドレスは自分のものか。
    pub fn owns(&self, lock: &Lock) -> bool {
        self.locks.contains_key(lock)
    }

    // ━━━━━━━━ 鎖 ━━━━━━━━

    /// 追い終わった先端 (高さ, ハッシュ)。まだ何も追っていなければ `None`。
    pub fn tip(&self) -> Option<(u64, Hash)> {
        self.chain.last().map(|l| (l.height, l.hash))
    }

    /// 覚えている範囲で、その高さのブロックのハッシュ。
    pub fn hash_at(&self, height: u64) -> Option<Hash> {
        let first = self.chain.first()?.height;
        let offset = height.checked_sub(first)? as usize;
        self.chain.get(offset).map(|l| l.hash)
    }

    /// 鎖の記録を捨てて、最初から追い直せるようにする。
    ///
    /// アドレスと、まだブロックに入っていない送金は残す。
    pub fn reset_chain(&mut self) {
        self.chain.clear();
        self.outputs.clear();
        self.txs.clear();
        self.removed.clear();
        self.orphaned.clear();
        // まだブロックに入っていない送金は残す。使った出力の印は、追い直して
        // その出力を拾ったときに付け直す ([`Ledger::pending_spender`])。
    }

    /// ブロックを 1 つ進める。触れた取引の txid を返す。
    ///
    /// `block` は今の先端の子でなければならない (呼び出し側が確かめる)。
    pub fn connect(&mut self, hash: Hash, block: &Block) -> Vec<Hash> {
        let height = block.header.height;
        let time = block.header.timestamp;
        let mut touched = Vec::new();

        for tx in &block.transactions {
            let txid = tx.txid();
            let coinbase = tx.is_coinbase();
            if let Some(wtx) = self.take(tx, txid, height, coinbase) {
                let wtx = WalletTx {
                    txid,
                    height,
                    blockhash: hash,
                    time,
                    entries: wtx.0,
                    fee: wtx.1,
                    coinbase,
                };
                self.pending.remove(&txid.to_string());
                self.removed.retain(|r| r.tx.txid != txid);
                self.txs.insert(txid.to_string(), wtx);
                touched.push(txid);
            }
        }

        // 自分の送金と同じ出力を、ブロックの中の別の取引が使った。
        // その送金はもう入らないので、待つのをやめる。
        let conflicted: Vec<String> = self
            .pending
            .values()
            .filter(|p| {
                p.inputs.iter().any(|key| {
                    self.outputs
                        .get(key)
                        .is_some_and(|o| o.spent_by.is_some_and(|s| s != p.txid))
                })
            })
            .map(|p| p.txid.to_string())
            .collect();
        for key in conflicted {
            self.pending.remove(&key);
        }

        self.chain.push(Link { height, hash, time });
        if self.chain.len() > KEEP_BLOCKS {
            let excess = self.chain.len() - KEEP_BLOCKS;
            self.chain.drain(..excess);
        }
        touched
    }

    /// 取引 1 つから、自分の出力と入出金を拾う。自分に関わらなければ `None`。
    fn take(
        &mut self,
        tx: &Transaction,
        txid: Hash,
        height: u64,
        coinbase: bool,
    ) -> Option<(Vec<Entry>, Option<Amount>)> {
        // 入力側。自分の出力を使っていれば印を付ける。
        let mut spent_any = false;
        let mut all_mine = true;
        let mut spent_total = Some(Amount::ZERO);
        if !coinbase {
            for input in &tx.inputs {
                let key = outpoint_key(&input.prev_out);
                match self.outputs.get_mut(&key) {
                    Some(output) => {
                        output.spent_by = Some(txid);
                        spent_any = true;
                        spent_total = spent_total.and_then(|t| t.checked_add(output.amount));
                    }
                    None => all_mine = false,
                }
            }
        }

        // 出力側。
        let mut entries = Vec::new();
        let mut received_any = false;
        for (vout, output) in tx.outputs.iter().enumerate() {
            let vout = vout as u32;
            match self.locks.get(&output.lock).copied() {
                Some(index) => {
                    received_any = true;
                    let key = outpoint_key(&OutPoint::new(txid, vout));
                    let spent_by = self.pending_spender(&key);
                    self.outputs.insert(
                        key,
                        Output {
                            amount: output.amount,
                            index,
                            height,
                            coinbase,
                            spent_by,
                        },
                    );
                    // 自分の出力を使った取引の中の番号 0 宛は、おつりである。
                    if spent_any && index == 0 {
                        continue;
                    }
                    entries.push(Entry {
                        category: if coinbase {
                            Category::Generate
                        } else {
                            Category::Receive
                        },
                        address: self.addresses[index as usize].clone(),
                        amount: output.amount,
                        vout,
                    });
                }
                None if spent_any => {
                    if let Some(address) = self.address_of(output) {
                        entries.push(Entry {
                            category: Category::Send,
                            address,
                            amount: output.amount,
                            vout,
                        });
                    }
                }
                None => {}
            }
        }

        if !spent_any && !received_any {
            return None;
        }
        let fee = if spent_any && all_mine {
            let out_total = Amount::sum(tx.outputs.iter().map(|o| o.amount));
            spent_total
                .zip(out_total)
                .and_then(|(i, o)| i.checked_sub(o))
        } else {
            None
        };
        Some((entries, fee))
    }

    /// まだブロックに入っていない自分の送金のうち、この出力を使うもの。
    fn pending_spender(&self, key: &str) -> Option<Hash> {
        self.pending
            .values()
            .find(|p| p.inputs.iter().any(|k| k == key))
            .map(|p| p.txid)
    }

    /// 出力のアドレス。コミットメント出力などアドレスの無いものは `None`。
    fn address_of(&self, output: &TxOutput) -> Option<String> {
        let network: Network = self.network.parse().ok()?;
        output.lock.to_address(network).ok().map(|a| a.to_string())
    }

    /// 先端のブロックを 1 つ取り消す。`fork_height` は戻る先 (共通の祖先)。
    ///
    /// 取り消した取引の txid を返す。
    pub fn disconnect_tip(&mut self, fork_height: u64) -> Result<Vec<Hash>, LedgerError> {
        // 最後の 1 つは外さない。外すと、続きの親が分からなくなる。
        // そこまで戻るリオーグは、呼び出し側が最初から追い直す。
        if self.chain.len() <= 1 {
            return Err(LedgerError::TooDeep);
        }
        let Link { height, hash, .. } = self.chain.pop().expect("checked just above");

        let undone: Vec<WalletTx> = self
            .txs
            .values()
            .filter(|t| t.height == height)
            .cloned()
            .collect();
        let undone_ids: Vec<Hash> = undone.iter().map(|t| t.txid).collect();

        // この高さで生まれた出力は消える。
        self.outputs.retain(|_, o| o.height != height);
        // この高さの取引が使っていた出力は、使われていないことに戻る。
        for output in self.outputs.values_mut() {
            if output.spent_by.is_some_and(|s| undone_ids.contains(&s)) {
                output.spent_by = None;
            }
        }
        for tx in undone {
            self.txs.remove(&tx.txid.to_string());
            self.removed.push(RemovedTx { tx, fork_height });
        }
        if self.removed.len() > KEEP_REMOVED {
            let excess = self.removed.len() - KEEP_REMOVED;
            self.removed.drain(..excess);
        }
        self.orphaned
            .insert(hash.to_string(), (height, fork_height));
        Ok(undone_ids)
    }

    // ━━━━━━━━ 送金 ━━━━━━━━

    /// 送った取引を、ブロックに入るまで覚える。使った出力に印を付ける。
    pub fn add_pending(&mut self, tx: &Transaction, hex: String, time: i64) {
        let txid = tx.txid();
        let mut spent_total = Some(Amount::ZERO);
        let inputs: Vec<String> = tx
            .inputs
            .iter()
            .map(|i| outpoint_key(&i.prev_out))
            .collect();
        for input in &tx.inputs {
            if let Some(output) = self.outputs.get_mut(&outpoint_key(&input.prev_out)) {
                output.spent_by = Some(txid);
                spent_total = spent_total.and_then(|t| t.checked_add(output.amount));
            }
        }
        let mut entries = Vec::new();
        for (vout, output) in tx.outputs.iter().enumerate() {
            match self.locks.get(&output.lock) {
                Some(0) => {}
                Some(&index) => entries.push(Entry {
                    category: Category::Receive,
                    address: self.addresses[index as usize].clone(),
                    amount: output.amount,
                    vout: vout as u32,
                }),
                None => {
                    if let Some(address) = self.address_of(output) {
                        entries.push(Entry {
                            category: Category::Send,
                            address,
                            amount: output.amount,
                            vout: vout as u32,
                        });
                    }
                }
            }
        }
        let out_total = Amount::sum(tx.outputs.iter().map(|o| o.amount));
        let fee = spent_total
            .zip(out_total)
            .and_then(|(i, o)| i.checked_sub(o))
            .unwrap_or(Amount::ZERO);
        self.pending.insert(
            txid.to_string(),
            PendingTx {
                txid,
                hex,
                inputs,
                time,
                entries,
                fee,
            },
        );
    }

    /// まだブロックに入っていない送金。
    pub fn pending(&self) -> impl Iterator<Item = &PendingTx> {
        self.pending.values()
    }

    /// 送金を諦める。使っていた出力を使えることに戻す。
    ///
    /// ノードが受け付けなくなった (別の取引と食い違った) ときに使う。
    pub fn abandon(&mut self, txid: &Hash) {
        if self.pending.remove(&txid.to_string()).is_some() {
            for output in self.outputs.values_mut() {
                if output.spent_by == Some(*txid) {
                    output.spent_by = None;
                }
            }
        }
    }

    // ━━━━━━━━ 問い合わせ ━━━━━━━━

    /// 承認の数。
    fn confirmations(&self, height: u64) -> u64 {
        self.tip()
            .map_or(0, |(tip, _)| tip.saturating_sub(height) + 1)
    }

    /// 使っていない出力のうち、条件に合うもの。
    fn unspent(&self, min_conf: u64) -> impl Iterator<Item = (&String, &Output)> {
        self.outputs
            .iter()
            .filter(move |(_, o)| o.spent_by.is_none() && self.confirmations(o.height) >= min_conf)
    }

    /// 成熟したか (次のブロックで使えるか)。
    fn mature(&self, output: &Output) -> bool {
        if !output.coinbase {
            return true;
        }
        let next = self.tip().map_or(0, |(h, _)| h + 1);
        next.saturating_sub(output.height) >= COINBASE_MATURITY
    }

    /// 使える残高。成熟前のコインベースと、承認が足りないものを外す。
    pub fn balance(&self, min_conf: u64) -> Amount {
        Amount::sum(
            self.unspent(min_conf)
                .filter(|(_, o)| self.mature(o))
                .map(|(_, o)| o.amount),
        )
        .unwrap_or(Amount::ZERO)
    }

    /// 成熟前のコインベースの合計。
    pub fn immature_balance(&self) -> Amount {
        Amount::sum(
            self.unspent(1)
                .filter(|(_, o)| !self.mature(o))
                .map(|(_, o)| o.amount),
        )
        .unwrap_or(Amount::ZERO)
    }

    /// 送金に使える硬貨。
    pub fn spendable_coins(&self) -> Vec<Coin> {
        self.unspent(1)
            .filter(|(_, o)| self.mature(o))
            .filter_map(|(key, o)| {
                let out_point = parse_outpoint(key)?;
                let address = Address::decode(&self.addresses[o.index as usize]).ok()?;
                Some(Coin {
                    outpoint: out_point,
                    output: TxOutput::new(o.amount, Lock::from_address(&address)),
                    height: o.height,
                    is_coinbase: o.coinbase,
                })
            })
            .collect()
    }

    /// `listunspent` の 1 件ずつ。
    pub fn list_unspent(
        &self,
        min_conf: u64,
        max_conf: u64,
        addresses: &[String],
    ) -> Vec<serde_json::Value> {
        self.unspent(min_conf)
            .filter(|(_, o)| self.confirmations(o.height) <= max_conf)
            .filter(|(_, o)| {
                addresses.is_empty() || addresses.contains(&self.addresses[o.index as usize])
            })
            .map(|(key, o)| {
                let (txid, vout) = key.split_once(':').unwrap_or((key, "0"));
                serde_json::json!({
                    "txid": txid,
                    "vout": vout.parse::<u32>().unwrap_or(0),
                    "address": self.addresses[o.index as usize],
                    "amount": o.amount.to_string(),
                    "confirmations": self.confirmations(o.height),
                    "spendable": self.mature(o),
                    "coinbase": o.coinbase,
                })
            })
            .collect()
    }

    /// 入出金を JSON の行にする (Bitcoin Core と同じ項目)。
    fn entry_json(&self, tx: &WalletTx, entry: &Entry) -> serde_json::Value {
        let confirmations = self.confirmations(tx.height);
        let category = match entry.category {
            Category::Generate if confirmations < COINBASE_MATURITY => Category::Immature,
            other => other,
        };
        let mut value = serde_json::json!({
            "address": entry.address,
            "category": category,
            "amount": signed(entry.amount, entry.category == Category::Send),
            "vout": entry.vout,
            "confirmations": confirmations,
            "blockhash": tx.blockhash.to_string(),
            "blockheight": tx.height,
            "blocktime": tx.time,
            "txid": tx.txid.to_string(),
            "time": tx.time,
        });
        if entry.category == Category::Send {
            if let Some(fee) = tx.fee {
                value["fee"] = signed(fee, true);
            }
        }
        if tx.coinbase {
            value["generated"] = serde_json::json!(true);
        }
        value
    }

    /// まだブロックに入っていない送金の行。
    fn pending_json(pending: &PendingTx, entry: &Entry) -> serde_json::Value {
        let mut value = serde_json::json!({
            "address": entry.address,
            "category": entry.category,
            "amount": signed(entry.amount, entry.category == Category::Send),
            "vout": entry.vout,
            "confirmations": 0,
            "txid": pending.txid.to_string(),
            "time": pending.time,
        });
        if entry.category == Category::Send {
            value["fee"] = signed(pending.fee, true);
        }
        value
    }

    /// `listsinceblock`。`since` が `None` なら最初から全部。
    ///
    /// `since` が今の鎖に無い (リオーグで外れた) ときは、外れた先の
    /// 共通の祖先から後を返し、外れた取引を `removed` に入れる。
    pub fn list_since(
        &self,
        since: Option<Hash>,
        target_confirmations: u64,
    ) -> Result<serde_json::Value, String> {
        let (from_height, removed_after) = match since {
            None => (None, None),
            Some(hash) => {
                if let Some(height) = self.chain_height_of(&hash) {
                    (Some(height), None)
                } else if let Some(&(_, fork)) = self.orphaned.get(&hash.to_string()) {
                    (Some(fork), Some(fork))
                } else {
                    return Err(format!("block {hash} is not known to the wallet"));
                }
            }
        };

        let mut transactions = Vec::new();
        for tx in self.txs.values() {
            if from_height.is_some_and(|h| tx.height <= h) {
                continue;
            }
            for entry in &tx.entries {
                transactions.push(self.entry_json(tx, entry));
            }
        }
        for pending in self.pending.values() {
            for entry in &pending.entries {
                transactions.push(Self::pending_json(pending, entry));
            }
        }

        let mut removed = Vec::new();
        if let Some(fork) = removed_after {
            for r in &self.removed {
                if r.tx.height > fork && !self.txs.contains_key(&r.tx.txid.to_string()) {
                    for entry in &r.tx.entries {
                        let mut value = self.entry_json(&r.tx, entry);
                        value["confirmations"] = serde_json::json!(-1);
                        removed.push(value);
                    }
                }
            }
        }

        // 次に渡すべきブロック: 承認が `target_confirmations` に届いた中で
        // 一番新しいもの (Bitcoin Core と同じ)。
        let lastblock = self.tip().and_then(|(tip, hash)| {
            let back = target_confirmations.max(1) - 1;
            match tip.checked_sub(back) {
                Some(h) => self.hash_at(h),
                None => Some(hash),
            }
        });

        Ok(serde_json::json!({
            "transactions": transactions,
            "removed": removed,
            "lastblock": lastblock.map(|h| h.to_string()),
        }))
    }

    /// 今の鎖の上でのブロックの高さ。
    fn chain_height_of(&self, hash: &Hash) -> Option<u64> {
        self.chain
            .iter()
            .find(|l| l.hash == *hash)
            .map(|l| l.height)
    }

    /// `listtransactions`。新しい方から `skip` 件飛ばして `count` 件を、
    /// 古い順に並べて返す (Bitcoin Core と同じ)。
    pub fn list_transactions(&self, count: usize, skip: usize) -> Vec<serde_json::Value> {
        let mut rows: Vec<(u64, i64, serde_json::Value)> = Vec::new();
        for tx in self.txs.values() {
            for entry in &tx.entries {
                rows.push((tx.height, tx.time, self.entry_json(tx, entry)));
            }
        }
        for pending in self.pending.values() {
            for entry in &pending.entries {
                rows.push((u64::MAX, pending.time, Self::pending_json(pending, entry)));
            }
        }
        rows.sort_by_key(|r| (r.0, r.1));
        let len = rows.len();
        let end = len.saturating_sub(skip);
        let start = end.saturating_sub(count);
        rows.drain(start..end).map(|(_, _, v)| v).collect()
    }

    /// `gettransaction`。
    pub fn get_transaction(&self, txid: &Hash) -> Option<serde_json::Value> {
        if let Some(tx) = self.txs.get(&txid.to_string()) {
            let details: Vec<serde_json::Value> =
                tx.entries.iter().map(|e| self.entry_json(tx, e)).collect();
            let amount = net_amount(&tx.entries);
            let mut value = serde_json::json!({
                "txid": tx.txid.to_string(),
                "amount": amount,
                "confirmations": self.confirmations(tx.height),
                "blockhash": tx.blockhash.to_string(),
                "blockheight": tx.height,
                "blocktime": tx.time,
                "time": tx.time,
                "details": details,
            });
            if let Some(fee) = tx
                .fee
                .filter(|_| tx.entries.iter().any(|e| e.category == Category::Send))
            {
                value["fee"] = signed(fee, true);
            }
            return Some(value);
        }
        let pending = self.pending.get(&txid.to_string())?;
        let details: Vec<serde_json::Value> = pending
            .entries
            .iter()
            .map(|e| Self::pending_json(pending, e))
            .collect();
        Some(serde_json::json!({
            "txid": pending.txid.to_string(),
            "amount": net_amount(&pending.entries),
            "fee": signed(pending.fee, true),
            "confirmations": 0,
            "time": pending.time,
            "details": details,
            "hex": pending.hex,
        }))
    }
}

/// 金額を文字列にする。`negative` なら `-` を付ける (0 には付けない)。
fn signed(amount: Amount, negative: bool) -> serde_json::Value {
    if negative && amount != Amount::ZERO {
        serde_json::json!(format!("-{amount}"))
    } else {
        serde_json::json!(amount.to_string())
    }
}

/// 入出金の差し引き (受け取り − 送り) を、符号付きの文字列にする。
fn net_amount(entries: &[Entry]) -> serde_json::Value {
    let mut received: u128 = 0;
    let mut sent: u128 = 0;
    for entry in entries {
        match entry.category {
            Category::Send => sent += entry.amount.to_atomic(),
            _ => received += entry.amount.to_atomic(),
        }
    }
    let (negative, magnitude) = if sent > received {
        (true, sent - received)
    } else {
        (false, received - sent)
    };
    match Amount::from_atomic(magnitude) {
        Ok(amount) => signed(amount, negative),
        Err(_) => serde_json::Value::Null,
    }
}

fn outpoint_key(out_point: &OutPoint) -> String {
    format!("{}:{}", out_point.txid, out_point.index)
}

fn parse_outpoint(key: &str) -> Option<OutPoint> {
    let (txid, index) = key.split_once(':')?;
    Some(OutPoint::new(txid.parse().ok()?, index.parse().ok()?))
}

/// 金額を最小単位の 10 進の文字列で保存する。
mod atomic {
    use oag_primitives::Amount;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(amount: &Amount, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&amount.to_atomic().to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Amount, D::Error> {
        let text = String::deserialize(d)?;
        let atomic: u128 = text.parse().map_err(serde::de::Error::custom)?;
        Amount::from_atomic(atomic).map_err(serde::de::Error::custom)
    }
}

mod atomic_opt {
    use oag_primitives::Amount;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(amount: &Option<Amount>, s: S) -> Result<S::Ok, S::Error> {
        match amount {
            Some(a) => s.serialize_some(&a.to_atomic().to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Amount>, D::Error> {
        let text: Option<String> = Option::deserialize(d)?;
        text.map(|t| {
            let atomic: u128 = t.parse().map_err(serde::de::Error::custom)?;
            Amount::from_atomic(atomic).map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

/// ハッシュを 16 進の文字列で保存する。
mod hexhash {
    use oag_primitives::Hash;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(hash: &Hash, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hash.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Hash, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|_| serde::de::Error::custom("not a hash"))
    }
}

mod hexhash_opt {
    use oag_primitives::Hash;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(hash: &Option<Hash>, s: S) -> Result<S::Ok, S::Error> {
        match hash {
            Some(h) => s.serialize_some(&h.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Hash>, D::Error> {
        let text: Option<String> = Option::deserialize(d)?;
        text.map(|t| {
            t.parse()
                .map_err(|_| serde::de::Error::custom("not a hash"))
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oag_consensus::tx::{TxInput, CURRENT_TX_VERSION};
    use oag_consensus::BlockHeader;
    use oag_primitives::hash;

    const NET: Network = Network::Regtest;

    fn addr(tag: u8) -> Address {
        Address::new(NET, 0, vec![tag; 32]).unwrap()
    }

    fn oag(text: &str) -> Amount {
        text.parse().unwrap()
    }

    /// 番号 0〜9 が自分のアドレス (1〜10 の印)。
    fn ledger() -> Ledger {
        Ledger::new(NET, (1..=10).map(addr).collect(), 1)
    }

    fn mine(index: u32) -> Address {
        addr(index as u8 + 1)
    }

    fn stranger() -> Address {
        addr(200)
    }

    fn tx(inputs: Vec<OutPoint>, outputs: Vec<(Address, Amount)>, tag: &[u8]) -> Transaction {
        let inputs = if inputs.is_empty() {
            let mut input = TxInput::new(OutPoint::null());
            input.signature = tag.to_vec();
            vec![input]
        } else {
            inputs.into_iter().map(TxInput::new).collect()
        };
        Transaction {
            version: CURRENT_TX_VERSION,
            inputs,
            outputs: outputs
                .into_iter()
                .map(|(a, amount)| TxOutput::new(amount, Lock::from_address(&a)))
                .collect(),
            locktime: 0,
        }
    }

    /// 高さ `height` のブロック。先頭は他人宛のコインベース。
    fn block(height: u64, mut txs: Vec<Transaction>) -> (Hash, Block) {
        let mut all = vec![tx(
            vec![],
            vec![(stranger(), oag("10"))],
            &height.to_le_bytes(),
        )];
        all.append(&mut txs);
        let block = Block {
            header: BlockHeader {
                version: 1,
                prev_hash: Hash::ZERO,
                merkle_root: Hash::ZERO,
                timestamp: 1_800_000_000 + height as i64 * 60,
                difficulty: 1,
                height,
                nonce: 0,
            },
            transactions: all,
        };
        (hash::block_hash(&height.to_le_bytes()), block)
    }

    /// 高さ 0 から `to` まで、空のブロックを繋ぐ。
    fn grow(ledger: &mut Ledger, to: u64) {
        let from = ledger.tip().map_or(0, |(h, _)| h + 1);
        for height in from..=to {
            let (hash, block) = block(height, vec![]);
            ledger.connect(hash, &block);
        }
    }

    /// 他人から 10 OAG を受け取った状態。受け取りの出力を返す。
    fn funded() -> (Ledger, OutPoint) {
        let mut ledger = ledger();
        grow(&mut ledger, 1);
        let incoming = tx(
            vec![OutPoint::new(hash::txid(b"theirs"), 0)],
            vec![(mine(1), oag("10"))],
            b"",
        );
        let out = OutPoint::new(incoming.txid(), 0);
        let (hash, block) = block(2, vec![incoming]);
        ledger.connect(hash, &block);
        (ledger, out)
    }

    #[test]
    fn a_payment_from_someone_else_is_a_receive() {
        let (ledger, out) = funded();
        assert_eq!(ledger.balance(1), oag("10"));
        assert_eq!(ledger.balance(2), Amount::ZERO, "one confirmation, not two");
        let tx = ledger.get_transaction(&out.txid).unwrap();
        assert_eq!(tx["amount"], "10");
        assert_eq!(tx["confirmations"], 1);
        assert_eq!(tx["details"][0]["category"], "receive");
        assert_eq!(tx["details"][0]["address"], mine(1).to_string());
    }

    #[test]
    fn a_send_shows_the_payee_and_the_fee_but_not_the_change() {
        let (mut ledger, out) = funded();
        // 3 を他人へ、6.99 をおつり (番号 0) へ。手数料 0.01。
        let send = tx(
            vec![out],
            vec![(stranger(), oag("3")), (mine(0), oag("6.99"))],
            b"",
        );
        let (hash, block) = block(3, vec![send.clone()]);
        ledger.connect(hash, &block);

        assert_eq!(ledger.balance(1), oag("6.99"));
        let shown = ledger.get_transaction(&send.txid()).unwrap();
        assert_eq!(shown["amount"], "-3");
        assert_eq!(shown["fee"], "-0.01");
        let details = shown["details"].as_array().unwrap();
        assert_eq!(details.len(), 1, "the change is listed: {details:?}");
        assert_eq!(details[0]["category"], "send");
        assert_eq!(details[0]["address"], stranger().to_string());
    }

    #[test]
    fn a_reorg_gives_back_what_the_undone_block_spent_and_reports_it_removed() {
        let (mut ledger, out) = funded();
        let send = tx(vec![out], vec![(stranger(), oag("9.99"))], b"");
        let (spend_hash, block3) = block(3, vec![send.clone()]);
        ledger.connect(spend_hash, &block3);
        assert_eq!(ledger.balance(1), Amount::ZERO);

        // 高さ 3 が別のブロックに置き換わる。
        let undone = ledger.disconnect_tip(2).unwrap();
        assert_eq!(undone, vec![send.txid()]);
        assert_eq!(
            ledger.balance(1),
            oag("10"),
            "the spent coin did not come back"
        );
        assert_eq!(ledger.tip().unwrap().0, 2);
        assert!(ledger.get_transaction(&send.txid()).is_none());

        // 外れたブロックから聞かれたら、共通の祖先から後と、外れた分を返す。
        let since = ledger.list_since(Some(spend_hash), 1).unwrap();
        assert_eq!(since["removed"].as_array().unwrap().len(), 1);
        assert_eq!(since["removed"][0]["txid"], send.txid().to_string());
        assert_eq!(since["transactions"].as_array().unwrap().len(), 0);

        // 同じ取引が新しい鎖に入れば、取り消しの記録から消える。
        let (_, again) = block(3, vec![send.clone()]);
        ledger.connect(hash::block_hash(b"other 3"), &again);
        let since = ledger.list_since(Some(spend_hash), 1).unwrap();
        assert_eq!(since["removed"].as_array().unwrap().len(), 0);
        assert_eq!(ledger.balance(1), Amount::ZERO);
    }

    #[test]
    fn a_received_coin_undone_by_a_reorg_disappears() {
        let (mut ledger, out) = funded();
        ledger.disconnect_tip(1).unwrap();
        assert_eq!(ledger.balance(0), Amount::ZERO);
        assert!(ledger.get_transaction(&out.txid).is_none());
    }

    #[test]
    fn the_last_remembered_block_is_not_given_up() {
        let mut ledger = ledger();
        grow(&mut ledger, 0);
        assert_eq!(ledger.disconnect_tip(0), Err(LedgerError::TooDeep));
    }

    #[test]
    fn a_pending_send_locks_its_coins_until_it_confirms() {
        let (mut ledger, out) = funded();
        let send = tx(vec![out], vec![(stranger(), oag("9.99"))], b"");
        ledger.add_pending(&send, "00".to_string(), 0);
        assert_eq!(
            ledger.balance(1),
            Amount::ZERO,
            "the coin can be spent twice"
        );
        assert!(ledger.spendable_coins().is_empty());
        assert_eq!(
            ledger.get_transaction(&send.txid()).unwrap()["confirmations"],
            0
        );

        let (hash, block) = block(3, vec![send.clone()]);
        ledger.connect(hash, &block);
        assert_eq!(ledger.pending().count(), 0);
        assert_eq!(
            ledger.get_transaction(&send.txid()).unwrap()["confirmations"],
            1
        );
    }

    #[test]
    fn a_pending_send_beaten_by_another_spend_is_dropped() {
        let (mut ledger, out) = funded();
        let mine_send = tx(vec![out], vec![(stranger(), oag("9.99"))], b"");
        ledger.add_pending(&mine_send, "00".to_string(), 0);
        // 同じ出力を使う別の取引が先にブロックに入った。
        let other = tx(vec![out], vec![(addr(201), oag("9.98"))], b"");
        let (hash, block) = block(3, vec![other]);
        ledger.connect(hash, &block);
        assert_eq!(ledger.pending().count(), 0);
    }

    #[test]
    fn abandoning_a_send_frees_its_coins() {
        let (mut ledger, out) = funded();
        let send = tx(vec![out], vec![(stranger(), oag("9.99"))], b"");
        ledger.add_pending(&send, "00".to_string(), 0);
        ledger.abandon(&send.txid());
        assert_eq!(ledger.balance(1), oag("10"));
    }

    #[test]
    fn a_mining_reward_is_immature_for_120_blocks() {
        let mut ledger = ledger();
        grow(&mut ledger, 0);
        let reward = tx(vec![], vec![(mine(2), oag("10"))], b"mine");
        let block = Block {
            transactions: vec![reward.clone()],
            ..block(1, vec![]).1
        };
        ledger.connect(hash::block_hash(b"reward"), &block);
        assert_eq!(ledger.balance(1), Amount::ZERO);
        assert_eq!(ledger.immature_balance(), oag("10"));
        assert_eq!(
            ledger.get_transaction(&reward.txid()).unwrap()["details"][0]["category"],
            "immature"
        );

        // 高さ 1 + 120 = 121 のブロックで使えるので、先端が 120 になれば使える。
        grow(&mut ledger, 119);
        assert_eq!(ledger.balance(1), Amount::ZERO);
        grow(&mut ledger, 120);
        assert_eq!(ledger.balance(1), oag("10"));
        assert_eq!(
            ledger.get_transaction(&reward.txid()).unwrap()["details"][0]["category"],
            "generate"
        );
    }

    #[test]
    fn new_addresses_skip_the_change_address_and_run_out() {
        let mut ledger = Ledger::new(NET, (1..=3).map(addr).collect(), 0);
        assert_eq!(ledger.new_address().unwrap(), addr(2).to_string());
        assert_eq!(ledger.new_address().unwrap(), addr(3).to_string());
        assert_eq!(ledger.new_address(), Err(LedgerError::PoolExhausted));
        ledger.extend_addresses(vec![addr(4)]);
        assert_eq!(ledger.new_address().unwrap(), addr(4).to_string());
        assert_eq!(ledger.change_address(), addr(1).to_string());
    }

    #[test]
    fn the_state_survives_a_restart() {
        let (mut ledger, out) = funded();
        let send = tx(vec![out], vec![(stranger(), oag("9.99"))], b"");
        ledger.add_pending(&send, "00".to_string(), 0);
        ledger.new_address().unwrap();

        let back = Ledger::from_json(&ledger.to_json(), NET).unwrap();
        assert_eq!(back.tip(), ledger.tip());
        assert_eq!(back.balance(1), ledger.balance(1));
        assert_eq!(back.next_index(), ledger.next_index());
        assert_eq!(back.pending().count(), 1);
        assert!(back.owns(&Lock::from_address(&mine(5))));
        assert!(Ledger::from_json(&ledger.to_json(), Network::Mainnet).is_err());
    }

    #[test]
    fn listsinceblock_returns_only_what_came_after() {
        let (mut ledger, _) = funded();
        let (hash2, _) = block(2, vec![]);
        let second = tx(
            vec![OutPoint::new(hash::txid(b"more"), 0)],
            vec![(mine(3), oag("1"))],
            b"",
        );
        let (hash3, block3) = block(3, vec![second.clone()]);
        ledger.connect(hash3, &block3);

        let all = ledger.list_since(None, 1).unwrap();
        assert_eq!(all["transactions"].as_array().unwrap().len(), 2);
        let after = ledger.list_since(Some(hash2), 1).unwrap();
        let rows = after["transactions"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["txid"], second.txid().to_string());
        assert_eq!(after["lastblock"], hash3.to_string());
        // 6 承認を求めれば、6 つ前のブロックを次の起点として返す。
        grow(&mut ledger, 10);
        let deep = ledger.list_since(None, 6).unwrap();
        assert_eq!(deep["lastblock"], block(5, vec![]).0.to_string());
        assert!(ledger
            .list_since(Some(hash::block_hash(b"unknown")), 1)
            .is_err());
    }

    #[test]
    fn listtransactions_pages_from_the_newest_in_time_order() {
        let (mut ledger, _) = funded();
        for (height, tag) in [(3u64, b"a"), (4, b"b"), (5, b"c")] {
            let incoming = tx(
                vec![OutPoint::new(hash::txid(tag), 0)],
                vec![(mine(1), oag("1"))],
                b"",
            );
            let (hash, block) = block(height, vec![incoming]);
            ledger.connect(hash, &block);
        }
        let last_two = ledger.list_transactions(2, 0);
        assert_eq!(last_two.len(), 2);
        assert_eq!(last_two[0]["blockheight"], 4);
        assert_eq!(last_two[1]["blockheight"], 5);
        let skipped = ledger.list_transactions(2, 3);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0]["blockheight"], 2);
    }
}
