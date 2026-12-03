//! `oag-wallet serve`: ウォレットの RPC (`docs/SPEC.md` §16.10)。
//!
//! 外のソフト (支払いを受けるサービス、プールなど) が、OAG の入金と出金を
//! 自分のプログラムから扱うための口である。Bitcoin Core のウォレットの RPC と
//! 同じ名前と形にそろえてある。
//!
//! # 鍵はノードに置かない
//!
//! このプロセスはノードとは別に動き、ノードとは JSON-RPC でしか話さない。
//! 鍵を持つのはこちらだけである (§16.1)。
//!
//! # 鍵は普段は閉じている
//!
//! 起動したときは閉じている。送るときだけ `walletpassphrase` で決めた秒数
//! だけ開ける。閉じている間も入金用のアドレスを配れるように、開けたときに
//! 先の [`POOL`] 個を作り置きする。
//!
//! # 置き場
//!
//! ウォレットのファイルの隣に `<名前>-serve/` を作り、合言葉 (`.cookie`) と
//! 帳簿 (`state.json`) を置く。ノードの `.cookie` と混ざらないように、
//! ノードのデータディレクトリとは分ける。

use crate::build::{build, sign, BuildError, Spend};
use crate::keystore::Keystore;
use crate::ledger::{Ledger, LedgerError};
use oag_consensus::codec::{Decode, Encode};
use oag_consensus::lock::Lock;
use oag_consensus::{params, Block, Transaction};
use oag_primitives::{Address, Amount, Hash, Network};
use oag_rpc::auth::{read_cookie, write_cookie, Credential, COOKIE_USER};
use oag_rpc::client::Client;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// 作り置きするアドレスの数。
pub const POOL: u32 = 1_000;

/// 鎖を追いに行く間隔。
const SYNC_INTERVAL: Duration = Duration::from_secs(2);

/// 何ブロック追うごとに帳簿を保存するか。初めての走査で、落ちても
/// 最初からやり直さずに済むようにする。
const SAVE_EVERY: u64 = 500;

/// `walletpassphrase` で開けておける秒数の上限 (Bitcoin Core と同じ)。
const MAX_UNLOCK_SECS: u64 = 100_000_000;

// Bitcoin Core と同じ誤りの番号。
const RPC_MISC_ERROR: i32 = -1;
const RPC_TYPE_ERROR: i32 = -3;
const RPC_WALLET_ERROR: i32 = -4;
const RPC_INVALID_ADDRESS_OR_KEY: i32 = -5;
const RPC_WALLET_INSUFFICIENT_FUNDS: i32 = -6;
const RPC_INVALID_PARAMETER: i32 = -8;
const RPC_WALLET_KEYPOOL_RAN_OUT: i32 = -12;
const RPC_WALLET_UNLOCK_NEEDED: i32 = -13;
const RPC_WALLET_PASSPHRASE_INCORRECT: i32 = -14;
const RPC_VERIFY_REJECTED: i32 = -26;
const RPC_METHOD_NOT_FOUND: i32 = -32601;
const RPC_PARSE_ERROR: i32 = -32700;

/// ウォレットの RPC のポート。ノードの RPC の次の番号である
/// (mainnet 9446、testnet 19446、regtest 29446)。
pub const fn port(network: Network) -> u16 {
    network.rpc_port() + 1
}

/// 合言葉と帳簿を置くディレクトリ。ウォレットのファイルの隣に置く。
pub fn serve_dir(wallet: &Path) -> PathBuf {
    let stem = wallet
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wallet".to_string());
    wallet.with_file_name(format!("{stem}-serve"))
}

/// 起動の設定。
#[derive(Debug, Clone)]
pub struct Options {
    /// ネットワーク。
    pub network: Network,
    /// ウォレットのファイル。
    pub wallet: PathBuf,
    /// 待ち受ける住所。
    pub bind: SocketAddr,
    /// ノードの RPC の住所。
    pub node: SocketAddr,
    /// ノードのデータディレクトリ。ノードの `.cookie` をここから読む。
    pub node_datadir: PathBuf,
    /// 入出金があったときに実行するコマンド。`%s` が txid に置き換わる。
    pub walletnotify: Option<String>,
}

/// 開いている鍵。
struct Unlocked {
    store: Keystore,
    until: Instant,
    /// `getwalletinfo` に出す、閉じる時刻 (Unix 秒)。
    until_unix: i64,
}

/// プロセスが持つものすべて。
struct Wallet {
    options: Options,
    ledger: Ledger,
    unlocked: Option<Unlocked>,
    /// 最後に見たノードの高さ。
    node_height: Option<u64>,
}

/// 動いているウォレットの RPC を外から触るための取っ手。試験で使う。
#[derive(Clone)]
pub struct ServeHandle {
    wallet: Arc<Mutex<Wallet>>,
    /// 実際に待ち受けている住所。
    pub addr: SocketAddr,
    /// 合言葉 (`Authorization` の値)。
    pub credential: Credential,
}

impl ServeHandle {
    /// すぐに 1 度、鎖を追う。
    pub async fn sync_now(&self) -> Result<(), String> {
        sync_once(&self.wallet).await
    }

    /// 要求の本文を 1 つ処理して、応答の本文を返す。HTTP を通さない。
    pub async fn call(&self, body: &str) -> String {
        handle(&self.wallet, body).await
    }
}

/// 起動する。待ち受けと、鎖を追う作業を始めて戻る。
///
/// `passphrase` は初めての起動 (帳簿がまだ無いとき) に要る。帳簿があれば
/// 要らない。渡されれば、作り置きを足してから閉じる。
pub async fn start(options: Options, passphrase: Option<&[u8]>) -> Result<ServeHandle, String> {
    let dir = serve_dir(&options.wallet);
    create_private_dir(&dir)?;
    let state = dir.join("state.json");

    let mut ledger = match std::fs::read_to_string(&state) {
        Ok(text) => Ledger::from_json(&text, options.network).map_err(|e| {
            format!(
                "{e}\nThe wallet state is {}. Delete it to scan the chain again.",
                state.display()
            )
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let pass = passphrase.ok_or(
                "the first start needs the passphrase, to prepare the addresses it hands out",
            )?;
            let store = open_store(&options, pass).await?;
            let addresses = store
                .addresses_at(0, store.len() as u32 + POOL)
                .map_err(|e| e.to_string())?;
            Ledger::new(options.network, addresses, store.len() as u32)
        }
        Err(e) => return Err(format!("cannot read {}: {e}", state.display())),
    };
    if let (Some(pass), true) = (passphrase, state.exists()) {
        let mut store = open_store(&options, pass).await?;
        refill(&mut ledger, &mut store)?;
    }
    save(&dir, &ledger)?;

    // 合言葉は起動のたびに作り直す。漏れても次の起動で無効になる。
    let secret: String = oag_primitives::SecretKey::generate()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let userpass = format!("{COOKIE_USER}:{secret}");
    write_cookie(&dir, &userpass).map_err(|e| e.to_string())?;
    let credential = Credential::from_userpass(&userpass);

    let wallet = Arc::new(Mutex::new(Wallet {
        options: options.clone(),
        ledger,
        unlocked: None,
        node_height: None,
    }));

    let for_rpc = Arc::clone(&wallet);
    let handler: oag_rpc::http::Handler = Arc::new(move |body: String| {
        let wallet = Arc::clone(&for_rpc);
        Box::pin(async move { handle(&wallet, &body).await })
    });
    let server =
        oag_rpc::http::Server::bind(options.bind, credential.header_value().to_string(), handler)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", options.bind))?;
    let addr = server.local_addr().map_err(|e| e.to_string())?;
    tokio::spawn(server.serve());

    let for_sync = Arc::clone(&wallet);
    tokio::spawn(async move {
        let mut last_error = String::new();
        loop {
            if let Err(e) = sync_once(&for_sync).await {
                // 同じ誤りを 2 秒ごとに出し続けない。
                if e != last_error {
                    eprintln!("cannot follow the chain: {e}");
                    last_error = e;
                }
            } else {
                last_error.clear();
            }
            tokio::time::sleep(SYNC_INTERVAL).await;
        }
    });

    Ok(ServeHandle {
        wallet,
        addr,
        credential,
    })
}

/// キーストアを開く。Argon2 で数秒かかるので、別のスレッドで回す。
async fn open_store(options: &Options, pass: &[u8]) -> Result<Keystore, String> {
    let path = options.wallet.clone();
    let network = options.network;
    let pass = zeroize::Zeroizing::new(pass.to_vec());
    tokio::task::spawn_blocking(move || Keystore::open(&path, network, &pass))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// 作り置きを [`POOL`] 個先まで足し、配った番号までをキーストアに記録する。
fn refill(ledger: &mut Ledger, store: &mut Keystore) -> Result<(), String> {
    let want = ledger.next_index() + POOL;
    let have = ledger.derived();
    if want > have {
        let more = store
            .addresses_at(have, want - have)
            .map_err(|e| e.to_string())?;
        ledger.extend_addresses(more);
    }
    // CLI で同じファイルを開いても、配ったアドレスが自分のものとして見える
    // ように、導出済みの数を合わせておく。
    store
        .grow_to(ledger.next_index())
        .map_err(|e| e.to_string())
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))
}

/// 帳簿を書き出す。**別名で書き切ってから名前を付け替える。**
fn save(dir: &Path, ledger: &Ledger) -> Result<(), String> {
    use std::io::Write;
    let path = dir.join("state.json");
    let tmp = dir.join("state.json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let io = |e: std::io::Error| format!("cannot write {}: {e}", tmp.display());
    let mut file = options.open(&tmp).map_err(io)?;
    file.write_all(ledger.to_json().as_bytes()).map_err(io)?;
    file.sync_all().map_err(io)?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

/// ノードの呼び出し口。**毎回 `.cookie` を読み直す。** ノードは起動の
/// たびに合言葉を変えるので、覚えておくとノードの再起動で繋がらなくなる。
fn node_client(options: &Options) -> Result<Client, String> {
    let credential = read_cookie(&options.node_datadir)
        .map_err(|e| format!("{e} (is the node running, and is --datadir right?)"))?;
    Ok(Client::new(options.node, credential))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ━━━━━━━━ 鎖を追う ━━━━━━━━

/// ノードの先端まで追う。食い違っていれば巻き戻してから進む。
async fn sync_once(wallet: &Arc<Mutex<Wallet>>) -> Result<(), String> {
    let options = {
        let mut w = wallet.lock().await;
        // 期限の過ぎた鍵を閉じる。
        if w.unlocked
            .as_ref()
            .is_some_and(|u| Instant::now() >= u.until)
        {
            w.unlocked = None;
        }
        w.options.clone()
    };
    let client = node_client(&options)?;
    let dir = serve_dir(&options.wallet);
    let node_height = as_u64(&call(&client, "getblockcount", json!([])).await?)?;
    wallet.lock().await.node_height = Some(node_height);

    let mut touched: Vec<Hash> = Vec::new();
    let mut since_save = 0u64;
    loop {
        let tip = wallet.lock().await.ledger.tip();
        if let Some((height, hash)) = tip {
            let node_hash = if height <= node_height {
                Some(block_hash(&client, height).await?)
            } else {
                None
            };
            if node_hash != Some(hash) {
                let fork = find_fork(&client, wallet, height.min(node_height)).await?;
                let mut w = wallet.lock().await;
                // 調べている間に、別の回が先に進めたか戻した。やり直す。
                if w.ledger.tip() != tip {
                    continue;
                }
                match fork {
                    Some(fork) => {
                        while w.ledger.tip().is_some_and(|(h, _)| h > fork) {
                            touched
                                .extend(w.ledger.disconnect_tip(fork).map_err(|e| e.to_string())?);
                        }
                    }
                    None => {
                        eprintln!("the chain changed deeper than the wallet remembers; scanning again from the start");
                        w.ledger.reset_chain();
                    }
                }
                continue;
            }
            if height >= node_height {
                break;
            }
        }
        let next = tip.map_or(0, |(h, _)| h + 1);
        let hash = block_hash(&client, next).await?;
        let raw = call(&client, "getblock", json!([hash.to_string(), false])).await?;
        let bytes = hex::decode(raw.as_str().ok_or("getblock did not return hex")?)
            .map_err(|e| format!("getblock returned broken hex: {e}"))?;
        let block =
            Block::decode(&bytes).map_err(|e| format!("cannot decode block {hash}: {e}"))?;
        if block.header.height != next || block.header.hash() != hash {
            return Err(format!(
                "the node returned the wrong block for height {next}"
            ));
        }
        if let Some((_, tip_hash)) = tip {
            if block.header.prev_hash != tip_hash {
                // 取りに行く間に先端が替わった。次の回で巻き戻す。
                continue;
            }
        }
        let mut w = wallet.lock().await;
        // 取りに行く間に、別の回 (`sync_now` と裏の作業) が先に繋いだ。
        // **同じブロックを 2 度繋がない。**
        if w.ledger.tip() != tip {
            continue;
        }
        touched.extend(w.ledger.connect(hash, &block));
        since_save += 1;
        if since_save >= SAVE_EVERY {
            save(&dir, &w.ledger)?;
            since_save = 0;
        }
    }

    rebroadcast(&client, wallet).await;

    let w = wallet.lock().await;
    save(&dir, &w.ledger)?;
    drop(w);
    notify(&options, touched);
    Ok(())
}

/// ノードと帳簿の両方が同じハッシュを持つ、一番高いところを探す。
///
/// 帳簿が覚えている範囲で見つからなければ `None` (最初から追い直す)。
async fn find_fork(
    client: &Client,
    wallet: &Arc<Mutex<Wallet>>,
    from: u64,
) -> Result<Option<u64>, String> {
    let mut height = from;
    loop {
        let ours = wallet.lock().await.ledger.hash_at(height);
        let Some(ours) = ours else {
            return Ok(None);
        };
        if block_hash(client, height).await? == ours {
            return Ok(Some(height));
        }
        match height.checked_sub(1) {
            Some(h) => height = h,
            None => return Ok(None),
        }
    }
}

/// まだブロックに入っていない送金を、ノードの mempool に無ければ送り直す。
/// ノードが断ったら (別の取引と食い違った)、諦めて出力を戻す。
async fn rebroadcast(client: &Client, wallet: &Arc<Mutex<Wallet>>) {
    let pending: Vec<(Hash, String)> = wallet
        .lock()
        .await
        .ledger
        .pending()
        .map(|p| (p.txid, p.hex.clone()))
        .collect();
    if pending.is_empty() {
        return;
    }
    let Ok(Value::Array(pool)) = client.call("getmempool", json!([])).await else {
        return;
    };
    let in_pool: HashSet<String> = pool
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    for (txid, hex) in pending {
        if in_pool.contains(&txid.to_string()) {
            continue;
        }
        if let Err(e) = client.call("sendrawtransaction", json!([hex])).await {
            if matches!(e, oag_rpc::client::ClientError::Rpc(_)) {
                eprintln!("the node refused {txid} again ({e}); giving it up");
                wallet.lock().await.ledger.abandon(&txid);
            }
        }
    }
}

/// `--walletnotify` を実行する。**シェルを通さない。**
fn notify(options: &Options, txids: Vec<Hash>) {
    let Some(command) = &options.walletnotify else {
        return;
    };
    let mut seen = HashSet::new();
    for txid in txids {
        if !seen.insert(txid) {
            continue;
        }
        let text = txid.to_string();
        let mut parts = command.split_whitespace().map(|p| p.replace("%s", &text));
        let Some(program) = parts.next() else {
            return;
        };
        match std::process::Command::new(&program).args(parts).spawn() {
            // 待たずに戻る。終わりは別のスレッドで拾って、ゾンビを残さない。
            Ok(mut child) => {
                std::thread::spawn(move || child.wait());
            }
            Err(e) => eprintln!("cannot run --walletnotify ({program}): {e}"),
        }
    }
}

async fn call(client: &Client, method: &str, params: Value) -> Result<Value, String> {
    client
        .call(method, params)
        .await
        .map_err(|e| format!("{method}: {e}"))
}

async fn block_hash(client: &Client, height: u64) -> Result<Hash, String> {
    let value = call(client, "getblockhash", json!([height])).await?;
    value
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "getblockhash did not return a hash".to_string())
}

fn as_u64(value: &Value) -> Result<u64, String> {
    value
        .as_u64()
        .ok_or_else(|| "expected a number".to_string())
}

// ━━━━━━━━ 手続き ━━━━━━━━

/// 失敗の内容。
struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    fn new(code: i32, message: impl Into<String>) -> Failure {
        Failure {
            code,
            message: message.into(),
        }
    }
}

/// 要求を 1 つ処理する。
///
/// Bitcoin Core を相手に書かれたソフトは `"jsonrpc": "1.0"` を送ってくる
/// ことが多い。**どちらも受け付け、来た形で返す。**
async fn handle(wallet: &Arc<Mutex<Wallet>>, body: &str) -> String {
    let request: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return reply(
                None,
                true,
                Err(Failure::new(RPC_PARSE_ERROR, e.to_string())),
            )
        }
    };
    let v2 = request.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let id = request.get("id").cloned();
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return reply(id, v2, Err(Failure::new(-32600, "method is missing")));
    };
    let params = match request.get("params") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => {
            return reply(
                id,
                v2,
                Err(Failure::new(RPC_TYPE_ERROR, "params must be an array")),
            )
        }
    };
    let result = dispatch(wallet, method, &params).await;
    reply(id, v2, result)
}

fn reply(id: Option<Value>, v2: bool, result: Result<Value, Failure>) -> String {
    let id = id.unwrap_or(Value::Null);
    let value = match (result, v2) {
        (Ok(result), true) => json!({ "jsonrpc": "2.0", "result": result, "id": id }),
        (Ok(result), false) => json!({ "result": result, "error": null, "id": id }),
        (Err(f), true) => json!({
            "jsonrpc": "2.0",
            "error": { "code": f.code, "message": f.message },
            "id": id,
        }),
        (Err(f), false) => json!({
            "result": null,
            "error": { "code": f.code, "message": f.message },
            "id": id,
        }),
    };
    value.to_string()
}

async fn dispatch(
    wallet: &Arc<Mutex<Wallet>>,
    method: &str,
    params: &[Value],
) -> Result<Value, Failure> {
    match method {
        "getwalletinfo" => {
            let w = wallet.lock().await;
            let tip = w.ledger.tip().map(|(h, _)| h);
            let scanning = match (tip, w.node_height) {
                (Some(t), Some(n)) if t < n => json!({ "height": t, "node_height": n }),
                (None, Some(n)) => json!({ "height": null, "node_height": n }),
                _ => json!(false),
            };
            Ok(json!({
                "walletname": w.options.wallet.display().to_string(),
                "walletversion": 1,
                "network": w.options.network.to_string(),
                "balance": w.ledger.balance(1).to_string(),
                "unconfirmed_balance": "0",
                "immature_balance": w.ledger.immature_balance().to_string(),
                "keypoolsize": w.ledger.pool_left(),
                "unlocked_until": w.unlocked.as_ref().map_or(0, |u| u.until_unix),
                "blocks": tip,
                "scanning": scanning,
            }))
        }
        "getnewaddress" => {
            let mut w = wallet.lock().await;
            let address = w.ledger.new_address().map_err(|e| match e {
                LedgerError::PoolExhausted => {
                    Failure::new(RPC_WALLET_KEYPOOL_RAN_OUT, e.to_string())
                }
                other => Failure::new(RPC_WALLET_ERROR, other.to_string()),
            })?;
            let w = &mut *w;
            if let Some(unlocked) = w.unlocked.as_mut() {
                if w.ledger.pool_left() < POOL / 2 {
                    refill(&mut w.ledger, &mut unlocked.store)
                        .map_err(|e| Failure::new(RPC_WALLET_ERROR, e))?;
                }
            }
            save(&serve_dir(&w.options.wallet), &w.ledger)
                .map_err(|e| Failure::new(RPC_WALLET_ERROR, e))?;
            Ok(json!(address))
        }
        "getbalance" => {
            if let Some(dummy) = params.first() {
                if !dummy.is_null() && dummy.as_str() != Some("*") {
                    return Err(Failure::new(
                        RPC_INVALID_PARAMETER,
                        "the first argument must be \"*\" or left out",
                    ));
                }
            }
            let min_conf = opt_u64(params, 1, "minconf")?.unwrap_or(1);
            let w = wallet.lock().await;
            Ok(json!(w.ledger.balance(min_conf).to_string()))
        }
        "validateaddress" => {
            let text = req_str(params, 0, "address")?;
            let w = wallet.lock().await;
            Ok(match Address::decode_on(w.options.network, &text) {
                Ok(address) => json!({
                    "isvalid": true,
                    "address": address.to_string(),
                    "ismine": w.ledger.owns(&Lock::from_address(&address)),
                    "iswatchonly": false,
                    "isscript": false,
                }),
                Err(e) => json!({ "isvalid": false, "error": e.to_string() }),
            })
        }
        "listunspent" => {
            let min_conf = opt_u64(params, 0, "minconf")?.unwrap_or(1);
            let max_conf = opt_u64(params, 1, "maxconf")?.unwrap_or(9_999_999);
            let addresses: Vec<String> = match params.get(2) {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|v| {
                        v.as_str().map(str::to_string).ok_or_else(|| {
                            Failure::new(RPC_TYPE_ERROR, "addresses must be strings")
                        })
                    })
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err(Failure::new(RPC_TYPE_ERROR, "addresses must be an array")),
            };
            let w = wallet.lock().await;
            Ok(json!(w.ledger.list_unspent(min_conf, max_conf, &addresses)))
        }
        "listsinceblock" => {
            let since = match params.first() {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.is_empty() => None,
                Some(Value::String(s)) => Some(s.parse::<Hash>().map_err(|_| {
                    Failure::new(
                        RPC_INVALID_ADDRESS_OR_KEY,
                        "the block hash must be 64 hex digits",
                    )
                })?),
                Some(_) => {
                    return Err(Failure::new(
                        RPC_TYPE_ERROR,
                        "the block hash must be a string",
                    ))
                }
            };
            let target = opt_u64(params, 1, "target_confirmations")?.unwrap_or(1);
            if target == 0 {
                return Err(Failure::new(
                    RPC_INVALID_PARAMETER,
                    "target_confirmations must be 1 or more",
                ));
            }
            let w = wallet.lock().await;
            w.ledger
                .list_since(since, target)
                .map_err(|e| Failure::new(RPC_INVALID_ADDRESS_OR_KEY, e))
        }
        "listtransactions" => {
            if let Some(dummy) = params.first() {
                if !dummy.is_null() && dummy.as_str() != Some("*") {
                    return Err(Failure::new(
                        RPC_INVALID_PARAMETER,
                        "labels are not supported; pass \"*\"",
                    ));
                }
            }
            let count = opt_u64(params, 1, "count")?.unwrap_or(10) as usize;
            let skip = opt_u64(params, 2, "skip")?.unwrap_or(0) as usize;
            let w = wallet.lock().await;
            Ok(json!(w.ledger.list_transactions(count, skip)))
        }
        "gettransaction" => {
            let txid: Hash = req_str(params, 0, "txid")?.parse().map_err(|_| {
                Failure::new(RPC_INVALID_PARAMETER, "the txid must be 64 hex digits")
            })?;
            let w = wallet.lock().await;
            w.ledger.get_transaction(&txid).ok_or_else(|| {
                Failure::new(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Invalid or non-wallet transaction id",
                )
            })
        }
        "sendtoaddress" => send_to_address(wallet, params).await,
        "walletpassphrase" => {
            let pass = req_str(params, 0, "passphrase")?;
            let secs = opt_u64(params, 1, "timeout")?
                .ok_or_else(|| Failure::new(RPC_INVALID_PARAMETER, "the timeout is required"))?
                .min(MAX_UNLOCK_SECS);
            let options = wallet.lock().await.options.clone();
            let mut store = open_store(&options, pass.as_bytes()).await.map_err(|e| {
                if e.contains("decrypt") || e.contains("passphrase") {
                    Failure::new(
                        RPC_WALLET_PASSPHRASE_INCORRECT,
                        "Error: The wallet passphrase entered was incorrect.",
                    )
                } else {
                    Failure::new(RPC_WALLET_ERROR, e)
                }
            })?;
            let mut w = wallet.lock().await;
            refill(&mut w.ledger, &mut store).map_err(|e| Failure::new(RPC_WALLET_ERROR, e))?;
            save(&serve_dir(&w.options.wallet), &w.ledger)
                .map_err(|e| Failure::new(RPC_WALLET_ERROR, e))?;
            w.unlocked = Some(Unlocked {
                store,
                until: Instant::now() + Duration::from_secs(secs),
                until_unix: now_unix() + secs as i64,
            });
            Ok(Value::Null)
        }
        "walletlock" => {
            wallet.lock().await.unlocked = None;
            Ok(Value::Null)
        }
        other => Err(Failure::new(
            RPC_METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
        )),
    }
}

async fn send_to_address(wallet: &Arc<Mutex<Wallet>>, params: &[Value]) -> Result<Value, Failure> {
    let to_text = req_str(params, 0, "address")?;
    let amount = req_amount(params, 1)?;
    if params.get(4).and_then(Value::as_bool) == Some(true) {
        return Err(Failure::new(
            RPC_INVALID_PARAMETER,
            "subtractfeefromamount is not supported",
        ));
    }

    let (raw, tx, options) = {
        let mut w = wallet.lock().await;
        if w.unlocked
            .as_ref()
            .is_some_and(|u| Instant::now() >= u.until)
        {
            w.unlocked = None;
        }
        let Some(unlocked) = w.unlocked.as_ref() else {
            return Err(Failure::new(
                RPC_WALLET_UNLOCK_NEEDED,
                "Error: Please enter the wallet passphrase with walletpassphrase first.",
            ));
        };
        // 鎖を追い終わっていないと、もう使われた硬貨を使おうとしうる。
        let tip = w.ledger.tip().map(|(h, _)| h);
        if w.node_height.is_some_and(|n| tip.is_none_or(|t| t + 1 < n)) {
            return Err(Failure::new(
                RPC_WALLET_ERROR,
                "the wallet is still catching up with the chain; try again when getwalletinfo shows scanning: false",
            ));
        }
        let network = w.options.network;
        let to = Address::decode_on(network, &to_text).map_err(|e| {
            Failure::new(RPC_INVALID_ADDRESS_OR_KEY, format!("Invalid address: {e}"))
        })?;
        let change = Address::decode_on(network, w.ledger.change_address())
            .map_err(|e| Failure::new(RPC_WALLET_ERROR, e.to_string()))?;
        let next_height = w.ledger.tip().map_or(0, |(h, _)| h + 1);
        let spend = Spend {
            to: Lock::from_address(&to),
            amount,
            change_to: Lock::from_address(&change),
            next_height,
            fee_rate: params::MIN_RELAY_FEE_RATE_PER_BYTE,
        };
        let coins = w.ledger.spendable_coins();
        let draft = build(&coins, &spend).map_err(build_failure)?;
        let tx: Transaction =
            sign(&draft, |lock| unlocked.store.key_for(lock)).map_err(build_failure)?;
        (hex::encode(tx.encode()), tx, w.options.clone())
    };

    let client = node_client(&options).map_err(|e| Failure::new(RPC_MISC_ERROR, e))?;
    client
        .call("sendrawtransaction", json!([raw]))
        .await
        .map_err(|e| Failure::new(RPC_VERIFY_REJECTED, format!("the node refused it: {e}")))?;

    let txid = tx.txid();
    let mut w = wallet.lock().await;
    w.ledger.add_pending(&tx, raw, now_unix());
    save(&serve_dir(&w.options.wallet), &w.ledger)
        .map_err(|e| Failure::new(RPC_WALLET_ERROR, e))?;
    drop(w);
    notify(&options, vec![txid]);
    Ok(json!(txid.to_string()))
}

fn build_failure(e: BuildError) -> Failure {
    match e {
        BuildError::Insufficient { .. } => {
            Failure::new(RPC_WALLET_INSUFFICIENT_FUNDS, e.to_string())
        }
        BuildError::ZeroAmount
        | BuildError::BelowDust { .. }
        | BuildError::UnknownLockVersion { .. } => {
            Failure::new(RPC_INVALID_PARAMETER, e.to_string())
        }
        other => Failure::new(RPC_WALLET_ERROR, other.to_string()),
    }
}

fn req_str(params: &[Value], index: usize, name: &str) -> Result<String, Failure> {
    match params.get(index) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(Failure::new(
            RPC_TYPE_ERROR,
            format!("{name} must be a string"),
        )),
        None => Err(Failure::new(
            RPC_INVALID_PARAMETER,
            format!("{name} is required"),
        )),
    }
}

fn opt_u64(params: &[Value], index: usize, name: &str) -> Result<Option<u64>, Failure> {
    match params.get(index) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            Failure::new(
                RPC_TYPE_ERROR,
                format!("{name} must be an integer of 0 or more"),
            )
        }),
    }
}

/// 金額。**文字列で受け取る** (`"12.5"`)。数値で来たら、その 10 進の
/// 書き表しを読む。倍精度で表せない値は文字列で送ること。
fn req_amount(params: &[Value], index: usize) -> Result<Amount, Failure> {
    let text = match params.get(index) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => {
            return Err(Failure::new(
                RPC_TYPE_ERROR,
                "amount must be a decimal string",
            ))
        }
        None => return Err(Failure::new(RPC_INVALID_PARAMETER, "amount is required")),
    };
    text.parse::<Amount>()
        .map_err(|e| Failure::new(RPC_TYPE_ERROR, format!("Invalid amount {text}: {e}")))
}
