//! ウォレットの RPC (`oag-wallet serve`) を、本物の regtest のノードを相手に
//! 動かす (`docs/SPEC.md` §16.10)。
//!
//! 掘る → 鎖を追う → 残高 → 鍵を開ける → 送る → 掘る → 承認、まで通す。
//! リオーグの扱いは `ledger` の単体試験で確かめている。

use oag_consensus::lock::Lock;
use oag_consensus::params;
use oag_node::service::{MiningMode, NodeEvent, NodeHandle, NodeService};
use oag_node::start_rpc;
use oag_primitives::{Address, Network};
use oag_rpc::auth::Credential;
use oag_rpc::client::Client;
use oag_wallet::keystore::Keystore;
use oag_wallet::serve::{start, Options, ServeHandle};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const NETWORK: Network = Network::Regtest;
const PASS: &str = "correct horse battery staple";
/// 使える残高を作るのに要る高さ。コインベースの成熟に 120 ブロック。
const MINE_TO: u64 = params::COINBASE_MATURITY + 10;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "oag-serve-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn mine(handle: &NodeHandle, payout: &Address, blocks: u64) {
    let mut events = handle.subscribe();
    handle
        .start_mining(
            Lock::from_address(payout),
            Some(blocks),
            MiningMode::light(),
        )
        .await
        .unwrap();
    let wait = async {
        loop {
            match events.recv().await {
                Ok(NodeEvent::MiningStopped) => return,
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(300), wait)
        .await
        .expect("mining does not finish");
}

/// 要求を 1 つ送り、応答をそのまま返す。
async fn rpc(serve: &ServeHandle, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "1.0", "id": "t", "method": method, "params": params });
    serde_json::from_str(&serve.call(&body.to_string()).await).unwrap()
}

/// 成功を期待して結果を返す。
async fn ok(serve: &ServeHandle, method: &str, params: Value) -> Value {
    let reply = rpc(serve, method, params).await;
    assert!(reply["error"].is_null(), "{method} failed: {reply}");
    reply["result"].clone()
}

/// 失敗を期待して、その番号を返す。
async fn err(serve: &ServeHandle, method: &str, params: Value) -> i64 {
    let reply = rpc(serve, method, params).await;
    reply["error"]["code"]
        .as_i64()
        .unwrap_or_else(|| panic!("{method} did not fail: {reply}"))
}

#[test]
fn a_service_can_receive_unlock_and_send_through_the_wallet_rpc() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = TempDir::new("flow");
    let service = NodeService::start(NETWORK, &dir.0).expect("a node can be started");
    let node = service.handle();
    let wallet_path = dir.0.join("wallet.json");
    Keystore::create(&wallet_path, NETWORK, PASS.as_bytes(), "").unwrap();
    let (bob, _) = Keystore::create(&dir.0.join("bob.json"), NETWORK, PASS.as_bytes(), "").unwrap();
    let bob = bob.default_address().unwrap();
    let marker = dir.0.join("notified");

    runtime.block_on(async {
        let node_addr = start_rpc(node.clone(), "127.0.0.1:0".parse().unwrap(), &dir.0)
            .await
            .unwrap();
        let options = Options {
            network: NETWORK,
            wallet: wallet_path.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            node: node_addr,
            node_datadir: dir.0.clone(),
            walletnotify: Some(format!("touch {}-%s", marker.display())),
        };
        // 初めての起動はパスフレーズが要る。
        assert!(start(options.clone(), None).await.is_err());
        let serve = start(options, Some(PASS.as_bytes())).await.unwrap();

        // ── 受け取る ──
        let address = ok(&serve, "getnewaddress", json!([])).await;
        let address = Address::decode(address.as_str().unwrap()).unwrap();
        let mine_check = ok(&serve, "validateaddress", json!([address.to_string()])).await;
        assert_eq!(mine_check["ismine"], true);
        let bob_check = ok(&serve, "validateaddress", json!([bob.to_string()])).await;
        assert_eq!(bob_check["ismine"], false);

        mine(&node, &address, MINE_TO).await;
        serve.sync_now().await.unwrap();
        let info = ok(&serve, "getwalletinfo", json!([])).await;
        assert_eq!(info["blocks"], MINE_TO);
        assert_eq!(info["scanning"], false);
        // 高さ 131 のブロックで使えるのは、高さ 11 までの報酬 11 個。
        assert_eq!(ok(&serve, "getbalance", json!([])).await, "110");
        assert_eq!(info["immature_balance"], "1190");
        assert_eq!(info["unlocked_until"], 0);

        // ── 閉じているうちは送れない ──
        assert_eq!(
            err(&serve, "sendtoaddress", json!([bob.to_string(), "12.5"])).await,
            -13
        );
        assert_eq!(
            err(&serve, "walletpassphrase", json!(["wrong passphrase", 60])).await,
            -14
        );
        ok(&serve, "walletpassphrase", json!([PASS, 60])).await;
        assert!(
            ok(&serve, "getwalletinfo", json!([])).await["unlocked_until"]
                .as_i64()
                .unwrap()
                > 0
        );

        // ── 送る ──
        assert_eq!(
            err(&serve, "sendtoaddress", json!([bob.to_string(), "100000"])).await,
            -6
        );
        let txid = ok(&serve, "sendtoaddress", json!([bob.to_string(), "12.5"])).await;
        let txid = txid.as_str().unwrap().to_string();
        let pending = ok(&serve, "gettransaction", json!([txid])).await;
        assert_eq!(pending["confirmations"], 0);
        assert_eq!(pending["details"][0]["category"], "send");
        assert_eq!(pending["details"][0]["amount"], "-12.5");

        let before = ok(&serve, "listsinceblock", json!([])).await["lastblock"].clone();
        mine(&node, &bob, 1).await;
        serve.sync_now().await.unwrap();
        let confirmed = ok(&serve, "gettransaction", json!([txid])).await;
        assert_eq!(confirmed["confirmations"], 1);
        assert_eq!(confirmed["amount"], "-12.5");
        assert!(confirmed["fee"].as_str().unwrap().starts_with('-'));
        let since = ok(&serve, "listsinceblock", json!([before])).await;
        let rows = since["transactions"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["txid"] == txid.as_str()), "{since}");

        // 鍵を閉じれば、また送れない。
        ok(&serve, "walletlock", json!([])).await;
        assert_eq!(
            err(&serve, "sendtoaddress", json!([bob.to_string(), "1"])).await,
            -13
        );

        // ── 知らせ ──
        let notified = PathBuf::from(format!("{}-{txid}", marker.display()));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !notified.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "--walletnotify did not run"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // ── HTTP と合言葉 ──
        let client = Client::new(serve.addr, serve.credential.clone());
        let balance = client.call("getbalance", json!([])).await.unwrap();
        assert!(balance.is_string(), "amounts must be strings: {balance}");
        let stranger = Client::new(serve.addr, Credential::from_userpass("__cookie__:nope"));
        assert!(stranger.call("getbalance", json!([])).await.is_err());
        assert_eq!(
            err(&serve, "dumpprivkey", json!([address.to_string()])).await,
            -32601
        );
    });
    drop(service);
}
