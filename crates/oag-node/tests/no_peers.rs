//! ピアが 1 本も無いときは、mainnet では掘らないこと。
//!
//! 誰とも繋がっていないノードが掘ると、自分だけの鎖ができる。初めての
//! 起動で繋がらないまま掘り、ジェネシスから別の鎖を伸ばしたノードが
//! 実際にあった。Bitcoin Core と同じく、testnet と regtest には課さない。

use oag_consensus::lock::Lock;
use oag_node::service::NodeService;
use oag_primitives::{Address, Network, SecretKey};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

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
            "oag-no-peers-{tag}-{}-{n}-{nanos}",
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

fn payout(network: Network) -> Lock {
    Lock::from_address(&Address::from_pubkey(
        network,
        &SecretKey::generate().public_key(),
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mainnet_node_with_no_peers_hands_out_no_mining_job() {
    let dir = TempDir::new("mainnet");
    let service = NodeService::start(Network::Mainnet, &dir.0).expect("a node can be started");
    let handle = service.handle();
    let refused = handle.mining_job(payout(Network::Mainnet), 0).await;
    let message = refused.expect_err("a job was handed out with no peers");
    assert!(message.contains("no peers"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_regtest_node_mines_alone() {
    let dir = TempDir::new("regtest");
    let service = NodeService::start(Network::Regtest, &dir.0).expect("a node can be started");
    let handle = service.handle();
    assert!(handle.mining_job(payout(Network::Regtest), 0).await.is_ok());
}
