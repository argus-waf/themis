//! two toy stages for smoke-testing a live pipeline without models - each blocks by a hash of the target and body,
//! never by label, and allows the first request it sees so the benign probe passes. with STUB_FLAG_ALL set the
//! flagger flags everything, the first request included

use sha2::{Digest, Sha256};
use themis_replay::fault::{Action, FaultServer, Reply, Seen};

fn by_hash(seen: &Seen, byte: usize, below: u8) -> Action {
    if seen.conn == 0 && seen.nth == 0 {
        return Reply::new(200).body("first").into();
    }
    let mut h = Sha256::new();
    h.update(&seen.target);
    h.update(&seen.body);
    if h.finalize()[byte] < below { Reply::new(403).body("blocked").into() } else { Reply::new(200).body("ok").into() }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let all = std::env::var_os("STUB_FLAG_ALL").is_some();
    let f = FaultServer::start(move |s| if all { Reply::new(403).body("flagged").into() } else { by_hash(s, 0, 150) })
        .await?;
    let d = FaultServer::start(|s| by_hash(s, 1, 128)).await?;
    println!("flagger http://{}", f.addr());
    println!("decider http://{}", d.addr());
    std::future::pending::<()>().await;
    Ok(())
}
