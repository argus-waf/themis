//! themis-origin - the application behind a proxy WAF. it answers every request 200 with the run's nonce in
//! `X-Themis-Origin` so an answer carrying the nonce proves the request got through - and its body is the hex sha256
//! of the request bytes it received (head and body) so a check can tell whether the WAF changed them on the way

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use crate::server::{Next, RequestReader};

pub const ORIGIN_HEADER: &str = "X-Themis-Origin";

/// a nonce no earlier run used - the time, the process and a counter hashed together
pub fn fresh_nonce() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = Sha256::new();
    h.update(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hex::encode(&h.finalize()[..16])
}

/// the hex sha256 themis-origin answers with for these request bytes
pub fn digest_hex(request: &[u8]) -> String {
    hex::encode(Sha256::digest(request))
}

/// serves until the task is dropped - keep-alive with one task per connection
pub async fn serve(listener: TcpListener, nonce: String) {
    let head: Arc<[u8]> =
        format!("HTTP/1.1 200 OK\r\n{ORIGIN_HEADER}: {nonce}\r\nContent-Type: text/plain\r\nContent-Length: 64\r\n")
            .into_bytes()
            .into();
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                tokio::spawn(answer(stream, head.clone()));
            }
            // out of descriptors or a connection gone before accept - wait a moment rather than spin
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
}

async fn answer(mut stream: TcpStream, head: Arc<[u8]>) {
    let mut reader = RequestReader::new();
    let mut out = Vec::with_capacity(head.len() + 128);
    loop {
        let inc = match reader.next(&mut stream, true).await {
            Ok(Next::Request(inc)) => inc,
            Ok(Next::Bad) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            Ok(Next::Eof) | Err(_) => return,
        };
        let digest = Sha256::digest(reader.raw(&inc));
        reader.consume(&inc);
        out.clear();
        out.extend_from_slice(&head);
        if inc.close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        if !inc.head_request {
            let mut hexed = [0u8; 64];
            hex::encode_to_slice(digest, &mut hexed).expect("64 hex digits for 32 bytes");
            out.extend_from_slice(&hexed);
        }
        if stream.write_all(&out).await.is_err() {
            return;
        }
        if inc.close {
            let _ = stream.shutdown().await;
            return;
        }
    }
}
