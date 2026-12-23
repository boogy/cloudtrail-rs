//! A one-shot HTTP endpoint that records the request an SDK client sends.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_sdk_s3::config::{Credentials, SharedCredentialsProvider};

/// Returns a config that points at a local endpoint, and a channel yielding
/// the head of the first request, lowercased. The endpoint answers 403.
pub fn capture_request() -> (SdkConfig, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind capture endpoint");
    let endpoint = format!("http://{}", listener.local_addr().expect("local_addr"));
    let (sender, request) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept request");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let mut head = Vec::new();
        let mut chunk = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk).expect("read request") {
                0 => break,
                n => head.extend_from_slice(&chunk[..n]),
            }
        }
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .expect("write response");
        let _ = sender.send(String::from_utf8_lossy(&head).to_lowercase());
    });
    let conf = SdkConfig::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new("us-east-1"))
        .endpoint_url(endpoint)
        .credentials_provider(SharedCredentialsProvider::new(Credentials::new(
            "test", "test", None, None, "capture",
        )))
        .build();
    (conf, request)
}
