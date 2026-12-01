//! `cargo run -p testtarget [-- --hardened] [--port 8088]`: run the weak (or hardened) target by hand.

use testtarget::{serve_on, Mode};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = if args.iter().any(|a| a == "--hardened") { Mode::Hardened } else { Mode::Weak };
    let port: u16 = args
        .iter()
        .position(|a| a == "--port")
        .and_then(|i| args.get(i + 1))
        .and_then(|p| p.parse().ok())
        .unwrap_or(8088);

    let server = serve_on(format!("127.0.0.1:{port}").parse().unwrap(), mode).await;
    println!("testtarget ({mode:?}) listening on http://{}", server.addr);
    println!("scope entry:  - host: 127.0.0.1:{port}\n                scheme: http");
    tokio::signal::ctrl_c().await.ok();
}
