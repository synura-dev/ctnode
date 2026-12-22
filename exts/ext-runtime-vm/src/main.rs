use clap::Parser;
use ext_runtime_vm::driver::VmDriver;
use ext_runtime_vm::qemu::set_pdeathsig_sigterm;
use ext_runtime_vm::rpc::serve_unix;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Parser, Debug)]
#[command(name = "ctnode-driver-vm", about = "QEMU/KVM microVM driver for ctnode")]
struct Args {
    /// Unix socket path to listen on (0600).
    #[arg(long)]
    socket: PathBuf,

    /// State directory for sandboxes (0700).
    #[arg(long)]
    state_dir: PathBuf,
}

#[tokio::main]
async fn main() {
    let _ = set_pdeathsig_sigterm();
    let args = Args::parse();
    let driver = VmDriver::new(args.state_dir);
    let shutdown = Arc::new(Notify::new());

    let sd_sig = Arc::clone(&shutdown);
    tokio::spawn(async move {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        sd_sig.notify_waiters();
    });

    if let Err(e) = serve_unix(&args.socket, driver, shutdown).await {
        eprintln!("ctnode-driver-vm error: {e}");
        std::process::exit(1);
    }
}
