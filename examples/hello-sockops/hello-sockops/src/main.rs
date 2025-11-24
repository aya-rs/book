use anyhow::Context as _;
use aya::programs::{CgroupAttachMode, SockOps};
use aya_log::EbpfLogger;
use log::{info, warn};
use tokio::signal;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    env_logger::init();

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Ebpf::load_file` instead.
    let mut bpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/hello-sockops"
    )))?;
    match EbpfLogger::init(&mut bpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            // SAFETY: The logger owns the fd, and `flush` does not close
            // or replace it.
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )
            }?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    const PROGRAM_NAME: &str = "hello_sockops";
    let program: &mut SockOps = bpf
        .program_mut(PROGRAM_NAME)
        .with_context(|| format!("no eBPF program named {PROGRAM_NAME}"))?
        .try_into()?;
    program.load()?;
    // The root of the cgroup v2 hierarchy, so the program sees every socket on
    // the system.
    const CGROUP_PATH: &str = "/sys/fs/cgroup";
    let cgroup = std::fs::File::open(CGROUP_PATH)
        .with_context(|| format!("failed to open {CGROUP_PATH}"))?;
    // `AllowMultiple` lets this program run alongside any others attached to
    // the same cgroup rather than excluding them.
    program
        .attach(cgroup, CgroupAttachMode::AllowMultiple)
        .with_context(|| format!("failed to attach to {CGROUP_PATH}"))?;

    let ctrl_c = signal::ctrl_c();
    info!("Waiting for Ctrl-C...");
    ctrl_c.await?;
    info!("Exiting...");

    Ok(())
}
