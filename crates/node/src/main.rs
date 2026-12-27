//! ctnode: `serve [--mode cli,mcp] [--state dir] [--sock path] [--recipe file]` (daemon), `sb` (local sandboxes).
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ctnode::{monitor::MonitorCfg, recipe::NodeRecipe, serve::Mode};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ctnode", version = env!("CTNODE_VERSION"))]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct RunOpts {
    #[arg(global = true, long, env = "CTNODE_STATE", default_value_os_t = ctnode::paths::Paths::current().state)]
    state: PathBuf,
    #[arg(global = true, long, default_value_os_t = ctnode::paths::Paths::current().config.join("recipe.toml"))]
    recipe: PathBuf,
    /// owner policy file (default <config>/policy.toml; missing default = safe defaults, bad file = refuse to start)
    #[arg(global = true, long)]
    policy: Option<PathBuf>,
    /// podman API socket (inside the node container)
    #[arg(global = true, long, default_value_os_t = ctnode::paths::Paths::current().podman_sock)]
    sock: PathBuf,
    /// Sandbox runtime driver: crun-direct (default) | crun | podman | runsc-direct
    #[arg(
        global = true,
        long = "driver",
        visible_alias = "runtime",
        default_value_t = ctnode::driver::DriverKind::CrunDirect
    )]
    driver: ctnode::driver::DriverKind,
    /// Node container topology: nested (default) | sibling (host Podman socket)
    #[arg(global = true, long = "topology", env = "CTNODE_TOPOLOGY", default_value_t = ctnode::recipe::Topology::Nested)]
    topology: ctnode::recipe::Topology,
    /// Host path corresponding to --state when --topology sibling is used
    #[arg(global = true, long = "host-state-dir", env = "CTNODE_HOST_STATE_DIR")]
    host_state_dir: Option<PathBuf>,
    /// Optional directory containing extension manifests (*.toml)
    #[arg(global = true, long = "ext-dir", env = "CTNODE_EXT_DIR")]
    ext_dir: Option<PathBuf>,
    /// Trusted minisign pubkey (base64) for extension binaries; repeatable. Empty = no signed extension loads.
    #[arg(
        global = true,
        long = "ext-trusted-key",
        env = "CTNODE_EXT_TRUSTED_KEYS",
        value_delimiter = ','
    )]
    ext_trusted_keys: Vec<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// HOST, current user: delegate cgroup controllers (one-time sudo if needed). The node container installs gVisor itself.
    Install {
        /// Opt-in hard disk cap: preallocated XFS image of this size (e.g. 50G) loop-mounted with prjquota + root quota helper service.
        /// Alias --disk-size. Re-run with a bigger size to grow the image online; shrinking is not supported.
        #[arg(long, visible_alias = "disk-size", value_name = "SIZE")]
        disk_quota: Option<String>,
        /// Path of the XFS image file (default /var/lib/ctnode/disk.img).
        #[arg(long)]
        disk_image: Option<PathBuf>,
        /// Where the image is loop-mounted (default /var/lib/ctnode/disk).
        #[arg(long)]
        disk_mount: Option<PathBuf>,
        /// directory under the mount given to the node user (helper --root)
        #[arg(long)]
        disk_subdir: Option<String>,
        /// Opt-in host RAM optimisation: none (default) | zram | zswap | both. Installs only what is not already present; `uninstall` removes only what ctnode installed. Sandbox swap is unchanged.
        #[arg(long, default_value = "none")]
        mem: ctnode::hostmem::Mem,
        /// zram size: percent of RAM or absolute (e.g. 4G)
        #[arg(long, default_value = "50%")]
        zram_size: String,
        /// Print the --mem plan and script, change nothing (skips delegation/disk steps too)
        #[arg(long)]
        dry_run: bool,
    },
    /// HOST: remove the delegate drop-in (and disk-quota units) created by `install`; prints how to remove the node container/unit/volume.
    Uninstall {
        /// also delete the disk image (default: keep it)
        #[arg(long)]
        purge_data: bool,
    },
    /// ROOT service (started by `install --disk-quota`): sets XFS project quotas for the rootless node over a Unix socket.
    QuotaHelper {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value = ctnode::quota_helper::DEFAULT_SOCKET)]
        socket: PathBuf,
        /// group (name or gid) allowed to use the socket
        #[arg(long)]
        group: Option<String>,
        /// only this uid (the node user) may use the socket; required: the helper never runs without the peer check
        #[arg(long)]
        allow_uid: u32,
    },
    /// gVisor runtime management.
    Gvisor {
        #[command(subcommand)]
        cmd: GvisorCmd,
    },
    /// Secret store (<data>/secrets): the value is read from stdin only.
    Secret {
        #[command(subcommand)]
        cmd: SecretCmd,
    },
    /// MCP access tokens (<state>/mcp-tokens.json).
    Mcp {
        #[command(subcommand)]
        cmd: McpCmd,
    },
    /// Probe sandbox runtime readiness: prints codes + fix hints, exit 0 ok / 1 not ready.
    Doctor {
        #[command(flatten)]
        run: RunOpts,
    },
    /// Copy this binary + ctnode.sha256 into <dir>.
    Export { dir: std::path::PathBuf },
    /// Self-update this binary from a minisign-verified URL.
    Update {
        #[arg(long)]
        url: String,
        #[arg(long)]
        sig_url: String,
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Local sandboxes: through the daemon socket if one runs; without one only ls|inspect|logs|stats work (one direct op under the state lock).
    #[command(
        after_help = "Exit codes: exec returns the command's own code (124 = timed out); 2 = usage / refused (no daemon); 125 = ctnode tool error."
    )]
    Sb {
        #[command(subcommand)]
        cmd: ctnode::oneshot::SbCmd,
        #[command(flatten)]
        run: RunOpts,
    },
    /// Daemon: run the frontends chosen by --mode over one shared core.
    Serve {
        /// cli | mcp, comma separated (default cli)
        #[arg(
            long,
            env = "CTNODE_MODE",
            value_delimiter = ',',
            default_value = "cli"
        )]
        mode: Vec<Mode>,
        /// mcp only; loopback only
        #[arg(long)]
        mcp_addr: Option<std::net::SocketAddr>,
        #[command(flatten)]
        run: RunOpts,
    },
    /// Filter durable event logs (`<state>/events/events.jsonl`) directly without UDS or `jq`.
    Events(ctnode::oneshot::EventsOpts),
    /// External extension subcommand (`ctnode <ext> [args...]` -> `ctnode-<ext>`).
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// What a daemon invocation (`serve`) resolves to.
#[derive(Debug, PartialEq)]
struct Plan {
    modes: Vec<Mode>,
    mcp_addr: std::net::SocketAddr,
}

fn validate_serve(
    mode: Vec<Mode>,
    mcp_addr: Option<std::net::SocketAddr>,
) -> Result<Plan> {
    for (i, m) in mode.iter().enumerate() {
        if mode[..i].contains(m) {
            anyhow::bail!("--mode: {m:?} given twice");
        }
    }
    let mcp = mode.contains(&Mode::Mcp);
    if mcp_addr.is_some() && !mcp {
        anyhow::bail!("--mcp-addr needs --mode mcp");
    }
    ctnode::serve::check_modes(&mode)?;
    let mcp_addr = mcp_addr.unwrap_or_else(|| ctnode::serve::DEFAULT_MCP_ADDR.parse().unwrap());
    if mcp && !mcp_addr.ip().is_loopback() {
        anyhow::bail!("--mcp-addr {mcp_addr}: loopback only");
    }
    Ok(Plan {
        modes: mode,
        mcp_addr,
    })
}

/// `serve` -> Plan + run opts; None for the other subcommands.
fn plan_of(cmd: Cmd) -> Option<Result<(Plan, RunOpts)>> {
    match cmd {
        Cmd::Serve {
            mode,
            mcp_addr,
            run,
        } => Some(validate_serve(mode, mcp_addr).map(|p| (p, run))),
        _ => None,
    }
}

#[derive(Subcommand)]
enum GvisorCmd {
    /// Extract the embedded runsc into <state>/gvisor/<ver>/ and register the podman runtime.
    Install {
        #[arg(long, default_value_os_t = ctnode::paths::Paths::current().state)]
        state: PathBuf,
        #[arg(long, default_value = ctnode::gvisor::DEFAULT_DROPIN)]
        dropin: PathBuf,
        #[arg(long, default_value = "auto")]
        platform: String,
        #[arg(long, default_value = "none")]
        overlay2: String,
    },
}

#[derive(Subcommand)]
enum SecretCmd {
    /// Store NAME; the value is read from stdin (never argv/env).
    Set { name: String },
    /// List names only.
    #[command(alias = "ls")]
    List,
    /// Remove NAME.
    Rm { name: String },
}

#[derive(Subcommand)]
enum McpCmd {
    /// MCP over stdin/stdout, forwarded to the running daemon (`serve --mode cli`); no token, no network port.
    Stdio {
        #[arg(long, env = "CTNODE_STATE", default_value_os_t = ctnode::paths::Paths::current().state)]
        state: PathBuf,
    },
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token; printed once on stdout.
    New {
        #[arg(long, env = "CTNODE_STATE", default_value_os_t = ctnode::paths::Paths::current().state)]
        state: PathBuf,
    },
    List {
        #[arg(long, env = "CTNODE_STATE", default_value_os_t = ctnode::paths::Paths::current().state)]
        state: PathBuf,
    },
    Revoke {
        id: String,
        #[arg(long, env = "CTNODE_STATE", default_value_os_t = ctnode::paths::Paths::current().state)]
        state: PathBuf,
    },
}

fn load_policy(o: &RunOpts) -> Result<ctnode::policy_file::Loaded> {
    let path = o.policy.clone().unwrap_or_else(|| {
        ctnode::policy_file::default_path(&ctnode::paths::Paths::current().config)
    });
    Ok(ctnode::policy_file::load_effective(
        &path,
        o.policy.is_some(),
        &o.state,
    )?)
}

/// A missing recipe file means the defaults.
fn read_recipe(path: &std::path::Path) -> Result<NodeRecipe> {
    match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).with_context(|| format!("parse {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(NodeRecipe::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn agent_cfg(o: RunOpts, recipe: NodeRecipe, monitor: MonitorCfg) -> ctnode::agent::AgentCfg {
    ctnode::agent::AgentCfg {
        recipe,
        monitor,
        sock: o.sock,
        state_dir: o.state,
        driver: o.driver,
        topology: o.topology,
        host_state_dir: o.host_state_dir,
        ext_dir: o.ext_dir,
        ext_trusted_keys: o.ext_trusted_keys,
    }
}

async fn start(
    o: RunOpts,
    plan: Plan,
    pol: ctnode::policy_file::Loaded,
) -> Result<()> {
    let mut recipe = read_recipe(&o.recipe)?;
    ctnode::paths::Paths::current().fill(&mut recipe);
    recipe
        .validate()
        .map_err(|e| anyhow::anyhow!("recipe {}: {e}", o.recipe.display()))?;
    ctnode::policy_file::apply(&pol.policy, &mut recipe);
    tracing::info!("{}", ctnode::policy_file::summary(&pol).trim_end());
    for w in &pol.warnings {
        tracing::warn!("{w}");
    }
    if !pol.policy.allow_unsafe.is_empty() {
        tracing::warn!(
            target: "audit",
            "policy allow_unsafe={:?}: sandboxes may run below gVisor",
            pol.policy.allow_unsafe
        );
    }
    recipe.gateway_guard = true; // self-host: sandbox networks need the INPUT guard (ctmgr-0026)
    if std::env::var("CTNODE_ALLOW_CRUN").as_deref() == Ok("1") {
        // Only debug / `test-crun` builds honour it; owners use policy allow_unsafe "crun" in release.
        if cfg!(any(debug_assertions, feature = "test-crun")) {
            tracing::warn!(
                "CTNODE_ALLOW_CRUN=1: tenant sandboxes may run WITHOUT gVisor (tests only)"
            );
            recipe.allow_crun_for_tests = true;
        } else {
            tracing::warn!(
                "CTNODE_ALLOW_CRUN=1 ignored in release build (use policy allow_unsafe \"crun\")"
            );
        }
    }
    if recipe.oci_runtime.is_some() && !recipe.allow_crun_for_tests {
        // warn, not error: keeps old recipes booting; tenants only run ct-runsc, a verified ext runtime or (allow_unsafe) the literal "crun"
        tracing::warn!("recipe oci_runtime is ignored: tenant sandboxes use ct-runsc, a verified extension runtime, or crun when policy allow_unsafe permits");
    }
    let monitor = {
            // CT_MONITOR_INTERVAL_SECS: disk monitor period (default 10s, min 1s)
            let mut m = MonitorCfg::default();
            if let Ok(v) = std::env::var("CT_MONITOR_INTERVAL_SECS") {
                match v.parse::<u64>() {
                    Ok(s) => m.interval = std::time::Duration::from_secs(s.max(1)),
                    Err(e) => tracing::warn!(
                        "CT_MONITOR_INTERVAL_SECS={v:?} ignored ({e}); using {:?}",
                        m.interval
                    ),
                }
            }
            if let Some(n) = std::env::var("CT_MONITOR_MEASURE_FAILS")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
            {
                m.measure_fails_stop = n.max(1);
            }
            m
    };
    let cfg = agent_cfg(o, recipe, monitor);
    let stop = tokio_util::sync::CancellationToken::new();
    let s2 = stop.clone();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let (mut t, mut i) = (
            signal(SignalKind::terminate()).expect("sigterm"),
            signal(SignalKind::interrupt()).expect("sigint"),
        );
        tokio::select! { _ = t.recv() => {}, _ = i.recv() => {} }
        s2.cancel();
    });
    ctnode::serve::serve(cfg, &plan.modes, plan.mcp_addr, stop).await
}


/// Daemon events on stderr (no tracing-subscriber: binary budget, no spans); WARN+, `RUST_LOG=info|debug|trace` for more. Non-ct* crates stop at WARN (their debug can carry argv/env).
struct Stderr(tracing::Level);
struct Line(String);

impl tracing::field::Visit for Line {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        let key = Some(f.name()).filter(|n| *n != "message");
        self.0 += &key.map_or(format!(" {v:?}"), |k| format!(" {k}={v:?}"));
    }
}

impl tracing::Subscriber for Stderr {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        let l = *m.level();
        m.is_event() && l <= self.0 && (l <= tracing::Level::WARN || m.target().starts_with("ct"))
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let m = e.metadata();
        let mut line = Line(format!("{:>5} {}:", m.level().as_str(), m.target()));
        e.record(&mut line);
        let line = line.0.replace(char::is_control, " "); // one line, no terminal escapes
        let _ = std::io::Write::write_all(&mut std::io::stderr(), (line + "\n").as_bytes());
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn init_log() {
    let level = match std::env::var("RUST_LOG").as_deref() {
        Ok("info") => tracing::Level::INFO,
        Ok("debug") => tracing::Level::DEBUG,
        Ok("trace") => tracing::Level::TRACE,
        _ => tracing::Level::WARN,
    };
    let _ = tracing::subscriber::set_global_default(Stderr(level));
}

/// Lock first, then the frontends.
async fn daemon(plan: Plan, run: RunOpts) -> Result<()> {
    let pol = load_policy(&run)?; // fail closed, before anything is written
    let _lock = ctnode::lock::StateLock::acquire(&run.state)?; // held for the daemon's lifetime
    // the state lock is held: nothing else can be using these holders
    if let Some(crun) = ctnode::crun_direct::detect_crun_bin() {
        ctnode::crun_direct::sweep_netns_holders(&run.state.join("crun"), &crun).await;
    }
    start(run, plan, pol).await
}

fn main() -> Result<()> {
    // multicall: podman runs the runtime as `<state>/gvisor/<ver>/runsc-ct` (symlink to ctnode).
    // Sync, before any tokio runtime exists, so exec happens in a plain single-threaded process.
    if std::env::args()
        .next()
        .is_some_and(|a| ctnode::gvisor::wrap::is_wrapper(&a))
    {
        eprintln!("runsc-ct: {:#}", ctnode::gvisor::wrap::exec_wrapper());
        std::process::exit(1);
    }
    // hidden helper run by the daemon inside a user namespace: sync, and no home migration.
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if argv.first().is_some_and(|a| a == "__userns") {
        std::process::exit(ctnode::crun_direct::userns::helper_main(&argv[1..]));
    }
    let _ = ctnode::layout::HomeLayout::from_env().migrate_if_needed();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(amain())
}

async fn amain() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cmd = Cli::parse().cmd;
    if matches!(cmd, Cmd::Serve { .. }) {
        let (plan, run) = plan_of(cmd).expect("daemon cmd").unwrap_or_else(|e| {
            eprintln!("error: {e:#}");
            std::process::exit(2)
        });
        init_log();
        return daemon(plan, run).await;
    }
    match cmd {
        Cmd::Gvisor {
            cmd:
                GvisorCmd::Install {
                    state,
                    dropin,
                    platform,
                    overlay2,
                },
        } => {
            #[cfg(not(feature = "runtime-podman"))]
            {
                let _ = (state, dropin, platform, overlay2);
                anyhow::bail!("gvisor install registers a podman runtime; driver podman not built (enable feature runtime-podman)")
            }
            #[cfg(feature = "runtime-podman")]
            {
                if unsafe { libc::geteuid() } != 0
                    && dropin == std::path::Path::new(ctnode::gvisor::DEFAULT_DROPIN)
                {
                    anyhow::bail!("the default drop-in {} is system-wide and needs root; as a normal user pass --dropin ~/.config/containers/containers.conf.d/60-ctnode-ct-runsc.conf", dropin.display());
                }
                let d = ctnode::gvisor::install(&state, &dropin, &platform, &overlay2)?;
                eprintln!("gvisor installed at {}", d.display());
                Ok(())
            }
        }
        Cmd::QuotaHelper {
            root,
            socket,
            group,
            allow_uid,
        } => {
            ctnode::quota_helper::serve(
                root,
                socket,
                group,
                allow_uid,
                std::sync::Arc::new(ctnode::quota_helper::SysOps),
            )
            .await
        }
        Cmd::Install {
            disk_quota,
            disk_image,
            disk_mount,
            disk_subdir,
            mem,
            zram_size,
            dry_run,
        } => {
            use ctnode::install as i;
            let hostmem = |dry| {
                let roots = ctnode::hostmem::Roots::real();
                ctnode::hostmem::install(mem, &roots, &zram_size, dry, &i::SudoRunner)
            };
            if dry_run {
                i::check_host(i::in_container())?;
                hostmem(true)?;
                return Ok(());
            }
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            let p = i::Paths::for_uid(uid);
            let d = i::install(&p, &i::SudoRunner, i::in_container())?;
            if d == i::Delegation::PendingLogin {
                eprintln!("{}", i::pending_hint(p.uid));
            }
            eprintln!("cgroup delegation: {d:?}");
            if let Some(sz) = disk_quota {
                let mut o = i::DiskOpts::new(i::parse_size(&sz)?, uid, gid);
                o.image = disk_image.unwrap_or(o.image);
                o.mountpoint = disk_mount.unwrap_or(o.mountpoint);
                o.subdir = disk_subdir.unwrap_or(o.subdir);
                i::prepare_disk(&mut o, i::in_container())?;
                i::install_disk(
                    &o,
                    std::path::Path::new(i::UNIT_DIR),
                    &std::env::current_exe()?,
                    &i::SudoRunner,
                    i::in_container(),
                )?;
                eprintln!("disk quota: node storage root {} (socket {}); podman storage is NOT moved here", o.root().display(), o.socket.display());
            }
            hostmem(false)?;
            eprintln!("{}", i::NEXT_STEP);
            Ok(())
        }
        Cmd::Export { dir } => {
            let p = ctnode::export::export(&dir)?;
            eprintln!("exported {}", p.display());
            Ok(())
        }
        Cmd::Update {
            url,
            sig_url,
            pubkey,
            dry_run,
        } => {
            let target_path = std::env::current_exe().context("resolve current_exe")?;
            let spec = ctnode::updater::UpdateSpec {
                binary_url: url,
                sig_url,
                pubkey,
                target_path,
                dry_run,
            };
            match ctnode::updater::fetch_and_update(&spec).await? {
                ctnode::updater::UpdateOutcome::VerifiedDryRun { sha256 } => {
                    eprintln!("dry-run verified (sha256: {sha256})");
                }
                ctnode::updater::UpdateOutcome::Updated {
                    target,
                    backup,
                    sha256,
                } => {
                    eprintln!(
                        "updated {} (sha256: {sha256}, backup: {:?})",
                        target.display(),
                        backup
                    );
                }
            }
            Ok(())
        }
        Cmd::Uninstall { purge_data } => {
            use ctnode::install as i;
            let p = i::Paths::for_uid(unsafe { libc::getuid() });
            let removed = i::uninstall(&p, &i::SudoRunner, i::in_container())?;
            // the options `install` recorded (custom --disk-mount/--disk-image/...); defaults when there is no record
            let o = i::load_disk_opts(std::path::Path::new(i::DISK_CONF))
                .unwrap_or_else(|| i::DiskOpts::new(0, 0, 0));
            let disk = i::uninstall_disk(
                &o,
                std::path::Path::new(i::UNIT_DIR),
                purge_data,
                &i::SudoRunner,
                i::in_container(),
            )?;
            let mem = ctnode::hostmem::uninstall(&ctnode::hostmem::Roots::real(), &i::SudoRunner)?;
            if !mem.is_empty() {
                eprintln!("removed host memory units: {}", mem.join(" "));
            }
            eprintln!(
                "{}{}\n{}",
                if removed {
                    "removed delegate drop-in"
                } else {
                    "no delegate drop-in"
                },
                if disk {
                    "; removed disk-quota units"
                } else {
                    ""
                },
                i::PURGE_HINT
            );
            Ok(())
        }
        Cmd::Mcp {
            cmd: McpCmd::Stdio { state },
        } => ctnode::serve::mcp_stdio(&state).await,
        Cmd::Mcp {
            cmd: McpCmd::Token { cmd },
        } => {
            use ctnode::mcp_token as t;
            match cmd {
                TokenCmd::New { state } => {
                    let (id, tok) = t::new(&state)?;
                    eprintln!("token id {id} (shown once):");
                    println!("{tok}");
                }
                TokenCmd::List { state } => {
                    for (id, created) in t::list(&state)? {
                        println!("{id}\t{created}");
                    }
                }
                TokenCmd::Revoke { id, state } => {
                    if !t::revoke(&state, &id)? {
                        anyhow::bail!("no such token id: {id}");
                    }
                }
            }
            Ok(())
        }
        Cmd::Secret { cmd } => {
            use ctnode::secrets as s;
            let dir = s::store_dir(&ctnode::paths::Paths::current().data);
            match cmd {
                SecretCmd::Set { name } => {
                    use std::io::IsTerminal;
                    let v =
                        s::read_value_checked(std::io::stdin(), std::io::stdin().is_terminal())?;
                    s::set(&dir, &name, &v)?;
                }
                SecretCmd::List => {
                    for n in s::list(&dir)? {
                        println!("{n}");
                    }
                }
                SecretCmd::Rm { name } => {
                    if !s::rm(&dir, &name)? {
                        anyhow::bail!("no such secret: {name}");
                    }
                }
            }
            Ok(())
        }
        Cmd::Doctor { run } => {
            println!("channel: {}", ctnode::CHANNEL);
            if let Some(w) = ctnode::secrets::doctor_warning(&ctnode::secrets::store_dir(
                &ctnode::paths::Paths::current().data,
            )) {
                eprintln!("{w}");
            }
            if let Some(w) = ctnode::crun_direct::image_store::layer_store_warning(
                &ctnode::layout::HomeLayout::from_env(),
            ) {
                eprintln!("{w}");
            }
            // exit 2 = the doctor itself could not run (unreadable/invalid recipe); 1 = not ready
            let mut recipe = read_recipe(&run.recipe).unwrap_or_else(doctor_failed);
            ctnode::paths::Paths::current().fill(&mut recipe);
            let l = load_policy(&run).unwrap_or_else(doctor_failed);
            ctnode::policy_file::apply(&l.policy, &mut recipe);
            print!("{}", ctnode::policy_file::summary(&l));
            for w in &l.warnings {
                println!("warning: {w}");
            }
            if !l.policy.allow_unsafe.is_empty() {
                println!(
                    "warning: allow_unsafe={:?}: sandboxes may run below gVisor",
                    l.policy.allow_unsafe
                );
            }
            #[cfg(feature = "runtime-podman")]
            let view = std::sync::Arc::new(ctnode::gvisor::probe::HostView::new(
                run.state.clone(),
                recipe.gvisor.clone(),
            ));
            if let Some(w) = ctnode::doctor_pids_warning(&run.state) {
                println!("warning: {w}");
            }
            for l in ctnode::legacy_state_lines(&run.state) {
                println!("warning: {l}");
            }
            // the drop-in is podman configuration: a build without podman must not fail on it
            #[cfg(feature = "runtime-podman")]
            if let Some(p) = ctnode::gvisor::probe::installed_runtime_problem() {
                println!("gvisor: not ready ({p})");
                let failed = ctnode::gvisor::probe::DOCTOR_FAILED_EXIT;
                if probe_exit(failed, run.driver) != 0 {
                    print!("{}", print_doctor_paths(&run, &recipe).0);
                    std::process::exit(failed)
                }
            }
            #[cfg(feature = "runtime-podman")]
            let (code, hard) = {
                let canary = ctnode::local::PodmanCanary::for_doctor(run.sock.clone(), &recipe);
                canary.cleanup_stale().await;
                let res = ctnode::gvisor::probe::probe(view, &canary, &recipe.gvisor).await;
                let (text, code) = ctnode::gvisor::probe::doctor_report(&res);
                print!("{text}");
                println!("{}", ctnode::gvisor::probe::verdict(&res));
                let hard = doctor_hard_cap(&recipe.disk_quota).await;
                print!("{}", ctnode::gvisor::probe::enforcement_lines(&res, hard));
                (code, hard)
            };
            #[cfg(not(feature = "runtime-podman"))]
            let (code, hard) = (0, doctor_hard_cap(&recipe.disk_quota).await);
            // highest isolation a probe actually verified (host gVisor canary, then extension runtimes)
            let mut verified = (cfg!(feature = "runtime-podman") && code == 0)
                .then_some(ctcommon::isolation::IsolationLevel::Gvisor);
            let kvm = ctnode::kvm::probe_system();
            println!("{}", kvm.doctor_line());
            for l in ctnode::kvm::probe_vm_deps_system().doctor_lines() {
                println!("{l}");
            }
            let exts: Vec<(String, String)> = run
                .ext_dir
                .as_ref()
                .and_then(|d| {
                    ctnode::ext_host::ExtensionRegistry::load_dir(d, &run.ext_trusted_keys).ok()
                })
                .map(|r| {
                    r.extensions()
                        .iter()
                        .filter_map(|e| {
                            let d = e.runtime.as_ref()?;
                            let level = serde_json::to_string(&d.isolation).unwrap_or_default();
                            let level = level.trim_matches('"');
                            Some((e.name.clone(), format!("runtime {} (declared {level})", d.name)))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let sock_ok = std::fs::metadata(&run.sock)
                .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()));
            let crun = ctnode::crun_direct::detect_crun_bin();
            // same resolution as the runsc-direct runtime, then require that it exists
            let runsc = which(ctnode::resolve_runsc_bin(
                &run.state,
                std::env::var_os("CTNODE_RUNSC_BIN"),
            ));
            print!(
                "{}",
                runtime_table(
                    cfg!(feature = "runtime-podman"),
                    crun.clone(),
                    runsc.clone(),
                    sock_ok.then(|| run.sock.clone()),
                    &exts,
                )
            );
            // crun and the runtime extensions are already in the table above
            for l in ctnode::crun_direct::doctor_lines()
                .iter()
                .filter(|l| !l.starts_with("crun:") && !l.starts_with("runtime-ext "))
            {
                println!("{l}");
            }
            {
                use ctnode::gpu::GpuInventory;
                let on = !recipe.gpu.devices.is_empty();
                let ext_decl = run.ext_dir.as_ref().is_some_and(|d| {
                    ctnode::ext_host::ExtensionRegistry::load_dir(d, &run.ext_trusted_keys)
                        .is_ok_and(|r| r.gpu_decl().is_some())
                });
                let idx = recipe.gpu.devices.iter().find_map(|d| ctnode::gpu::keeper::device_index(d)).unwrap_or(0);
                let reading = if on { ctnode::gpu::inventory::NvidiaSmi::default().read(idx).await } else { Err(String::new()) };
                for l in ctnode::gpu::doctor::doctor_lines(on, ext_decl, reading, ctnode::gpu::doctor::cdi_present(), hard) {
                    println!("{l}");
                }
            }
            // Extensions skipped at load (unsigned/untrusted/bad signature/mount outside ext-dir) must be visible to the owner.
            if let Some(dir) = &run.ext_dir {
                match ctnode::ext_host::ExtensionRegistry::load_dir(dir, &run.ext_trusted_keys) {
                    Ok(reg) => {
                        print!("{}", reg.rejected_report());
                        if reg.extensions().iter().any(|e| e.runtime.is_some()) {
                            // the canary image is only used by the podman OCI probe
                            #[cfg(feature = "runtime-podman")]
                            print!(
                                "{}",
                                canary_image_line(
                                    &ctnode::gvisor::level_probe::RealExec,
                                    ctnode::gvisor::probe::criteria::DEFAULT_IMAGE,
                                )
                                .await
                            );
                            // Throwaway state dir under run.state (not a shared /tmp, which may be noexec): unpredictable name, exclusive create.
                            let _ = std::fs::create_dir_all(&run.state);
                            // shortcut: no pid-namespace/sudo handling for stale-dir liveness (kill(pid,0) only)
                            // owner/mode of the base is checked inside clean_stale_doctor_dirs BEFORE it touches anything
                            if let Err(e) = ctnode::runtime_ext::clean_stale_doctor_dirs(&run.state)
                            {
                                println!(
                                    "warning: stale doctor dirs not cleaned under {}: {e}",
                                    run.state.display()
                                );
                            }
                            match ctnode::runtime_ext::make_doctor_dir(&run.state, &ctnode::runtime_ext::doctor_dir_name()) {
                                Ok(tmp) => {
                                    let rr = ctnode::runtime_ext::load_extension_runtimes(reg.extensions(), dir, &run.ext_trusted_keys, &tmp, &ctnode::runtime_ext::real_probe()).await;
                                    print!("{}", rr.report());
                                    verified = verified.max(ctnode::usable_ext_level(&recipe, rr.runtimes()));
                                    ctnode::runtime_ext::remove_state_tree(&tmp);
                                }
                                Err(e) => println!("warning: doctor cannot create its temp dir under {}: {e}; extension runtimes not probed", run.state.display()),
                            }
                        }
                    }
                    Err(e) => {
                        println!("warning: extensions in {} fail to load: {e}", dir.display())
                    }
                }
            }
            let (txt, bad) = print_doctor_paths(&run, &recipe);
            print!("{txt}");
            let unbuilt = driver_not_built(run.driver, cfg!(feature = "runtime-podman"));
            if unbuilt {
                eprintln!("doctor: driver podman not built (enable feature runtime-podman)");
            }
            let built = cfg!(feature = "runtime-podman");
            let probe_code = probe_exit(code, run.driver);
            if probe_code != code {
                println!("warning: gVisor probe failed; ignored: crun-direct runs without gVisor");
            }
            let exit = doctor_exit(
                probe_code,
                bad,
                run.driver,
                built,
                crun.is_some(),
                runsc.is_some(),
            );
            let (exit, why) = doctor_floor(
                exit,
                recipe.min_isolation,
                recipe.allow_unsafe_crun,
                run.driver,
                runsc.is_some(),
                verified,
            );
            if let Some(why) = why {
                println!("{why}");
            }
            std::process::exit(exit);
        }
        Cmd::Sb { cmd, run } => {
            let mut recipe = read_recipe(&run.recipe)?;
            ctnode::paths::Paths::current().fill(&mut recipe);
            ctnode::policy_file::apply(&load_policy(&run)?.policy, &mut recipe);
            recipe.gateway_guard = true; // one-shot `sb` is always self-host
            let cfg = agent_cfg(run, recipe, MonitorCfg::default());
            let code = ctnode::oneshot::run(cfg, cmd).await.unwrap_or_else(|e| {
                eprintln!("error: {e:#}");
                ctnode::oneshot::TOOL_ERR
            });
            std::process::exit(code);
        }
        Cmd::Events(opts) => {
            let code = ctnode::oneshot::run_events(opts).unwrap_or_else(|e| {
                eprintln!("error: {e:#}");
                ctnode::oneshot::TOOL_ERR
            });
            std::process::exit(code);
        }
        Cmd::External(args) => {
            std::process::exit(ctnode::ext_host::run_cli_extension(&args));
        }
        Cmd::Serve { .. } => unreachable!("handled above"),
    }
}

fn doctor_failed<T>(e: anyhow::Error) -> T {
    eprintln!("doctor: {e:#}");
    std::process::exit(ctnode::gvisor::probe::DOCTOR_FAILED_EXIT)
}

/// Runtime table of `ctnode doctor`: what is present, not whether it isolates (that is the probe's job).
/// `podman_sock` is Some only when the socket file exists.
fn runtime_table(
    built_podman: bool,
    crun: Option<PathBuf>,
    runsc: Option<PathBuf>,
    podman_sock: Option<PathBuf>,
    exts: &[(String, String)],
) -> String {
    let mut out = match crun {
        Some(p) => format!("crun: ok ({}) [core]\n", p.display()),
        None => "crun: not found [core]\n".to_string(),
    };
    out += &match (built_podman, podman_sock) {
        (false, _) => "podman: not built\n".to_string(),
        (true, Some(s)) => format!("podman: ok (socket {})\n", s.display()),
        (true, None) => "podman: missing socket\n".to_string(),
    };
    out += &match runsc {
        Some(p) => format!("runsc: ok ({})", p.display()),
        None => "runsc: not found".to_string(),
    };
    if !built_podman {
        out += "; host gVisor probe not checked (needs feature runtime-podman)";
    }
    out += "\n";
    for (name, detail) in exts {
        out += &format!("ext {name}: {detail}\n");
    }
    if !built_podman && !exts.is_empty() {
        // conditional wording: doctor probes in a temp state dir, so `<state>/rootfs` is never seen there
        out += "note: without podman an ext runtime probe may need a busybox rootfs; if it reports probe_image_missing, set CTNODE_ROOTFS_DIR to one\n";
    }
    out
}

/// A bare name is looked up in `PATH`, a path must be a file (as the runsc-direct runtime does).
fn which(bin: PathBuf) -> Option<PathBuf> {
    if bin.components().count() > 1 {
        return bin.is_file().then_some(bin);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(&bin))
        .find(|p| p.is_file())
}

/// 2 = probe says doctor could not run; 1 = not ready (bad paths, or the selected driver cannot start).
fn doctor_exit(
    code: i32,
    paths_bad: bool,
    driver: ctnode::driver::DriverKind,
    built_podman: bool,
    crun: bool,
    runsc: bool,
) -> i32 {
    use ctnode::driver::DriverKind;
    let missing = match driver {
        DriverKind::CrunDirect => !crun,
        DriverKind::RunscDirect => !runsc,
        _ => false,
    };
    if code == 0 && (paths_bad || missing || driver_not_built(driver, built_podman)) {
        1
    } else {
        code
    }
}

/// crun-direct runs local sandboxes without gVisor: a failed gVisor probe only warns.
fn probe_exit(code: i32, driver: ctnode::driver::DriverKind) -> i32 {
    if driver == ctnode::driver::DriverKind::CrunDirect {
        0
    } else {
        code
    }
}

/// The policy floor needs a verified runtime: exit 0 becomes 1, with a line saying why.
/// crun-direct runs local sandboxes anyway: it only warns.
fn doctor_floor(
    exit: i32,
    min: ctcommon::isolation::IsolationLevel,
    allow_unsafe_crun: bool,
    driver: ctnode::driver::DriverKind,
    runsc: bool,
    verified: Option<ctcommon::isolation::IsolationLevel>,
) -> (i32, Option<String>) {
    use ctcommon::isolation::IsolationLevel as L;
    use ctnode::driver::DriverKind;
    let level = serde_json::to_string(&min).unwrap_or_default();
    let level = level.trim_matches('"');
    if driver == DriverKind::CrunDirect {
        // extension runtimes do not count: the active driver is crun
        if allow_unsafe_crun || min == L::None {
            return (exit, None);
        }
        let why = "doctor: local sandboxes: crun (no gVisor)".to_string();
        return (exit, Some(why));
    }
    let met = min < L::Gvisor
        || verified.is_some_and(|v| v >= min)
        // runsc-direct runs every sandbox under that runsc
        || (driver == DriverKind::RunscDirect && runsc && min == L::Gvisor);
    if met {
        return (exit, None);
    }
    let why = format!(
        "doctor: not ready: policy min_isolation={} but no verified runtime reaches it (install the gVisor runtime extension and pass --ext-dir)",
        level
    );
    (if exit == 0 { 1 } else { exit }, Some(why))
}

fn driver_not_built(driver: ctnode::driver::DriverKind, built_podman: bool) -> bool {
    driver == ctnode::driver::DriverKind::Podman && !built_podman
}

/// Image line for the extension-runtime probe; like the gVisor canary, doctor never downloads.
#[cfg(feature = "runtime-podman")]
async fn canary_image_line(exec: &dyn ctnode::gvisor::level_probe::Exec, image: &str) -> String {
    let argv = ["podman", "image", "exists", image].map(String::from);
    match exec.exec(&argv, 30).await {
        Ok((Some(0), _)) => format!("canary image ok: {image}\n"),
        _ => format!("warning: canary image missing or unreadable; run `podman pull {image}`\n"),
    }
}

/// Collect path and subuid/subgid diagnostics for `ctnode doctor`.
fn print_doctor_paths(run: &RunOpts, recipe: &NodeRecipe) -> (String, bool) {
    let uid = unsafe { libc::geteuid() };
    let user = ctnode::paths::resolve_user(
        std::env::var("USER").ok().as_deref(),
        std::env::var("LOGNAME").ok().as_deref(),
        uid,
    );
    let rd = |f: &str| std::fs::read_to_string(f).ok();
    ctnode::paths::doctor_lines(
        &doctor_paths(run),
        uid,
        &user,
        rd("/etc/subuid").as_deref(),
        rd("/etc/subgid").as_deref(),
        ctnode::paths::subid_need(&recipe.userns),
        recipe.disk_quota.socket.is_some(),
    )
}

/// Paths as doctor reports them: env/layout defaults with the --state/--sock flags applied.
fn doctor_paths(run: &RunOpts) -> ctnode::paths::Paths {
    let mut p = ctnode::paths::Paths::current();
    p.state = run.state.clone();
    p.podman_sock = run.sock.clone();
    p
}

/// Hard disk cap is real only when the recipe configures `[disk_quota].socket` AND the helper answers prjquota=true
/// (same check the daemon uses); a stale socket file, a dead helper or no config = soft monitor only.
async fn doctor_hard_cap(cfg: &ctnode::disk_quota::DiskQuotaCfg) -> bool {
    match ctnode::disk_quota::DiskQuota::from_cfg(cfg) {
        Some(dq) => dq.ping().await.is_ok(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn version_flag_parses() {
        let e = Cli::try_parse_from(["ctnode", "--version"]).err().unwrap();
        assert_eq!(e.kind(), clap::error::ErrorKind::DisplayVersion);
    }

    #[test]
    fn runtime_table_lines() {
        let crun = Some(PathBuf::from("/usr/bin/crun"));
        let lean = runtime_table(false, crun, None, None, &[]);
        assert!(lean.contains("crun: ok (/usr/bin/crun) [core]\n"), "{lean}");
        assert!(lean.contains("podman: not built\n"), "{lean}");
        assert!(lean.contains("runsc: not found"), "{lean}");
        assert!(!lean.contains("gvisor: "), "{lean}");
        assert!(lean.contains("host gVisor probe not checked"), "{lean}");
        // the rootfs note only matters when an ext runtime will be probed without podman
        assert!(!lean.contains("CTNODE_ROOTFS_DIR"), "{lean}");
        let ext = [("gv".to_string(), "runtime runsc".to_string())];
        let lean = runtime_table(false, None, None, None, &ext);
        assert!(lean.contains("set CTNODE_ROOTFS_DIR"), "{lean}");

        let runsc = Some(PathBuf::from("/opt/runsc"));
        let exts = [("gv".to_string(), "runtime runsc".to_string())];
        let t = runtime_table(true, None, runsc.clone(), Some("/s/p.sock".into()), &exts);
        assert!(t.contains("crun: not found [core]\n"), "{t}");
        assert!(t.contains("podman: ok (socket /s/p.sock)\n"), "{t}");
        assert!(t.contains("runsc: ok (/opt/runsc)\n"), "{t}");
        assert!(!t.contains("not checked"), "{t}");
        assert!(!t.contains("CTNODE_ROOTFS_DIR"), "{t}");
        assert!(t.contains("ext gv: runtime runsc\n"), "{t}");

        let t = runtime_table(true, None, runsc, None, &[]);
        assert!(t.contains("podman: missing socket\n"), "{t}");
    }

    #[test]
    fn doctor_exit_code() {
        use ctnode::driver::DriverKind::*;
        // (probe code, paths bad, driver, podman built, crun found, runsc found)
        assert_eq!(doctor_exit(0, false, CrunDirect, false, true, false), 0);
        assert_eq!(doctor_exit(0, false, CrunDirect, false, false, true), 1);
        assert_eq!(doctor_exit(0, false, RunscDirect, false, true, false), 1);
        assert_eq!(doctor_exit(0, false, RunscDirect, false, false, true), 0);
        assert_eq!(doctor_exit(0, false, Podman, false, true, true), 1);
        assert_eq!(doctor_exit(0, false, Podman, true, false, false), 0);
        assert_eq!(doctor_exit(0, true, CrunDirect, true, true, true), 1);
        assert_eq!(doctor_exit(2, true, CrunDirect, true, false, true), 2);
    }

    #[test]
    fn crun_node_only_warns_on_a_failed_gvisor_probe() {
        use ctcommon::isolation::IsolationLevel as L;
        use ctnode::driver::DriverKind::*;
        for code in [1, 2] {
            let exit = doctor_exit(probe_exit(code, CrunDirect), false, CrunDirect, true, true, false);
            assert_eq!(doctor_floor(exit, L::Gvisor, false, CrunDirect, false, None).0, 0);
            assert_eq!(probe_exit(code, Podman), code);
            assert_eq!(probe_exit(code, RunscDirect), code);
        }
    }

    #[test]
    fn doctor_floor_needs_verified_gvisor() {
        use ctcommon::isolation::IsolationLevel as L;
        use ctnode::driver::DriverKind::*;
        let gv = Some(L::Gvisor);
        // (exit, min_isolation, allow_unsafe crun, driver, runsc found, verified)
        // crun-direct: local sandboxes work, so only say what the node does
        for (runsc, verified) in [(false, None), (true, None), (true, gv)] {
            let (code, why) = doctor_floor(0, L::Gvisor, false, CrunDirect, runsc, verified);
            assert_eq!(code, 0);
            assert_eq!(why.unwrap(), "doctor: local sandboxes: crun (no gVisor)");
        }
        // podman: a verified runtime is needed
        assert_eq!(doctor_floor(0, L::Gvisor, false, Podman, true, None).0, 1);
        let weak = Some(L::UsernsContainer);
        assert_eq!(doctor_floor(0, L::Gvisor, false, Podman, true, weak).0, 1);
        assert_eq!(doctor_floor(0, L::Gvisor, false, Podman, false, gv), (0, None));
        assert_eq!(doctor_floor(0, L::Microvm, false, Podman, true, gv).0, 1);
        assert_eq!(doctor_floor(0, L::Gvisor, false, RunscDirect, true, None), (0, None));
        assert_eq!(doctor_floor(0, L::Gvisor, false, RunscDirect, false, None).0, 1);
        assert_eq!(doctor_floor(0, L::Gvisor, true, CrunDirect, false, None), (0, None));
        assert_eq!(doctor_floor(0, L::None, false, CrunDirect, false, None), (0, None));
        assert_eq!(doctor_floor(2, L::Gvisor, false, CrunDirect, false, None).0, 2);
    }

    #[test]
    fn doctor_floor_ignores_runtimes_the_node_cannot_use() {
        use ctcommon::isolation::{IsolationLevel as L, RuntimeKind};
        use ctnode::driver::DriverKind::Podman;
        let recipe = NodeRecipe::default();
        let mut rt = ctnode::runtime_ext::RegisteredRuntime {
            name: "ct-gv".into(),
            path: "/nonexistent/rt".into(),
            args: vec![],
            verified: L::Gvisor,
            kind: RuntimeKind::Oci,
            caps: Default::default(),
        };
        let exit = |rt: &ctnode::runtime_ext::RegisteredRuntime| {
            let v = ctnode::usable_ext_level(&recipe, std::slice::from_ref(rt));
            doctor_floor(0, L::Gvisor, false, Podman, false, v).0
        };
        assert_eq!(exit(&rt), 0);
        rt.args = vec!["--platform=kvm".into()];
        assert_eq!(exit(&rt), 1);
        // without podman only a direct OCI runsc runs
        rt.args = vec![];
        rt.kind = RuntimeKind::Driver;
        assert_eq!(exit(&rt), i32::from(!cfg!(feature = "runtime-podman")));
    }

    #[test]
    fn podman_driver_without_feature_is_an_error() {
        use ctnode::driver::DriverKind;
        assert!(driver_not_built(DriverKind::Podman, false));
        assert!(!driver_not_built(DriverKind::Podman, true));
        assert!(!driver_not_built(DriverKind::CrunDirect, false));
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn doctor_canary_check_never_pulls() {
        struct Missing(std::sync::Mutex<Vec<Vec<String>>>);
        #[async_trait::async_trait]
        impl ctnode::gvisor::level_probe::Exec for Missing {
            async fn exec(&self, a: &[String], _: u64) -> Result<(Option<i32>, String), String> {
                self.0.lock().unwrap().push(a.to_vec());
                Ok((Some(1), String::new()))
            }
        }
        let e = Missing(Default::default());
        let line = canary_image_line(&e, "img@sha256:x").await;
        assert!(line.starts_with("warning: canary image missing"), "{line}");
        let calls = e.0.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], ["podman", "image", "exists", "img@sha256:x"]);
    }

    #[test]
    fn runtime_and_driver_flags_parse() {
        let c0 = Cli::try_parse_from(["ctnode", "doctor"]).unwrap();
        let Cmd::Doctor { run } = c0.cmd else {
            panic!("expected doctor");
        };
        assert_eq!(run.driver, ctnode::driver::DriverKind::CrunDirect);

        let c_pod = Cli::try_parse_from(["ctnode", "doctor", "--driver", "podman"]).unwrap();
        let Cmd::Doctor { run } = c_pod.cmd else {
            panic!("expected doctor");
        };
        assert_eq!(run.driver, ctnode::driver::DriverKind::Podman);

        let c1 = Cli::try_parse_from(["ctnode", "doctor", "--runtime", "crun"]).unwrap();
        let Cmd::Doctor { run } = c1.cmd else {
            panic!("expected doctor");
        };
        assert_eq!(run.driver, ctnode::driver::DriverKind::CrunDirect);

        let c2 = Cli::try_parse_from(["ctnode", "doctor", "--driver", "crun-direct"]).unwrap();
        let Cmd::Doctor { run } = c2.cmd else {
            panic!("expected doctor");
        };
        assert_eq!(run.driver, ctnode::driver::DriverKind::CrunDirect);

        let c3 = Cli::try_parse_from([
            "ctnode",
            "sb",
            "create",
            "demo",
            "--driver",
            "crun",
            "--sb-runtime",
            "crun",
        ])
        .unwrap();
        let Cmd::Sb { cmd, run } = c3.cmd else {
            panic!("expected sb");
        };
        assert_eq!(run.driver, ctnode::driver::DriverKind::CrunDirect);
        assert!(matches!(
            cmd,
            ctnode::oneshot::SbCmd::Create { ref name, ref runtime, .. }
                if name == "demo" && runtime.as_deref() == Some("crun")
        ));
    }

    #[test]
    fn sb_state_flag_either_order() {
        for a in [
            ["ctnode", "sb", "--state", "/x", "ls"],
            ["ctnode", "sb", "ls", "--state", "/x"],
        ] {
            match Cli::try_parse_from(a).unwrap().cmd {
                Cmd::Sb { run, .. } => assert_eq!(run.state, PathBuf::from("/x")),
                _ => panic!("not sb"),
            }
        }
    }

    #[test]
    fn mcp_commands_read_env_ctnode_state() {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        cmd.build();
        let mcp = cmd.find_subcommand("mcp").expect("mcp subcommand");
        let token = mcp.find_subcommand("token").expect("token subcommand");
        let mut leaves: Vec<_> = token
            .get_subcommands()
            // build() auto-adds a `help` subcommand that has no state arg
            .filter(|c| c.get_name() != "help")
            .map(|c| (format!("token {}", c.get_name()), c))
            .collect();
        leaves.push(("stdio".into(), mcp.find_subcommand("stdio").expect("stdio")));
        for (name, c) in leaves {
            let state = c
                .get_arguments()
                .find(|a| a.get_id() == "state")
                .unwrap_or_else(|| panic!("{name}: state arg"));
            assert_eq!(
                state.get_env().and_then(|e| e.to_str()),
                Some("CTNODE_STATE"),
                "{name}"
            );
        }
    }

    #[test]
    fn state_reads_env_ctnode_state() {
        // no set_var (process-wide, tests run in parallel): check the declared env binding instead
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        cmd.build();
        let sb = cmd.find_subcommand("sb").expect("sb subcommand");
        let state = sb
            .get_arguments()
            .find(|a| a.get_id() == "state")
            .expect("state arg");
        assert_eq!(
            state.get_env().and_then(|e| e.to_str()),
            Some("CTNODE_STATE")
        );
    }

    #[test]
    fn doctor_paths_follow_flags() {
        let Cmd::Doctor { run } =
            Cli::try_parse_from(["ctnode", "doctor", "--state", "/s/x", "--sock", "/s/p.sock"])
                .unwrap()
                .cmd
        else {
            panic!("not doctor")
        };
        let p = doctor_paths(&run);
        assert_eq!(p.state, PathBuf::from("/s/x"));
        assert_eq!(p.podman_sock, PathBuf::from("/s/p.sock"));
    }

    #[tokio::test]
    async fn doctor_hard_cap_needs_configured_live_helper() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("q.sock");
        // stale socket file, but not configured -> soft
        std::fs::write(&sock, b"").unwrap();
        assert!(!doctor_hard_cap(&ctnode::disk_quota::DiskQuotaCfg::default()).await);
        // configured but nobody listens (stale file) -> soft
        let cfg = ctnode::disk_quota::DiskQuotaCfg {
            socket: Some(sock.clone()),
            ..Default::default()
        };
        assert!(!doctor_hard_cap(&cfg).await);
        // live helper answering prjquota=true -> hard; prjquota=false -> soft
        std::fs::remove_file(&sock).unwrap();
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            for prj in [true, false] {
                let (mut c, _) = l.accept().await.unwrap();
                let mut b = [0u8; 64];
                let _ = c.read(&mut b).await;
                c.write_all(
                    format!("{{\"ok\":true,\"fs\":\"xfs\",\"prjquota\":{prj}}}\n").as_bytes(),
                )
                .await
                .unwrap();
            }
        });
        assert!(doctor_hard_cap(&cfg).await);
        assert!(!doctor_hard_cap(&cfg).await);
    }

    // CTNODE_MODE is process-global: every parse holds this lock, mode_env sets the var under it
    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn plan(args: &[&str]) -> Result<Plan> {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        plan_nolock(args)
    }

    fn plan_nolock(args: &[&str]) -> Result<Plan> {
        let mut v = vec!["ctnode"];
        v.extend_from_slice(args);
        plan_of(Cli::try_parse_from(v)?.cmd)
            .expect("daemon cmd")
            .map(|(p, _)| p)
    }

    #[test]
    fn serve_default_is_cli() {
        let p = plan(&["serve"]).unwrap();
        assert_eq!(p.modes, [Mode::Cli]);
        assert_eq!(p.mcp_addr.to_string(), "127.0.0.1:7801");
        assert_eq!(
            plan(&["serve", "--mode", "mcp"]).unwrap().modes,
            [Mode::Mcp]
        );
        assert_eq!(
            plan(&["serve", "--mode", "cli,mcp"]).unwrap().modes,
            [Mode::Cli, Mode::Mcp]
        );
        assert_eq!(
            plan(&["serve", "--mode", "mcp", "--mcp-addr", "127.0.0.1:9"])
                .unwrap()
                .mcp_addr
                .port(),
            9
        );
    }

    #[test]
    fn serve_rejects_bad_combos() {
        assert!(
            plan(&["serve", "--mcp-addr", "127.0.0.1:9"]).is_err(),
            "mcp-addr without mcp"
        );
        assert!(plan(&["serve", "--mode", "bogus"]).is_err(), "unknown mode");
        assert!(
            plan(&["serve", "--mode", "cli,cli"]).is_err(),
            "duplicate mode"
        );
        assert!(
            plan(&["serve", "--mode", "mcp", "--mcp-addr", "0.0.0.0:7801"]).is_err(),
            "non-loopback"
        );
    }

    // the only test that touches CTNODE_MODE (process-global): set, parse, unset
    #[test]
    fn mode_env() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("CTNODE_MODE", "cli,mcp");
        let a = plan_nolock(&["serve"]);
        let b = plan_nolock(&["serve", "--mode", "cli"]);
        std::env::remove_var("CTNODE_MODE");
        assert_eq!(a.unwrap().modes, [Mode::Cli, Mode::Mcp]);
        assert_eq!(b.unwrap().modes, [Mode::Cli], "flag beats env");
    }

    #[test]
    fn quota_helper_requires_allow_uid() {
        assert!(
            Cli::try_parse_from(["ctnode", "quota-helper", "--root", "/r"]).is_err(),
            "no --allow-uid: must not parse"
        );
        assert!(Cli::try_parse_from([
            "ctnode",
            "quota-helper",
            "--root",
            "/r",
            "--allow-uid",
            "1000"
        ])
        .is_ok());
    }

    #[test]
    fn install_mem_flag() {
        assert!(Cli::try_parse_from([
            "ctnode",
            "install",
            "--mem",
            "both",
            "--zram-size",
            "25%",
            "--dry-run"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["ctnode", "install", "--mem", "bogus"]).is_err());
    }

    #[test]
    fn run_opts_topology_and_ext_dir_flags() {
        let cli = Cli::try_parse_from([
            "ctnode",
            "serve",
            "--topology",
            "sibling",
            "--host-state-dir",
            "/host/state",
            "--ext-dir",
            "/etc/ctnode/ext.d",
        ])
        .unwrap();
        let (_, run) = plan_of(cli.cmd).unwrap().unwrap();
        assert_eq!(run.topology, ctnode::recipe::Topology::Sibling);
        assert_eq!(run.host_state_dir, Some(PathBuf::from("/host/state")));
        assert_eq!(run.ext_dir, Some(PathBuf::from("/etc/ctnode/ext.d")));

        assert!(Cli::try_parse_from(["ctnode", "serve", "--topology", "bogus"]).is_err());
    }

    #[test]
    fn events_flags_parse() {
        let cli = Cli::try_parse_from([
            "ctnode",
            "events",
            "--state",
            "/tmp/s",
            "--sb",
            "l-demo",
            "--kind",
            "exec,op_error",
            "--since",
            "15m",
            "--errors",
            "--limit",
            "20",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::Events(o) => {
                assert_eq!(o.state, PathBuf::from("/tmp/s"));
                assert_eq!(o.sb.as_deref(), Some("l-demo"));
                assert_eq!(o.kinds, vec!["exec", "op_error"]);
                assert_eq!(o.since.as_deref(), Some("15m"));
                assert!(o.errors);
                assert_eq!(o.limit, 20);
            }
            _ => panic!("expected Events"),
        }
    }

    #[test]
    fn external_subcommand_parses_extension_and_args() {
        let cli = Cli::try_parse_from(["ctnode", "app", "run", "--eco", "demo"]).unwrap();
        match cli.cmd {
            Cmd::External(args) => assert_eq!(args, vec!["app", "run", "--eco", "demo"]),
            _ => panic!("expected External"),
        }
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn sb_create_cpus_and_memory_flags_parse() {
        let def = Cli::try_parse_from(["ctnode", "sb", "create", "demo"]).unwrap();
        let Cmd::Sb { cmd, .. } = def.cmd else {
            panic!("expected sb");
        };
        assert!(matches!(
            cmd,
            ctnode::oneshot::SbCmd::Create { ref name, cpus, memory, .. }
                if name == "demo" && cpus == 0.5 && memory == 512
        ));
        let custom = Cli::try_parse_from([
            "ctnode", "sb", "create", "demo", "--cpus", "2.0", "--memory", "1024",
        ])
        .unwrap();
        let Cmd::Sb { cmd, .. } = custom.cmd else {
            panic!("expected sb");
        };
        assert!(matches!(
            cmd,
            ctnode::oneshot::SbCmd::Create { ref name, cpus, memory, .. }
                if name == "demo" && cpus == 2.0 && memory == 1024
        ));
        for bad in [
            ["ctnode", "sb", "create", "demo", "--cpus", "0.05"],
            ["ctnode", "sb", "create", "demo", "--cpus", "9"],
            ["ctnode", "sb", "create", "demo", "--memory", "32"],
            ["ctnode", "sb", "create", "demo", "--memory", "99999"],
        ] {
            assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
        }
    }
}
