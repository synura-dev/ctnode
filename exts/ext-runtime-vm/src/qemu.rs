use std::path::PathBuf;

pub const DEFAULT_QEMU_BIN: &str = "qemu-system-x86_64";
pub const SANDBOX_ARG: &str =
    "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny";
pub const MICROVM_MACHINE: &str =
    "microvm,x-option-roms=off,pit=off,pic=off,isa-serial=off,rtc=off";
pub const AGENT_PORT_NAME: &str = "org.ctnode.agent";
pub const EGRESS_PORT_NAME: &str = "org.ctnode.egress";
pub const DISPLAY_PORT_NAME: &str = "org.ctnode.display";
pub const Q35_MACHINE: &str = "q35";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmProfile {
    /// Phase 1: headless microvm.
    LinuxMicrovm,
    /// Phase 2: q35 GUI VM with virtio-gpu (GL or software fallback) and RFB over virtserialport.
    LinuxGui {
        /// Host DRI render node (e.g. `/dev/dri/renderD128`) for `virtio-gpu-gl-pci`.
        /// `None` uses software `virtio-gpu-pci` + `-display none`.
        dri_rendernode: Option<PathBuf>,
        /// Host Unix socket (`0600`) tunneled to guest RFB/VNC via `org.ctnode.display`.
        display_sock: PathBuf,
    },
}

/// Detect the first available `/dev/dri/renderD*` node on the host.
pub fn detect_dri_rendernode() -> Option<PathBuf> {
    let entries = std::fs::read_dir("/dev/dri").ok()?;
    let mut nodes: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("renderD"))
                .unwrap_or(false)
        })
        .collect();
    nodes.sort();
    nodes.into_iter().next()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkMode {
    /// Default: completely isolated, no NIC attached.
    None,
    /// Isolated egress channel bridged over virtio-serial to ctnode's egress allowlist proxy.
    /// Never opens host TCP ports or L2 bridges.
    EgressProxy {
        proxy_sock: PathBuf,
        allowlist: Vec<String>,
    },
}

#[derive(Clone, Debug)]
pub struct MicrovmConfig {
    pub qemu_bin: String,
    pub vcpus: u32,
    pub mem_mib: u64,
    pub kernel: Option<PathBuf>,
    pub kernel_append: String,
    pub rootfs_overlay: PathBuf,
    pub work_disk: Option<PathBuf>,
    pub qmp_sock: PathBuf,
    pub agent_sock: PathBuf,
    pub vsock_cid: Option<u32>,
    pub network: NetworkMode,
    pub enable_balloon: bool,
    pub profile: VmProfile,
}

/// Escape commas in QEMU option values (`,` -> `,,`).
pub fn escape_qemu_opt_value(s: &str) -> String {
    s.replace(',', ",,")
}

impl MicrovmConfig {
    pub fn build_argv(&self) -> Vec<String> {
        let is_gui = matches!(self.profile, VmProfile::LinuxGui { .. });
        let (machine, blk_dev, balloon_dev, rng_dev, serial_dev, vsock_dev) = if is_gui {
            (
                Q35_MACHINE,
                "virtio-blk-pci",
                "virtio-balloon-pci",
                "virtio-rng-pci",
                "virtio-serial-pci",
                "vhost-vsock-pci",
            )
        } else {
            (
                MICROVM_MACHINE,
                "virtio-blk-device",
                "virtio-balloon-device",
                "virtio-rng-device",
                "virtio-serial-device",
                "vhost-vsock-device",
            )
        };

        let mut args = vec![
            "-enable-kvm".to_string(),
            "-M".to_string(),
            machine.to_string(),
            "-nodefaults".to_string(),
        ];

        match &self.profile {
            VmProfile::LinuxMicrovm => {
                args.push("-nographic".to_string());
            }
            VmProfile::LinuxGui { dri_rendernode, .. } => {
                if let Some(node) = dri_rendernode {
                    args.push("-device".to_string());
                    args.push("virtio-gpu-gl-pci".to_string());
                    args.push("-display".to_string());
                    args.push(format!(
                        "egl-headless,rendernode={}",
                        escape_qemu_opt_value(&node.display().to_string())
                    ));
                } else {
                    args.push("-device".to_string());
                    args.push("virtio-gpu-pci".to_string());
                    args.push("-display".to_string());
                    args.push("none".to_string());
                }
            }
        }

        args.extend([
            "-sandbox".to_string(),
            SANDBOX_ARG.to_string(),
            "-cpu".to_string(),
            "host".to_string(),
            "-smp".to_string(),
            self.vcpus.max(1).to_string(),
            "-m".to_string(),
            format!("{}M", self.mem_mib.max(64)),
        ]);

        if let Some(ref kernel) = self.kernel {
            args.push("-kernel".to_string());
            args.push(kernel.display().to_string());
            if !self.kernel_append.is_empty() {
                args.push("-append".to_string());
                args.push(self.kernel_append.clone());
            }
        }

        // Rootfs qcow2 overlay
        args.push("-drive".to_string());
        args.push(format!(
            "id=rootfs,file={},format=qcow2,if=none",
            escape_qemu_opt_value(&self.rootfs_overlay.display().to_string())
        ));
        args.push("-device".to_string());
        args.push(format!("{blk_dev},drive=rootfs"));

        // Optional persistent /work disk
        if let Some(ref work) = self.work_disk {
            args.push("-drive".to_string());
            args.push(format!(
                "id=work,file={},format=qcow2,if=none",
                escape_qemu_opt_value(&work.display().to_string())
            ));
            args.push("-device".to_string());
            args.push(format!("{blk_dev},drive=work"));
        }

        // QMP control socket (0600 inside 0700 sandbox dir)
        args.push("-qmp".to_string());
        args.push(format!(
            "unix:{},server=on,wait=off",
            escape_qemu_opt_value(&self.qmp_sock.display().to_string())
        ));

        // virtio-balloon with free-page-reporting
        if self.enable_balloon {
            args.push("-device".to_string());
            args.push(format!("{balloon_dev},free-page-reporting=on"));
        }

        // virtio-rng for guest entropy
        args.push("-device".to_string());
        args.push(rng_dev.to_string());

        // virtio-serial bus + guest-agent channel
        args.push("-device".to_string());
        args.push(serial_dev.to_string());
        args.push("-chardev".to_string());
        args.push(format!(
            "socket,id=agent,path={},server=on,wait=off",
            escape_qemu_opt_value(&self.agent_sock.display().to_string())
        ));
        args.push("-device".to_string());
        args.push(format!(
            "virtserialport,chardev=agent,name={AGENT_PORT_NAME}"
        ));

        // GUI display RFB/VNC tunnel over virtserialport (Unix socket 0600, never TCP)
        if let VmProfile::LinuxGui { ref display_sock, .. } = self.profile {
            args.push("-chardev".to_string());
            args.push(format!(
                "socket,id=display,path={},server=on,wait=off",
                escape_qemu_opt_value(&display_sock.display().to_string())
            ));
            args.push("-device".to_string());
            args.push(format!(
                "virtserialport,chardev=display,name={DISPLAY_PORT_NAME}"
            ));
        }

        // Optional virtio-vsock
        if let Some(cid) = self.vsock_cid {
            args.push("-device".to_string());
            args.push(format!("{vsock_dev},guest-cid={cid}"));
        }

        // Network isolation: none by default; egress proxy via local Unix socket only
        if let NetworkMode::EgressProxy { ref proxy_sock, .. } = self.network {
            args.push("-chardev".to_string());
            args.push(format!(
                "socket,id=egress,path={},server=off",
                escape_qemu_opt_value(&proxy_sock.display().to_string())
            ));
            args.push("-device".to_string());
            args.push(format!(
                "virtserialport,chardev=egress,name={EGRESS_PORT_NAME}"
            ));
        }

        args
    }
}

/// Set `PR_SET_PDEATHSIG` to SIGTERM so child processes do not outlive the driver.
#[cfg(target_os = "linux")]
pub fn set_pdeathsig_sigterm() -> std::io::Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_pdeathsig_sigterm() -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(network: NetworkMode) -> MicrovmConfig {
        MicrovmConfig {
            qemu_bin: DEFAULT_QEMU_BIN.into(),
            vcpus: 2,
            mem_mib: 512,
            kernel: Some(PathBuf::from("/var/lib/ctnode/vmlinux")),
            kernel_append: "console=hvc0 root=/dev/vda rw quiet".into(),
            rootfs_overlay: PathBuf::from("/tmp/sb1/overlay.qcow2"),
            work_disk: None,
            qmp_sock: PathBuf::from("/tmp/sb1/qmp.sock"),
            agent_sock: PathBuf::from("/tmp/sb1/agent.sock"),
            vsock_cid: None,
            network,
            enable_balloon: true,
            profile: VmProfile::LinuxMicrovm,
        }
    }

    #[test]
    fn microvm_argv_enforces_hardening_and_no_tcp() {
        let argv = sample_cfg(NetworkMode::None).build_argv();
        assert!(argv.contains(&"-enable-kvm".to_string()));
        assert!(argv.contains(&"-nodefaults".to_string()));
        assert!(argv.contains(&"-nographic".to_string()));
        assert!(argv.contains(&"-sandbox".to_string()));
        assert!(argv.contains(&SANDBOX_ARG.to_string()));
        assert!(argv.contains(&MICROVM_MACHINE.to_string()));
        assert!(argv.iter().any(|a| a.contains("virtio-balloon-device,free-page-reporting=on")));
        assert!(argv.iter().any(|a| a.contains("org.ctnode.agent")));
        // Must never attach a NIC or expose TCP/VNC ports
        assert!(!argv.iter().any(|a| a.contains("virtio-net")));
        assert!(!argv.iter().any(|a| a.contains("hostfwd")));
        assert!(!argv.iter().any(|a| a.contains("-vnc")));
        assert!(!argv.iter().any(|a| a.contains("tcp:")));
    }

    #[test]
    fn microvm_argv_with_egress_proxy_uses_unix_virtserial_only() {
        let argv = sample_cfg(NetworkMode::EgressProxy {
            proxy_sock: PathBuf::from("/run/ctnode/egress.sock"),
            allowlist: vec!["api.github.com".into()],
        })
        .build_argv();
        assert!(argv.iter().any(|a| a.contains("org.ctnode.egress")));
        assert!(argv.iter().any(|a| a.contains("/run/ctnode/egress.sock")));
        assert!(!argv.iter().any(|a| a.contains("virtio-net")));
        assert!(!argv.iter().any(|a| a.contains("tcp:")));
    }

    #[test]
    fn microvm_argv_escapes_commas_in_paths() {
        let mut cfg = sample_cfg(NetworkMode::EgressProxy {
            proxy_sock: PathBuf::from("/tmp/a,b/egress.sock"),
            allowlist: Vec::new(),
        });
        cfg.rootfs_overlay = PathBuf::from("/tmp/a,b/overlay.qcow2");
        cfg.qmp_sock = PathBuf::from("/tmp/a,b/qmp.sock");
        cfg.agent_sock = PathBuf::from("/tmp/a,b/agent.sock");
        let argv = cfg.build_argv();
        assert!(argv.iter().any(|a| a.contains("/tmp/a,,b/overlay.qcow2")));
        assert!(argv.iter().any(|a| a.contains("/tmp/a,,b/qmp.sock")));
        assert!(argv.iter().any(|a| a.contains("/tmp/a,,b/agent.sock")));
        assert!(argv.iter().any(|a| a.contains("/tmp/a,,b/egress.sock")));
    }

    #[test]
    fn linux_gui_argv_with_gl_uses_virtio_gpu_gl_and_display_sock() {
        let mut cfg = sample_cfg(NetworkMode::None);
        cfg.profile = VmProfile::LinuxGui {
            dri_rendernode: Some(PathBuf::from("/dev/dri/renderD128")),
            display_sock: PathBuf::from("/tmp/sb1/display.sock"),
        };
        let argv = cfg.build_argv();
        assert!(argv.contains(&"-nodefaults".to_string()));
        assert!(argv.contains(&"-sandbox".to_string()));
        assert!(argv.contains(&SANDBOX_ARG.to_string()));
        assert!(argv.contains(&Q35_MACHINE.to_string()));
        assert!(argv.contains(&"virtio-gpu-gl-pci".to_string()));
        assert!(argv.iter().any(|a| a == "egl-headless,rendernode=/dev/dri/renderD128"));
        assert!(argv.iter().any(|a| a.contains("id=display,path=/tmp/sb1/display.sock")));
        assert!(argv.iter().any(|a| a.contains("org.ctnode.display")));
        assert!(!argv.iter().any(|a| a.contains("-vnc")));
        assert!(!argv.iter().any(|a| a.contains("tcp:")));
        assert!(!argv.iter().any(|a| a.contains("virtio-net")));
    }

    #[test]
    fn linux_gui_argv_software_fallback_uses_virtio_gpu_pci_and_no_tcp() {
        let mut cfg = sample_cfg(NetworkMode::None);
        cfg.profile = VmProfile::LinuxGui {
            dri_rendernode: None,
            display_sock: PathBuf::from("/tmp/sb1/display.sock"),
        };
        let argv = cfg.build_argv();
        assert!(argv.contains(&"-nodefaults".to_string()));
        assert!(argv.contains(&SANDBOX_ARG.to_string()));
        assert!(argv.contains(&"virtio-gpu-pci".to_string()));
        assert!(!argv.contains(&"virtio-gpu-gl-pci".to_string()));
        assert!(argv.windows(2).any(|w| w[0] == "-display" && w[1] == "none"));
        assert!(argv.iter().any(|a| a.contains("org.ctnode.display")));
        assert!(!argv.iter().any(|a| a.contains("-vnc")));
        assert!(!argv.iter().any(|a| a.contains("tcp:")));
    }
}
