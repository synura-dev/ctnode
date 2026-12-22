#!/usr/bin/env bash
# Build base-gui.qcow2 for ctnode linux-gui sandbox (Xvfb + x11vnc + virtserialport + guest-agent + Steam).
# Runs completely rootless using QEMU + cloud-init NoCloud ISO (xorriso).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${CTNODE_VM_IMAGE_DIR:-$HOME/.local/share/ctnode/images}"
OUT_IMG="${OUT_DIR}/base-gui.qcow2"
CACHE_DIR="${OUT_DIR}/cache"
CLOUD_IMG_URL="${CLOUD_IMG_URL:-https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2}"
CLOUD_IMG="${CACHE_DIR}/debian-12-genericcloud-amd64.qcow2"
GUEST_AGENT_BIN="${GUEST_AGENT_BIN:-$EXT_DIR/target/debug/ctnode-vm-guest-agent}"
DISK_SIZE="${DISK_SIZE:-16G}"
INSTALL_STEAM="${INSTALL_STEAM:-1}"
PROVISION_TIMEOUT="${PROVISION_TIMEOUT:-600}"

for cmd in qemu-system-x86_64 qemu-img xorriso curl base64; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: missing required tool: $cmd" >&2; exit 1; }
done

mkdir -p "$OUT_DIR" "$CACHE_DIR"

# Disk usage guard (< 80%)
USED_PCT=$(df --output=pcent "$OUT_DIR" | tail -n 1 | tr -dc '0-9')
if [ "${USED_PCT:-0}" -ge 80 ]; then
  echo "ERROR: target filesystem is ${USED_PCT}% full (>= 80% cap)" >&2
  exit 1
fi

if [ ! -x "$GUEST_AGENT_BIN" ]; then
  echo "ERROR: ctnode-vm-guest-agent binary not found at $GUEST_AGENT_BIN" >&2
  echo "Run: cargo build --manifest-path $EXT_DIR/Cargo.toml" >&2
  exit 1
fi

if [ ! -f "$CLOUD_IMG" ]; then
  echo "==> Downloading Debian 12 cloud image..."
  curl -fL --progress-bar -o "${CLOUD_IMG}.part" "$CLOUD_IMG_URL"
  mv "${CLOUD_IMG}.part" "$CLOUD_IMG"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ctnode-build-gui.XXXXXX")"
QEMU_PID=""
cleanup() {
  if [ -n "$QEMU_PID" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

WORK_IMG="$WORK_DIR/base-gui.qcow2"
cp "$CLOUD_IMG" "$WORK_IMG"
qemu-img resize "$WORK_IMG" "$DISK_SIZE" >/dev/null

cp "$GUEST_AGENT_BIN" "$WORK_DIR/ctnode-vm-guest-agent"

cat > "$WORK_DIR/meta-data" <<'EOF'
instance-id: ctnode-gui-base-01
local-hostname: ctnode-gui
EOF

STEAM_CMDS=""
if [ "$INSTALL_STEAM" = "1" ]; then
  STEAM_CMDS='  - dpkg --add-architecture i386
  - '\''sed -i "s/Components: main/Components: main contrib non-free non-free-firmware/g" /etc/apt/sources.list.d/debian.sources || true'\''
  - apt-get update
  - DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends steam-installer libgl1-mesa-dri:i386 libgl1:i386 mesa-vulkan-drivers mesa-vulkan-drivers:i386 || true'
fi

cat > "$WORK_DIR/user-data" <<EOF
#cloud-config
package_update: true
packages:
  - xvfb
  - x11vnc
  - socat
  - openbox
  - xterm
  - dbus-x11
  - libgl1-mesa-dri
  - mesa-utils
  - ca-certificates
  - curl

write_files:
  - path: /etc/systemd/system/ctnode-guest-agent.service
    permissions: '0644'
    content: |
      [Unit]
      Description=ctnode VM Guest Agent
      After=systemd-udev-settle.service

      [Service]
      ExecStart=/usr/local/bin/ctnode-vm-guest-agent
      Restart=always
      RestartSec=1

      [Install]
      WantedBy=multi-user.target

  - path: /usr/local/bin/ctnode-display.sh
    permissions: '0755'
    content: |
      #!/usr/bin/env bash
      set -euo pipefail
      export DISPLAY=:0
      Xvfb :0 -screen 0 1280x720x24 -ac &
      sleep 1
      openbox &
      x11vnc -display :0 -nopw -forever -shared -localhost -rfbport 5900 -bg
      sleep 1
      while true; do
        if [ -e /dev/virtio-ports/org.ctnode.display ]; then
          socat OPEN:/dev/virtio-ports/org.ctnode.display,rw TCP:127.0.0.1:5900 || true
        fi
        sleep 1
      done

  - path: /etc/systemd/system/ctnode-display.service
    permissions: '0644'
    content: |
      [Unit]
      Description=ctnode GUI Display (Xvfb + x11vnc -> virtserialport)
      After=network.target

      [Service]
      ExecStart=/usr/local/bin/ctnode-display.sh
      Restart=always
      RestartSec=2

      [Install]
      WantedBy=multi-user.target

runcmd:
  - mkdir -p /mnt/cidata && mount -o ro /dev/disk/by-label/cidata /mnt/cidata && install -m 0755 /mnt/cidata/ctnode-vm-guest-agent /usr/local/bin/ctnode-vm-guest-agent && umount /mnt/cidata
  - systemctl daemon-reload
  - systemctl enable ctnode-guest-agent.service ctnode-display.service
${STEAM_CMDS}
  - cloud-init clean --logs
  - sync

power_state:
  mode: poweroff
  timeout: 30
  condition: true
EOF

SEED_ISO="$WORK_DIR/seed.iso"
xorriso -as mkisofs -output "$SEED_ISO" -volid cidata -joliet -rock "$WORK_DIR/user-data" "$WORK_DIR/meta-data" "$WORK_DIR/ctnode-vm-guest-agent" >/dev/null 2>&1

KVM_ARGS=()
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  KVM_ARGS=(-enable-kvm -cpu host)
else
  echo "WARN: /dev/kvm not accessible; falling back to TCG (slower)" >&2
fi

BIOS_ARGS=()
if [ -r /usr/share/OVMF/OVMF_CODE_4M.fd ] && [ -r /usr/share/OVMF/OVMF_VARS_4M.fd ]; then
  cp /usr/share/OVMF/OVMF_VARS_4M.fd "$WORK_DIR/ovmf_vars.fd"
  BIOS_ARGS=(
    -drive "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd"
    -drive "if=pflash,format=raw,file=$WORK_DIR/ovmf_vars.fd"
  )
elif [ -r /usr/share/OVMF/OVMF_CODE.fd ] && [ -r /usr/share/OVMF/OVMF_VARS.fd ]; then
  cp /usr/share/OVMF/OVMF_VARS.fd "$WORK_DIR/ovmf_vars.fd"
  BIOS_ARGS=(
    -drive "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd"
    -drive "if=pflash,format=raw,file=$WORK_DIR/ovmf_vars.fd"
  )
fi

CONSOLE_LOG="$WORK_DIR/console.log"
echo "==> Booting QEMU to provision base-gui.qcow2 (timeout ${PROVISION_TIMEOUT}s, log: ${CONSOLE_LOG})..."
QEMU_RC=0
timeout "$PROVISION_TIMEOUT" qemu-system-x86_64 \
  -M q35 \
  "${KVM_ARGS[@]}" \
  "${BIOS_ARGS[@]}" \
  -m 2048 \
  -smp 2 \
  -display none \
  -serial "file:${CONSOLE_LOG}" \
  -monitor none \
  -no-reboot \
  -drive "file=${WORK_IMG},format=qcow2,if=virtio" \
  -drive "file=${SEED_ISO},format=raw,if=virtio,readonly=on" \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0 || QEMU_RC=$?

cp "$CONSOLE_LOG" "${OUT_DIR}/build-gui-console.log" 2>/dev/null || true
if [ "$QEMU_RC" -ne 0 ]; then
  echo "ERROR: QEMU exited with code $QEMU_RC. Last 40 lines of console log:" >&2
  tail -n 40 "$CONSOLE_LOG" >&2 || true
  exit "$QEMU_RC"
fi

mv "$WORK_IMG" "$OUT_IMG"
echo "==> Done: $OUT_IMG ($(du -h "$OUT_IMG" | cut -f1))"
