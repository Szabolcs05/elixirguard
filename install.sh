#!/usr/bin/env bash
#
# ElixirGuard installer.
#
#   curl -fsSL https://raw.githubusercontent.com/Szabolcs05/elixirguard/main/install.sh | sudo bash
#
# Installs the binary, creates a service account, scaffolds a configuration and
# starts a systemd unit. It deliberately does not touch the origin server's
# firewall: that rule is the one step that actually hides the origin, and it
# belongs on the other machine, so the script prints it instead of guessing.

set -euo pipefail

REPO="${ELIXIRGUARD_REPO:-Szabolcs05/elixirguard}"
VERSION="${ELIXIRGUARD_VERSION:-latest}"
# Where release archives live. Override to install from a mirror, an internal
# artefact store, or a local server — which is also how the installer itself
# gets tested without publishing a release.
BASE_URL="${ELIXIRGUARD_BASE_URL:-}"
PREFIX="${ELIXIRGUARD_PREFIX:-/usr/local/bin}"
CONFIG_DIR="${ELIXIRGUARD_CONFIG_DIR:-/etc/elixirguard}"
STATE_DIR="${ELIXIRGUARD_STATE_DIR:-/var/lib/elixirguard}"
SERVICE_USER="elixirguard"
HARDEN=0
BACKEND=""

bold()  { printf '\033[1m%s\033[0m\n' "$*"; }
info()  { printf '  %s\n' "$*"; }
warn()  { printf '\033[33m  %s\033[0m\n' "$*" >&2; }
die()   { printf '\033[31merror: %s\033[0m\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
Usage: install.sh [options]

  --backend HOST    Game server address to write into the starter config
  --version TAG     Release to install (default: latest)
  --harden          Also apply sysctl tuning and an nftables ruleset
  --uninstall       Remove the service, binary and state (keeps the config)
  -h, --help        Show this help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --backend) BACKEND="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --harden)  HARDEN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run this as root (try: sudo bash install.sh)"

# ---- uninstall ------------------------------------------------------------

if [ "${UNINSTALL:-0}" = 1 ]; then
  bold "Removing ElixirGuard"
  systemctl disable --now elixirguard 2>/dev/null || true
  rm -f /etc/systemd/system/elixirguard.service
  systemctl daemon-reload 2>/dev/null || true
  rm -f "$PREFIX/elixirguard"
  rm -rf "$STATE_DIR"
  info "Removed. The configuration in $CONFIG_DIR was left in place."
  info "Delete it yourself if you no longer want it: rm -rf $CONFIG_DIR"
  exit 0
fi

# ---- platform -------------------------------------------------------------

case "$(uname -s)" in
  Linux) ;;
  *) die "this installer supports Linux; on other systems build from source with: go build ./cmd/elixirguard" ;;
esac

case "$(uname -m)" in
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l)        ARCH=armv6 ;;
  *) die "unsupported architecture $(uname -m); build from source instead" ;;
esac

command -v systemctl >/dev/null 2>&1 || die "systemd is required"
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
  fetch_stdout() { curl -fsSL "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -qO "$2" "$1"; }
  fetch_stdout() { wget -qO- "$1"; }
else
  die "curl or wget is required"
fi

# ---- download -------------------------------------------------------------

bold "Installing ElixirGuard"

if [ "$VERSION" = latest ]; then
  # A mirror has no releases API to ask, so "latest" has no meaning there.
  [ -z "$BASE_URL" ] || die "--version is required when ELIXIRGUARD_BASE_URL is set"
  VERSION="$(fetch_stdout "https://api.github.com/repos/$REPO/releases/latest" \
    | grep -m1 '"tag_name"' | cut -d'"' -f4 || true)"
  [ -n "$VERSION" ] || die "could not determine the latest release; pass --version explicitly"
fi
info "Version:      $VERSION"
info "Architecture: linux/$ARCH"

TARBALL="elixirguard_${VERSION#v}_linux_${ARCH}.tar.gz"
BASE="${BASE_URL:-https://github.com/$REPO/releases/download/$VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fetch "$BASE/$TARBALL" "$TMP/$TARBALL" || die "download failed: $BASE/$TARBALL"

# Verify the checksum when the release publishes one. A silent skip would make
# the verification look like it happened.
if fetch "$BASE/checksums.txt" "$TMP/checksums.txt" 2>/dev/null; then
  ( cd "$TMP" && grep " $TARBALL\$" checksums.txt | sha256sum -c - >/dev/null ) \
    || die "checksum mismatch for $TARBALL — refusing to install"
  info "Checksum:     verified"
else
  warn "No checksums.txt in this release; the download was NOT verified."
fi

tar -xzf "$TMP/$TARBALL" -C "$TMP"
install -m 0755 "$TMP/elixirguard" "$PREFIX/elixirguard"
info "Binary:       $PREFIX/elixirguard"

# ---- service account and directories --------------------------------------

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$CONFIG_DIR" "$STATE_DIR"

FIRST_RUN=0
if [ ! -f "$CONFIG_DIR/config.yml" ]; then
  FIRST_RUN=1
  "$PREFIX/elixirguard" config init -o "$CONFIG_DIR/config.yml" ${BACKEND:+--backend "$BACKEND"} >/dev/null
  chown "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR/config.yml"
  chmod 0600 "$CONFIG_DIR/config.yml"
  info "Config:       $CONFIG_DIR/config.yml (new)"
else
  info "Config:       $CONFIG_DIR/config.yml (kept)"
fi

# ---- systemd --------------------------------------------------------------

cat > /etc/systemd/system/elixirguard.service <<UNIT
[Unit]
Description=ElixirGuard — DDoS-protection proxy for Minecraft
Documentation=https://github.com/$REPO
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$PREFIX/elixirguard run --config $CONFIG_DIR/config.yml
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3s

# Bind 25565 and 19132 without running as root.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

# A proxy is one file descriptor per player, plus one per backend connection.
# The default of 1024 is reached at a few hundred players.
LimitNOFILE=1048576

# The process needs the network and its own two directories. Nothing else.
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
ReadWritePaths=$STATE_DIR $CONFIG_DIR

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
info "Service:      /etc/systemd/system/elixirguard.service"

# ---- optional kernel hardening --------------------------------------------

if [ "$HARDEN" = 1 ]; then
  bold "Applying kernel tuning"
  cat > /etc/sysctl.d/99-elixirguard.conf <<'SYSCTL'
# Tuning for a machine whose whole job is holding many short-lived connections.
# None of this stops a volumetric flood — that is the upstream provider's job.

# Answer SYN floods with cookies instead of a backlog.
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.core.somaxconn = 8192
net.core.netdev_max_backlog = 16384

# Reclaim half-open connections sooner than the 60-second default.
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_synack_retries = 2

# Room for many concurrent sockets. The proxy opens one connection to the
# origin per player, so the ephemeral range caps concurrent players.
net.ipv4.ip_local_port_range = 10240 65535

# Widening the ephemeral range pulls the service ports inside it, so the kernel
# can hand one out as an ephemeral port and the next restart then fails to
# bind — a fault that surfaces weeks later as a service that will not start.
# Reserved: the panel, Java, Bedrock and voice. Add any other fixed port this
# machine binds, such as an MCXboxBroadcast ICE range.
net.ipv4.ip_local_reserved_ports = 8080,19132,24454,25565

# Only takes effect where a firewall has loaded the conntrack module. On a box
# with no firewall rules the module is absent and this line is skipped with a
# warning, which is harmless — nothing is tracking connections to bound.
net.netfilter.nf_conntrack_max = 262144

# UDP buffers, for Bedrock and voice chat.
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
SYSCTL
  sysctl --system >/dev/null 2>&1 || warn "some sysctl values were not accepted (common in a container)"
  info "Wrote /etc/sysctl.d/99-elixirguard.conf"
  warn "No firewall rules were installed. Review your provider's filtering first;"
  warn "a ruleset added blindly underneath it usually does more harm than good."
fi

# ---- start ----------------------------------------------------------------

systemctl enable elixirguard >/dev/null 2>&1

echo
if [ "$FIRST_RUN" = 1 ]; then
  bold "Almost there — three things left"
  echo
  info "1. Point the routes at your game server:"
  info "       \$EDITOR $CONFIG_DIR/config.yml"
  if [ -z "$BACKEND" ]; then
    info "   (replace every BACKEND_IP placeholder)"
  fi
  echo
  info "2. Set a password for the panel:"
  info "       elixirguard admin passwd"
  echo
  info "3. Start it:"
  info "       systemctl start elixirguard"
  echo
  bold "Then, on the GAME SERVER (not here)"
  echo
  info "Enable PROXY protocol so it learns real player addresses:"
  info "    Paper 1.19+   config/paper-global.yml  proxies.proxy-protocol: true"
  info "    Velocity      velocity.toml            advanced.haproxy-protocol = true"
  info "    Geyser        config.yml, bedrock:     enable-proxy-protocol: true"
  echo
  info "And firewall it so only this proxy can reach it. Until you do, the"
  info "origin address is still exposed and none of this hides anything:"
  info "    ufw allow from $(hostname -I 2>/dev/null | awk '{print $1}') to any port 25565 proto tcp"
  info "    ufw deny 25565/tcp"
  echo
  info "Check your work with:  elixirguard check backend"
else
  systemctl restart elixirguard
  info "Upgraded and restarted. Check: systemctl status elixirguard"
fi

echo
info "Panel: bound to loopback. Reach it with"
info "    ssh -N -L 8080:127.0.0.1:8080 $(id -un)@$(hostname -I 2>/dev/null | awk '{print $1}')"
info "then open http://127.0.0.1:8080"
echo
