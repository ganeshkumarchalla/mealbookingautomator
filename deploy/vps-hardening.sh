#!/usr/bin/env bash
set -euo pipefail

# VPS Host Hardening Checklist for Zero-Trust Split-Key RAM-Only Deployment
# Run as root / sudo on Debian/Ubuntu VPS before starting docker compose.

echo "[1/5] Disabling Linux swap..."
swapoff -a || true
sed -i.bak '/\sswap\s/s/^/#/' /etc/fstab || true

echo "[2/5] Disabling kernel core dumps and restricting dmesg/kptr..."
install -m 0644 ./deploy/99-nocoredump.conf /etc/sysctl.d/99-nocoredump.conf
sysctl --system

echo "[3/5] Locking down host firewall (zero inbound public ports; use Cloudflare Tunnel + Tailscale)..."
if command -v ufw >/dev/null 2>&1; then
  ufw default deny incoming
  ufw default allow outgoing
  if ip link show tailscale0 >/dev/null 2>&1; then
    ufw allow in on tailscale0 to any port 22 proto tcp
  fi
  ufw --force enable
fi

echo "[4/5] Verification checks:"
cat <<'EOF'
  swapon --show                 # Must print nothing (0 swap active)
  ufw status verbose            # Must show Default: deny (incoming) with zero public ports
  sysctl fs.suid_dumpable kernel.core_pattern
  docker compose -f docker-compose.hardened.yml exec redis ls -la /data   # Must show no dump.rdb / appendonlydir
EOF

echo "[5/5] Done. Inject secrets at runtime via Vault/Doppler/Infisical rather than plaintext .env files on SSD."
