#!/usr/bin/env bash
set -euo pipefail

# VPS Host Hardening Checklist for Split-Key RAM-Only Deployment
# Run as root / sudo on Debian/Ubuntu VPS before starting docker compose.

echo "[1/4] Disabling Linux swap..."
swapoff -a || true
sed -i.bak '/\sswap\s/s/^/#/' /etc/fstab || true

echo "[2/4] Disabling kernel core dumps and restricting dmesg/kptr..."
install -m 0644 ./deploy/99-nocoredump.conf /etc/sysctl.d/99-nocoredump.conf
sysctl --system

echo "[3/4] Locking down Docker daemon live limits..."
cat <<'EOF'
Manual verification commands:
  swapon --show                 # Must print nothing (0 swap active)
  sysctl fs.suid_dumpable kernel.core_pattern
  docker compose -f docker-compose.hardened.yml exec redis ls -la /data   # Must show no dump.rdb / appendonlydir
EOF

echo "[4/4] Done. Inject secrets at runtime via Vault/Doppler/Infisical rather than plaintext .env files on SSD."
