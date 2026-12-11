"""Generate split-key RSA-4096 worker keypair and 256-bit secrets directly to stdout (never written to disk)."""

from __future__ import annotations

import base64
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.security import generate_worker_keypair


def main() -> None:
    priv_pem, pub_pem = generate_worker_keypair(4096)
    priv_b64 = base64.b64encode(priv_pem.encode("ascii")).decode("ascii")
    pub_b64 = base64.b64encode(pub_pem.encode("ascii")).decode("ascii")
    print("# Inject these into your secret manager (Vault/Doppler/Infisical) — NEVER commit to disk/git:")
    print(f"ENCRYPTION_MASTER_KEY={secrets.token_hex(32)}")
    print(f"SERVER_PEPPER={secrets.token_hex(32)}")
    print(f"CRON_SECRET={secrets.token_urlsafe(32)}")
    print(f"WORKER_INTERNAL_SECRET={secrets.token_urlsafe(32)}")
    print(f"WORKER_PUBLIC_KEY_PEM=base64:{pub_b64}")
    print(f"WORKER_PRIVATE_KEY_PEM=base64:{priv_b64}")


if __name__ == "__main__":
    main()
