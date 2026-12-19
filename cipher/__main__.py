"""CLI: ``python -m cipher serve | create-tenant | create-key | purge``."""
from __future__ import annotations

import argparse
import base64
import os
import sys


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cipher")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    t = sub.add_parser("create-tenant")
    t.add_argument("name")
    k = sub.add_parser("create-key")
    k.add_argument("tenant_name")
    k.add_argument("--roles", default="analyst")
    k.add_argument("--purposes", default="")
    sub.add_parser("purge-expired")
    sub.add_parser("generate-master-key")
    args = ap.parse_args(argv)

    if args.cmd == "generate-master-key":
        print(base64.b64encode(os.urandom(32)).decode())
        return 0
    if args.cmd == "serve":
        import uvicorn
        from cipher.api.app import create_app
        uvicorn.run(create_app(), host=args.host, port=args.port)
        return 0
    from cipher.services.container import build_container
    c = build_container()
    if args.cmd == "create-tenant":
        print(c.create_tenant(args.name))
    elif args.cmd == "create-key":
        tid = c.create_tenant(args.tenant_name)
        key = c.auth.create_key(tid, "cli", args.roles.split(","), [p for p in args.purposes.split(",") if p])
        print(key)  # shown once; only its HMAC is stored
    elif args.cmd == "purge-expired":
        print({"documents": c.ingestion.purge_expired(), "vault_mappings": c.vault.purge_expired()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
