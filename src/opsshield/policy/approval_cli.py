"""Out-of-band operator CLI helper (opsshield-approve) for pending action approvals."""

from __future__ import annotations

import argparse
import json
import os
import sys

import httpx


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opsshield-approve",
        description="Out-of-band OpsShield human approval operator CLI.",
    )
    parser.add_argument(
        "--gateway-url",
        default=os.getenv("OPSSHIELD_GATEWAY_URL", "http://127.0.0.1:8000"),
        help="OpsShield gateway base URL",
    )
    parser.add_argument(
        "--admin-key",
        default=os.getenv("OPSSHIELD_ADMIN_KEY", "dev-admin-key-change-me"),
        help="Operator X-OpsShield-Admin-Key",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="List pending approval requests")

    app_cmd = sub.add_parser("approve", help="Approve a pending approval request")
    app_cmd.add_argument("approval_id", help="Approval ID (e.g. apr_...)")
    app_cmd.add_argument("--by", default="human-operator", help="Approver identity")
    app_cmd.add_argument("--ttl", type=int, default=300, help="Token TTL in seconds")

    rej_cmd = sub.add_parser("reject", help="Reject a pending approval request")
    rej_cmd.add_argument("approval_id", help="Approval ID (e.g. apr_...)")
    rej_cmd.add_argument("--by", default="human-operator", help="Approver identity")
    rej_cmd.add_argument("--reason", default="Rejected by operator", help="Rejection reason")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    headers = {"X-OpsShield-Admin-Key": args.admin_key}
    with httpx.Client(base_url=args.gateway_url, headers=headers, timeout=10.0) as client:
        if args.command == "list":
            resp = client.get("/api/v1/approvals/pending")
        elif args.command == "approve":
            resp = client.post(
                f"/api/v1/approvals/{args.approval_id}/approve",
                json={"decided_by": args.by, "ttl_seconds": args.ttl},
            )
        else:
            resp = client.post(
                f"/api/v1/approvals/{args.approval_id}/reject",
                json={"decided_by": args.by, "reason": args.reason},
            )
        resp.raise_for_status()
        print(json.dumps(resp.json(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
