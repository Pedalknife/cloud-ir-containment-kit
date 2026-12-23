#!/usr/bin/env python3
"""Dry-run-by-default AWS & Azure identity containment CLI."""

import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def aws_plan(user: str, key_id: str | None, role: str | None, ts: str) -> dict:
    actions = []
    if key_id:
        actions.append({
            "step": "Deactivate IAM access key",
            "cmd": ["aws", "iam", "update-access-key", "--user-name", user, "--access-key-id", key_id, "--status", "Inactive"],
        })
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": ts}},
        }],
    }
    target_flag = ["--role-name", role] if role else ["--user-name", user]
    subcmd = "put-role-policy" if role else "put-user-policy"
    actions.append({
        "step": "Attach AWSRevokeOlderSessions deny policy",
        "cmd": ["aws", "iam", subcmd, *target_flag, "--policy-name", "AWSRevokeOlderSessions", "--policy-document", json.dumps(policy)],
    })
    return {"provider": "aws", "target": role or user, "timestamp_utc": ts, "actions": actions}


def azure_plan(upn: str, ts: str) -> dict:
    return {
        "provider": "azure",
        "target": upn,
        "timestamp_utc": ts,
        "actions": [
            {
                "step": "Disable Entra ID user account",
                "cmd": ["pwsh", "-Command", f"Update-MgUser -UserId '{upn}' -AccountEnabled:$false"],
            },
            {
                "step": "Revoke all Entra ID refresh tokens & sign-in sessions",
                "cmd": ["pwsh", "-Command", f"Revoke-MgUserSignInSession -UserId '{upn}'"],
            },
        ],
    }


def execute_plan(plan: dict, execute: bool) -> dict:
    mode = "LIVE" if execute else "DRY-RUN"
    print(f"\n=== [{mode}] {plan['provider'].upper()} Containment Plan ({plan['target']}) ===")
    results = []
    for item in plan["actions"]:
        cmd_str = " ".join(item["cmd"])
        print(f"  -> {item['step']}\n     $ {cmd_str}")
        if execute:
            res = subprocess.run(item["cmd"], capture_output=True, text=True, check=False)
            results.append({"step": item["step"], "returncode": res.returncode, "stderr": res.stderr.strip()})
        else:
            results.append({"step": item["step"], "status": "dry-run-simulated"})

    audit = {**plan, "mode": mode, "results": results}
    out_dir = Path("logs")
    out_dir.mkdir(exist_ok=True)
    log_file = out_dir / f"containment_{plan['provider']}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    log_file.write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(f"[+] Audit log written: {log_file}\n")
    return audit


def main() -> None:
    parser = argparse.ArgumentParser(description="Cloud IR Identity Containment CLI (Dry-Run by default)")
    parser.add_argument("--execute", action="store_true", help="Actually execute commands (default: dry-run)")
    sub = parser.add_subparsers(dest="provider", required=True)

    p_aws = sub.add_parser("aws", help="Contain AWS IAM user or role")
    p_aws.add_argument("--user", required=True, help="IAM username")
    p_aws.add_argument("--key-id", help="Compromised Access Key ID to deactivate")
    p_aws.add_argument("--role", help="Optional IAM role name for session revocation")

    p_az = sub.add_parser("azure", help="Contain Azure Entra ID user")
    p_az.add_argument("--upn", required=True, help="User Principal Name (e.g., alice@contoso.com)")

    args = parser.parse_args()
    ts = now_utc()
    plan = aws_plan(args.user, args.key_id, args.role, ts) if args.provider == "aws" else azure_plan(args.upn, ts)
    execute_plan(plan, args.execute)


if __name__ == "__main__":
    main()
