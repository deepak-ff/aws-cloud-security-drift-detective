#!/usr/bin/env python3
"""
AWS Cloud Security Drift Detective — local demo simulator.

Replays the 6 guardrail scenarios from the README without touching AWS.
Stdlib only: no boto3, no credentials, no cost.

Usage:
    python3 demo_simulator.py                 # run all scenarios
    python3 demo_simulator.py --scenario 1    # run one scenario (1-6)
    python3 demo_simulator.py --list          # list scenarios
"""

import argparse
import sys
import time
from datetime import datetime, timezone

SCENARIOS = [
    {
        "id": 1, "title": "Public S3 Bucket", "severity": "CRITICAL", "mode": "Auto-remediate",
        "desc": "Bucket created with --acl public-read.",
        "logs": [
            ("INFO", "CreateBucket bucket=public-test-1734 acl=public-read"),
            ("INFO", "EventBridge rule guardrail-s3-public matched -> invoking Lambda"),
            ("WARN", "Public ACL detected on bucket public-test-1734"),
            ("INFO", "PutPublicAccessBlock BlockPublicAcls=true BlockPublicPolicy=true"),
            ("OK",   "REMEDIATION SUCCESS - public access blocked"),
            ("OK",   "SNS alert published to security-alerts topic"),
        ],
        "verify": "aws s3api get-public-access-block --bucket <BUCKET_NAME>",
    },
    {
        "id": 2, "title": "Unencrypted S3 Bucket", "severity": "HIGH", "mode": "Auto-remediate",
        "desc": "Bucket created without default encryption.",
        "logs": [
            ("INFO", "CreateBucket bucket=no-encryption-test-..."),
            ("WARN", "BucketEncryptionMissing on no-encryption-test-..."),
            ("INFO", "PutBucketEncryption SSEAlgorithm=AES256"),
            ("OK",   '{"event":"BucketEncryptionMissing","action":"EnableDefaultEncryption","status":"SUCCESS"}'),
            ("OK",   "SNS compliance alert published"),
        ],
        "verify": "aws s3api get-bucket-encryption --bucket <BUCKET_NAME>",
    },
    {
        "id": 3, "title": "Overly Permissive IAM Policy", "severity": "HIGH", "mode": "Alert only",
        "desc": "IAM policy grants s3:* on Resource *.",
        "logs": [
            ("INFO", "CreatePolicy policy=RiskyS3Policy"),
            ("CRIT", "WildcardPermission detected: Action=s3:* Resource=*"),
            ("WARN", "Auto-remediation skipped - manual review required"),
            ("WARN", "IAM Policy Violation - Risk Level: HIGH - apply least privilege"),
            ("INFO", "SNS alert sent with remediation steps"),
        ],
        "verify": "aws logs filter-log-events --log-group-name /aws/lambda/guardrail-remediation --filter-pattern WildcardPermission",
    },
    {
        "id": 4, "title": "Security Group Open to Internet", "severity": "CRITICAL", "mode": "Alert only",
        "desc": "SSH (port 22) allowed from 0.0.0.0/0.",
        "logs": [
            ("INFO", "AuthorizeSecurityGroupIngress sg-0abc1234 port=22 cidr=0.0.0.0/0"),
            ("CRIT", "Security group misconfiguration - SSH open to internet"),
            ("WARN", "Auto-remediation skipped - manual review required"),
            ("CRIT", "Recommended: restrict to corporate IP range"),
            ("OK",   "SNS critical alert published"),
        ],
        "verify": "aws ec2 describe-security-groups --group-ids <SG_ID>",
    },
    {
        "id": 5, "title": "S3 Versioning Not Enabled", "severity": "MEDIUM", "mode": "Auto-remediate",
        "desc": "Bucket created without versioning.",
        "logs": [
            ("INFO", "CreateBucket bucket=no-versioning-..."),
            ("WARN", "Versioning not enabled on no-versioning-..."),
            ("INFO", "PutBucketVersioning Status=Enabled"),
            ("OK",   "REMEDIATION SUCCESS - versioning enabled"),
            ("OK",   "SNS alert published"),
        ],
        "verify": "aws s3api get-bucket-versioning --bucket <BUCKET_NAME>",
    },
    {
        "id": 6, "title": "CloudTrail Logging Disabled", "severity": "CRITICAL", "mode": "Auto-remediate",
        "desc": "Audit trail stopped - possible attack.",
        "logs": [
            ("CRIT", "StopLogging trail=security-guardrail-lab-trail"),
            ("CRIT", "CloudTrail logging is DISABLED"),
            ("INFO", "StartLogging trail=security-guardrail-lab-trail"),
            ("OK",   "REMEDIATION SUCCESS - IsLogging=true"),
            ("CRIT", "Forensic alert: investigate who called StopLogging"),
        ],
        "verify": "aws cloudtrail get-trail-status --name security-guardrail-lab-trail",
    },
]

COLORS = {"INFO": "\033[94m", "WARN": "\033[93m", "CRIT": "\033[91m", "OK": "\033[92m", "RESET": "\033[0m"}


def run_scenario(s, delay=0.45):
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"\n{'=' * 70}")
    print(f"Scenario {s['id']}: {s['title']}  [{s['severity']}]  Mode: {s['mode']}")
    print(f"{s['desc']}")
    print(f"{'=' * 70}")
    for level, msg in s["logs"]:
        print(f"[{ts}] [{level:<4}] {msg}")
        time.sleep(delay)
    outcome = "drift auto-fixed" if s["mode"] == "Auto-remediate" else "security team alerted"
    print(f"--> Done: {outcome}. Verify on real AWS: {s['verify']}")


def main():
    p = argparse.ArgumentParser(description="Drift Detective local simulator (no AWS needed)")
    p.add_argument("--scenario", type=int, choices=range(1, 7), help="run a single scenario 1-6")
    p.add_argument("--list", action="store_true", help="list scenarios and exit")
    p.add_argument("--no-delay", action="store_true", help="run instantly")
    args = p.parse_args()

    if args.list:
        for s in SCENARIOS:
            print(f"{s['id']}. {s['title']} [{s['severity']}] - {s['mode']}")
        return

    print("AWS Cloud Security Drift Detective - LOCAL DEMO (no AWS connected)")
    print("Simulating CloudTrail -> EventBridge -> Lambda -> SNS guardrail flow...\n")

    selected = [s for s in SCENARIOS if s["id"] == args.scenario] if args.scenario else SCENARIOS
    for s in selected:
        run_scenario(s, delay=0 if args.no_delay else 0.45)

    print(f"\n{'=' * 70}")
    print(f"Finished {len(selected)} scenario(s). To run for real, see QUICKSTART.md (Option B).")


if __name__ == "__main__":
    main()
