# ⚡ Fast Guide — How to Run This Project

> **Heads-up:** this repo currently contains documentation only (README, diagrams, `requirements.txt` = `boto3`). The Terraform/Lambda code described in the README is not in the repo yet. Two things *are* runnable today — both added for this guide:

| What | Where | Needs AWS? |
|------|-------|------------|
| 🌐 Interactive website (architecture, guardrails, drift simulator, run guide) | `website/` | ❌ No |
| 🐍 Local demo simulator (replays all 6 scenarios in your terminal) | `demo_simulator.py` | ❌ No |
| ☁️ Real AWS deployment (CloudTrail → EventBridge → Lambda → SNS) | README "Quick Start" | ✅ Yes — needs Terraform code (pending) |

---

## Option A — Run locally (2 minutes, free, no AWS)

```bash
git clone https://github.com/deepak-ff/aws-cloud-security-drift-detective.git
cd aws-cloud-security-drift-detective

# 1) Terminal demo — stdlib only, nothing to install
python3 demo_simulator.py                  # all 6 scenarios
python3 demo_simulator.py --scenario 1     # just one (1-6)
python3 demo_simulator.py --list           # list scenarios

# 2) Website — architecture, guardrails, interactive simulator
cd website
python3 -m http.server 8000 --bind 0.0.0.0
# open http://localhost:8000
```

### Windows PowerShell

Use the Python command available on your system. If the optional `py` launcher is not installed, use `python3` (or `python`) instead:

```powershell
python3 --version
python3 demo_simulator.py --list
python3 demo_simulator.py --scenario 1
cd website
python3 -m http.server 8000 --bind 0.0.0.0
# open http://localhost:8000
```

If `python3` is not recognized on another Windows setup, try `python` or install Python 3 and enable **Add python.exe to PATH**. Close and reopen PowerShell after installation.

> A plain `git clone` checks out the repository's default branch. If the demo files are not on that branch yet, fetch and switch to the branch that contains this guide, or wait until its pull request is merged. If `git fetch` reports `Could not resolve host: github.com`, the fetch did not complete because of a network/DNS issue; retry after GitHub resolves, before attempting to switch branches.

## Option B — Run against real AWS (when Terraform code lands)

Prerequisites: AWS account + `aws configure`, Terraform v1.0+, Python 3.9+ (`pip install -r requirements.txt`).

```bash
export AWS_ACCESS_KEY_ID="your-access-key"
export AWS_SECRET_ACCESS_KEY="your-secret-key"
export AWS_DEFAULT_REGION="us-east-1"
aws sts get-caller-identity          # verify credentials

cd terraform
terraform init && terraform plan
terraform apply -auto-approve       # ~5-10 min, ~27 resources

# Trigger a misconfiguration and watch it get fixed
aws s3api create-bucket --bucket test-public-$(date +%s) --acl public-read
aws logs tail /aws/lambda/guardrail-remediation --follow
aws s3api get-public-access-block --bucket <BUCKET_NAME>   # expect true/true
```

Full walkthrough, all 6 practice scenarios, and the testing checklist: see `README.md`.

## What the guardrails do

| # | Misconfiguration | Response |
|---|------------------|----------|
| 1 | Public S3 bucket | ⚙️ Auto-block public access |
| 2 | Unencrypted S3 bucket | ⚙️ Auto-enable AES-256 |
| 3 | IAM policy `s3:*` on `*` | 🔔 Alert (manual review) |
| 4 | Security group SSH open to `0.0.0.0/0` | 🔔 Alert (manual review) |
| 5 | S3 versioning off | ⚙️ Auto-enable versioning |
| 6 | CloudTrail logging stopped | ⚙️ Auto-restart + forensic alert |

Expected cost on AWS Free Tier: **$0–5/month**.
