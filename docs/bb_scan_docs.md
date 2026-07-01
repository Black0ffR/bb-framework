# bb_scan.py — Bug Bounty Static Analysis Framework
### Complete Reference & Workflow Guide

---

## Table of Contents

1. [Overview](#1-overview)
2. [Tool Inventory](#2-tool-inventory)
3. [Installation & Setup](#3-installation--setup)
4. [bb_scan.py Reference](#4-bb_scanpy-reference)
   - [Arguments](#41-arguments)
   - [Modes](#42-modes)
   - [Output Files](#43-output-files)
   - [Exit Codes](#44-exit-codes)
5. [Ruleset Reference](#5-ruleset-reference)
6. [Supporting Scripts Reference](#6-supporting-scripts-reference)
7. [Complete Bug Bounty Workflow](#7-complete-bug-bounty-workflow)
   - [Phase 1 — Reconnaissance & Scope](#phase-1--reconnaissance--scope)
   - [Phase 2 — Repository Discovery & Cloning](#phase-2--repository-discovery--cloning)
   - [Phase 3 — Static Analysis](#phase-3--static-analysis)
   - [Phase 4 — Triage & Validation](#phase-4--triage--validation)
   - [Phase 5 — Reporting](#phase-5--reporting)
8. [Real-World Walkthroughs by Target Type](#8-real-world-walkthroughs-by-target-type)
9. [Advanced Usage Patterns](#9-advanced-usage-patterns)
10. [Termux-Specific Notes](#10-termux-specific-notes)
11. [Troubleshooting](#11-troubleshooting)
12. [Quick Reference Card](#12-quick-reference-card)

---

## 1. Overview

`bb_scan.py` is the orchestration layer of a Termux-native static analysis toolkit
purpose-built for bug bounty hunting. It loads every relevant YAML ruleset for a
target company type, runs them against a cloned repository using `termscan.py`, and
produces a prioritised finding report in both terminal colour and searchable HTML.

```
Recon → Clone → bb_scan.py → Triage → Report → Submit
```

The toolkit is intentionally offline-first. Once you have cloned a repository,
the entire analysis pipeline runs without internet access, making it practical
on mobile data.

---

## 2. Tool Inventory

| Script | Role | When to Use |
|---|---|---|
| `termscan.py` | Core scan engine (Semgrep-compatible) | Called automatically by bb_scan.py |
| `bb_scan.py` | Orchestrator — loads rulesets, runs scans, reports | Your main entry point |
| `diagnose_rules.py` | YAML debugger and auto-repair for rule files | When a ruleset fails to load |
| `copy_valid_rules.py` | Validates + copies only passing rules to a clean dir | Curating a custom ruleset folder |

**Ruleset files** (one per company type):

| File | Company Type |
|---|---|
| `bugbounty_rules.yaml` | Universal + Fintech + IoT + Travel + DevTools |
| `bb-ecommerce.yaml` | Shopify, Amazon, eBay, WooCommerce |
| `bb-social-media.yaml` | Meta, Twitter/X, Reddit, Discord, TikTok |
| `bb-cloud-saas.yaml` | AWS, Okta, Salesforce, Twilio, SendGrid |
| `bb-healthcare.yaml` | Epic, Cerner, telehealth, insurance portals |
| `bb-gaming.yaml` | EA, Valve/Steam, Roblox, Epic Games |
| `bb-crypto-web3.yaml` | Coinbase, Binance, OpenSea, Uniswap |
| `bb-telecom.yaml` | Twilio, Vonage, RingCentral, AT&T portals |
| `bb-automotive.yaml` | Tesla, GM, Ford, BMW, Rivian |
| `bb-edtech.yaml` | Canvas, Moodle, Coursera, Blackboard |
| `bb-media-streaming.yaml` | Netflix, Spotify, YouTube, Disney+ |
| `bb-government.yaml` | DoD/CISA portals, IRS e-file, DMV, VA |

---

## 3. Installation & Setup

### 3.1 Termux Dependencies

```bash
# Core requirements
pkg update && pkg upgrade -y
pkg install python git -y
pip install pyyaml

# Optional but recommended
pip install tree-sitter          # Better non-Python parsing in termscan
pkg install vim nano             # For manual triage
```

### 3.2 Recommended Folder Structure

```
~/bugbounty/
├── tools/
│   ├── termscan.py              # Core engine
│   ├── bb_scan.py               # Orchestrator  ← you are here
│   ├── diagnose_rules.py        # Rule debugger
│   └── copy_valid_rules.py      # Rule curator
│
├── rules/
│   ├── bugbounty_rules.yaml     # Universal rules
│   ├── bb-ecommerce.yaml
│   ├── bb-social-media.yaml
│   ├── bb-cloud-saas.yaml
│   ├── bb-healthcare.yaml
│   ├── bb-gaming.yaml
│   ├── bb-crypto-web3.yaml
│   ├── bb-telecom.yaml
│   ├── bb-automotive.yaml
│   ├── bb-edtech.yaml
│   ├── bb-media-streaming.yaml
│   └── bb-government.yaml
│
├── repos/                       # Cloned target repositories
│   └── target-company-app/
│
└── reports/                     # Scan output
    ├── latest_findings.json
    └── latest_report.html
```

### 3.3 First-Time Validation

After placing everything in the structure above, validate all rulesets load cleanly:

```bash
cd ~/bugbounty

# Validate every ruleset
for f in rules/bb-*.yaml rules/bugbounty_rules.yaml; do
  python3 tools/termscan.py validate "$f" 2>&1 | grep -E "OK|ERROR|SKIP"
  echo "  └─ $f"
done
```

If any file fails, repair it:

```bash
python3 tools/diagnose_rules.py rules/ --fix-inplace
```

---

## 4. bb_scan.py Reference

### 4.1 Arguments

| Argument | Type | Default | Description |
|---|---|---|---|
| `--rules DIR` | required | — | Folder containing ruleset YAML files |
| `--target DIR` | required | — | Repository or directory to scan |
| `--termscan PATH` | optional | auto-detect | Path to `termscan.py` |
| `--mode MODE` | optional | `merged` | `merged` or `per-file` (see §4.2) |
| `--only NAMES` | optional | all | Comma-separated name fragments to filter rulesets |
| `--severity LEVEL` | optional | `WARNING` | Minimum severity: `ERROR`, `WARNING`, `INFO` |
| `--jobs N` | optional | `4` | Parallel scan workers |
| `--timeout N` | optional | `30` | Per-file timeout in seconds |
| `--out DIR` | optional | `./scan_reports` | Output directory for report files |
| `--no-html` | flag | off | Skip HTML report (saves storage) |
| `--quiet` | flag | off | Show summary only, suppress per-finding output |

### 4.2 Modes

**`--mode merged`** *(default, recommended)*

Combines all selected rulesets into a single temporary YAML and runs one pass
over the target. Fastest for large repos. Use this in most situations.

```bash
python3 bb_scan.py --rules ./rules --target ./repo --mode merged
```

**`--mode per-file`**

Runs one scan per ruleset file. Slower, but shows live hit counts per ruleset
as they complete, which helps you identify which rule categories are most
relevant to a specific target.

```bash
python3 bb_scan.py --rules ./rules --target ./repo --mode per-file
```

### 4.3 Output Files

After every scan, `bb_scan.py` writes to `--out` (default `./scan_reports/`):

| File | Description |
|---|---|
| `findings_YYYYMMDD_HHMMSS.json` | Full structured JSON — all findings, stats, paths |
| `report_YYYYMMDD_HHMMSS.html` | Searchable dark-theme HTML report |
| `latest_findings.json` | Copy of most recent JSON (for scripting) |
| `latest_report.html` | Copy of most recent HTML (open in browser) |

**JSON finding structure** (from termscan):

```json
{
  "check_id": "cloud-jwt-algorithm-none",
  "_ruleset": "bb-cloud-saas",
  "path": "/path/to/auth.js",
  "start": { "line": 42, "col": 5 },
  "end":   { "line": 42, "col": 38 },
  "extra": {
    "severity": "ERROR",
    "message": "JWT decoded without signature verification [CWE-347]",
    "metadata": {
      "cwe": ["CWE-347"],
      "category": "security",
      "tags": ["cloud", "jwt", "authentication-bypass"]
    },
    "lines": "  const data = jwt.decode(token, { complete: true })"
  }
}
```

### 4.4 Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan complete, no findings above threshold |
| `1` | Scan complete, findings found |
| `2` | Error — bad arguments, missing files, or termscan failure |

These mirror termscan's own exit codes, so `bb_scan.py` can be used in shell
`if/else` blocks and CI scripts.

---

## 5. Ruleset Reference

### Severity Levels

Every rule fires at one of three severities. During triage, work top-down:

| Severity | Meaning | Examples |
|---|---|---|
| `ERROR` | High-confidence, directly exploitable | Hardcoded secrets, SQL injection, IDOR, JWT `alg:none` |
| `WARNING` | Likely issue, needs context | Race conditions, weak RNG, missing rate limits |
| `INFO` | Low-signal, needs manual review | Debug flags, broad patterns |

### CWE Coverage by Ruleset

| CWE | Name | Primary Rulesets |
|---|---|---|
| CWE-20 | Improper Input Validation | All types |
| CWE-22 | Path Traversal | E-commerce, Government, Media |
| CWE-79 | Cross-Site Scripting | Social, Gaming, Media |
| CWE-89 | SQL Injection | E-commerce, Government, Healthcare |
| CWE-200 | Information Disclosure | All types |
| CWE-284 | Improper Access Control | Cloud, Crypto, Automotive |
| CWE-307 | Brute Force / Missing Rate Limit | Social, Telecom, E-commerce |
| CWE-338 | Weak PRNG | Fintech, Gaming, Telecom |
| CWE-345 | Insufficient Verification | IoT, Automotive, Crypto |
| CWE-347 | Improper Signature Verification | Cloud (JWT/SAML), Crypto |
| CWE-362 | Race Condition | Fintech, Gaming, Crypto |
| CWE-532 | Sensitive Info in Log | Healthcare, Government, Cloud |
| CWE-601 | Open Redirect | Universal |
| CWE-611 | XXE | Government, Healthcare |
| CWE-639 | IDOR | All types |
| CWE-732 | Incorrect Permission Assignment | Cloud (S3/IAM) |
| CWE-798 | Hardcoded Credentials | All types |
| CWE-915 | Mass Assignment | E-commerce, Social |
| CWE-918 | SSRF | Cloud, Social, Government |

---

## 6. Supporting Scripts Reference

### 6.1 `diagnose_rules.py`

Deep-inspects YAML rule files and auto-repairs common formatting issues.

```bash
# Diagnose a single file
python3 diagnose_rules.py rules/bb-cloud-saas.yaml

# Diagnose entire rules folder, show 6 lines of context around errors
python3 diagnose_rules.py rules/ --show 6

# Diagnose and auto-fix in-place (originals backed up as .bak)
python3 diagnose_rules.py rules/ --fix-inplace
```

**What it repairs automatically:**

- Leading tabs converted to spaces
- Inline tabs converted to spaces  
- Unquoted colons in pattern values
- Missing spaces after YAML colons
- Backtick values converted to quoted strings
- Metadata child indentation alignment
- `we:` typos corrected to `cwe:`

### 6.2 `copy_valid_rules.py`

Validates every YAML in a directory against `termscan.py` and copies only
the passing files to a destination. Useful for building a curated production
ruleset from a larger collection.

```bash
# Dry-run: preview which files would be copied
python3 copy_valid_rules.py rules/ --termscan tools/termscan.py \
  --out rules_clean/ --dry-run

# Copy valid rules, auto-fix YAML issues before validating
python3 copy_valid_rules.py rules/ --termscan tools/termscan.py \
  --out rules_clean/ --auto-fix --jobs 4
```

### 6.3 `termscan.py`

The underlying scan engine. You will generally call this through `bb_scan.py`,
but it can be used directly for quick single-file or single-rule checks.

```bash
# Scan a single file with a single ruleset
python3 termscan.py scan --rules rules/bb-crypto-web3.yaml \
  --text target/wallet.js

# Validate a ruleset file
python3 termscan.py validate rules/bb-cloud-saas.yaml

# Dump Python AST for a file (useful when writing new rules)
python3 termscan.py dump-ast target/auth.py

# Scan with JSON output to file
python3 termscan.py scan --rules rules/bb-ecommerce.yaml \
  --output results.json ./target-repo
```

---

## 7. Complete Bug Bounty Workflow

The following is a realistic, end-to-end workflow for discovering and
reporting vulnerabilities using this toolkit. Each phase builds on the last.

---

### Phase 1 — Reconnaissance & Scope

Before touching any tools, understand what you are allowed to test.

**1.1 — Read the program policy**

Every program on HackerOne, Bugcrowd, Intigriti, or a private programme
has a policy page. Note:

- In-scope domains and assets
- Out-of-scope assets (commonly: production APIs, certain subdomains)
- Excluded vulnerability classes (e.g. "rate limiting is not in scope")
- Whether source code review is explicitly permitted

**1.2 — Identify the company type**

Match the target company to a ruleset:

```
Is it a payments/fintech company?  → bugbounty_rules.yaml (fintech section)
Is it a marketplace / shop?        → bb-ecommerce.yaml
Is it social / community?          → bb-social-media.yaml
Is it cloud / SaaS / devtools?     → bb-cloud-saas.yaml
Is it healthcare / insurance?      → bb-healthcare.yaml
Is it a game or gaming platform?   → bb-gaming.yaml
Is it crypto / DeFi / NFTs?        → bb-crypto-web3.yaml
Is it telecom / messaging?         → bb-telecom.yaml
Is it connected vehicles / EVs?    → bb-automotive.yaml
Is it education / LMS?             → bb-edtech.yaml
Is it streaming / media?           → bb-media-streaming.yaml
Is it government / public sector?  → bb-government.yaml
```

When unsure, use `bugbounty_rules.yaml` plus the closest type match.
Multiple rulesets can always be combined.

**1.3 — Find GitHub organisations**

Most companies with a bug bounty programme maintain public GitHub
organisations. Finding these is often enough to start.

```bash
# Search GitHub directly in the browser:
# github.com/<company-name>
# github.com/orgs/<company-name>/repositories

# Common patterns:
# github.com/stripe
# github.com/shopify
# github.com/coinbase
# github.com/discord
```

Look for repositories named:
- `*-api`, `*-backend`, `*-server` — backend logic, most interesting
- `*-sdk`, `*-client`, `*-mobile` — often contain API endpoint URLs and auth flows
- `*-docs`, `*-portal` — may contain internal API docs or config
- `*-infra`, `*-helm`, `*-k8s` — infrastructure config, IAM policies, secrets

---

### Phase 2 — Repository Discovery & Cloning

**2.1 — Clone target repositories**

```bash
mkdir -p ~/bugbounty/repos
cd ~/bugbounty/repos

# Clone a specific repo
git clone https://github.com/target-company/backend-api.git

# Clone all public repos for an org (requires gh CLI or manual loop)
# Manual method — works in Termux without gh CLI:
for repo in backend-api mobile-sdk public-api; do
  git clone "https://github.com/target-company/${repo}.git"
done
```

**2.2 — Note what you have**

Before scanning, spend 2 minutes understanding the repo structure:

```bash
cd ~/bugbounty/repos/backend-api

# What languages are present?
find . -name "*.py" -o -name "*.js" -o -name "*.ts" -o -name "*.go" \
  | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -10

# What frameworks are used? (affects which rules are most relevant)
cat package.json 2>/dev/null | grep '"dependencies"' -A 30
cat requirements.txt 2>/dev/null
cat go.mod 2>/dev/null

# Any config files with potential secrets?
find . -name "*.env" -o -name ".env*" -o -name "config.yaml" \
  -o -name "settings.py" -o -name "application.properties" 2>/dev/null

# Any CI/CD pipeline files?
find . -name "*.yml" -path "*/.github/*" -o -name "Jenkinsfile" \
  -o -name ".circleci*" 2>/dev/null
```

---

### Phase 3 — Static Analysis

This is where `bb_scan.py` does its work.

**3.1 — Quick first pass (errors only)**

Start with the highest-confidence findings to understand the signal quality:

```bash
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/backend-api \
  --severity ERROR \
  --quiet \
  --out ~/bugbounty/reports/backend-api
```

This tells you in under a minute:
- How many high-severity patterns match
- Which rule categories are firing most
- Whether the codebase is worth a deeper look

**3.2 — Full scan with targeted rulesets**

Once you know the company type, run the specific rulesets:

```bash
# Example: target is a crypto exchange
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/exchange-api \
  --only crypto,cloud,universal \
  --severity WARNING \
  --mode per-file \
  --out ~/bugbounty/reports/exchange-api
```

The `--mode per-file` flag is useful here because it shows live hit counts per
ruleset, so you immediately know that `bb-crypto-web3.yaml` fired 8 times but
`bb-automotive.yaml` fired 0 times — helping you prioritise.

**3.3 — Broad sweep with all rulesets**

When unsure of the target type, or for a comprehensive review:

```bash
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/monorepo \
  --severity WARNING \
  --mode merged \
  --jobs 6 \
  --out ~/bugbounty/reports/monorepo
```

**3.4 — Scan multiple repos in a loop**

When a target has several relevant repositories:

```bash
TARGET_ORG="stripe"
REPOS=("stripe-go" "stripe-python" "stripe-node" "stripe-java")

for repo in "${REPOS[@]}"; do
  REPORT_DIR="$HOME/bugbounty/reports/${repo}"
  echo "=== Scanning $repo ==="
  python3 ~/bugbounty/tools/bb_scan.py \
    --rules ~/bugbounty/rules \
    --target ~/bugbounty/repos/${repo} \
    --only fintech,universal,cloud \
    --severity WARNING \
    --quiet \
    --out "${REPORT_DIR}"

  # Show just the match count per repo
  python3 -c "
import json
data = json.load(open('${REPORT_DIR}/latest_findings.json'))
n = data['stats']['matches_found']
print(f'  ${repo}: {n} findings')
"
done
```

---

### Phase 4 — Triage & Validation

The scanner finds patterns, not confirmed vulnerabilities. Every finding
requires manual validation before reporting.

**4.1 — Understand the finding**

Open the HTML report in your mobile browser:

```bash
# The report saves to your --out directory
# Open with Termux's browser integration:
termux-open ~/bugbounty/reports/backend-api/latest_report.html
```

Or read the JSON directly:

```bash
# Show all ERROR-level findings with their file paths and line numbers
python3 - << 'EOF'
import json

data = json.load(open('/root/bugbounty/reports/backend-api/latest_findings.json'))
errors = [r for r in data['results'] if r['extra']['severity'] == 'ERROR']

for f in errors:
    print(f"[{f['extra']['severity']}] {f['check_id']}")
    print(f"  File : {f['path']}:{f['start']['line']}")
    print(f"  Msg  : {f['extra']['message']}")
    print(f"  Code : {f['extra'].get('lines','').strip()}")
    print()
EOF
```

**4.2 — Validate each finding manually**

For every finding, ask these questions before writing a report:

**Is it actually reachable?**
```bash
# Check if the flagged function is behind a route/endpoint
grep -n "def flagged_function\|route\|endpoint\|@app" \
  ~/bugbounty/repos/backend-api/auth.py | head -20
```

**Is there auth middleware you missed?**
```bash
# Look 20 lines above the match for decorators and middleware
awk 'NR>=22 && NR<=45' ~/bugbounty/repos/backend-api/auth.py
```

**Is the vulnerable code actually deployed?**
```bash
# Check git log to see if this was recently committed or is old/dead code
git -C ~/bugbounty/repos/backend-api log --oneline -n 5 -- auth.py
```

**Is this a test file?**
```bash
# Findings in test/ or spec/ directories are almost never reportable
echo "~/bugbounty/repos/backend-api/tests/test_auth.py" | grep -E "test|spec|mock"
```

**4.3 — Classify findings into tiers**

After manual review, sort your findings:

| Tier | Criteria | Action |
|---|---|---|
| **P1 — Report** | Reachable, exploitable, in scope, no auth bypass needed | Write report immediately |
| **P2 — Investigate** | Reachable but needs more context (e.g. requires another bug to chain) | Dig deeper |
| **P3 — Low / Informational** | Technically valid but low impact or needs complex conditions | Batch report or skip |
| **FP — False Positive** | Code is safe on closer inspection | Discard |

**4.4 — Verify IDOR findings specifically**

IDOR (CWE-639) is the most common finding from this toolkit. Proper verification:

```bash
# Step 1: Confirm the endpoint exists and is reachable
grep -rn "order_id\|orderId" ~/bugbounty/repos/backend-api/routes/ | head -10

# Step 2: Check if ownership is validated ANYWHERE in the call chain
grep -rn "current_user\|request.user\|session\[.user.\]\|verify_owner\|check_auth" \
  ~/bugbounty/repos/backend-api/ | grep -v test | head -20

# Step 3: Look for middleware on the router level
cat ~/bugbounty/repos/backend-api/routes/orders.py | head -40
```

---

### Phase 5 — Reporting

**5.1 — Report structure**

A well-structured bug report significantly increases acceptance rate and payout.
Use this structure for every submission:

```
Title: [Vulnerability Class] in [Component] allows [Impact]

Example:
  "IDOR in /api/orders/{id} allows any authenticated user to view 
   other users' order details and billing addresses"

Sections:
1. Summary         (2-3 sentences, no jargon)
2. Severity        (CVSS score if required, or Critical/High/Medium/Low)
3. Steps to Reproduce (numbered, exact, reproducible)
4. Impact          (what can an attacker actually do)
5. Affected Code   (file + line number from your scan)
6. Suggested Fix   (brief — shows you understand the issue)
```

**5.2 — Use the scan output in your report**

The JSON output from `bb_scan.py` gives you the exact file and line number,
which makes your report immediately credible:

```
Affected code:
  File: src/api/routes/orders.js
  Line: 47
  
  const order = await Order.findById(req.params.orderId)
  res.json(order)

  Note: No ownership check — any authenticated user can supply any orderId.
```

**5.3 — Generate a finding summary for the report**

```bash
python3 - << 'EOF'
import json

data   = json.load(open('/root/bugbounty/reports/target/latest_findings.json'))
result = data['results'][0]   # replace index with the finding you are reporting

print("=== FINDING SUMMARY ===")
print(f"Rule ID    : {result['check_id']}")
print(f"CWE        : {', '.join(result['extra']['metadata'].get('cwe', []))}")
print(f"Severity   : {result['extra']['severity']}")
print(f"File       : {result['path']}")
print(f"Line       : {result['start']['line']}")
print(f"Code       : {result['extra'].get('lines','').strip()}")
print(f"Message    : {result['extra']['message']}")
EOF
```

---

## 8. Real-World Walkthroughs by Target Type

---

### 8.1 Crypto Exchange (e.g. Coinbase, Kraken)

**Hypothesis:** Race conditions on withdrawals, hardcoded secrets, JWT issues

```bash
# Clone the target's public SDKs and any backend repos
git clone https://github.com/exchange/exchange-api.git ~/bugbounty/repos/exchange-api

# Run crypto + cloud rulesets first, error-only for speed
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/exchange-api \
  --only crypto,cloud \
  --severity ERROR \
  --quiet \
  --out ~/bugbounty/reports/exchange-api

# Then widen to WARNING for race conditions and logic flaws
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/exchange-api \
  --only crypto \
  --severity WARNING \
  --mode per-file \
  --out ~/bugbounty/reports/exchange-api
```

**Top rules to watch in results:**
- `crypto-withdrawal-no-idempotency` → Double-spend via duplicate POST
- `crypto-balance-race-condition` → Concurrent withdrawal race
- `crypto-private-key-hex` → Wallet key in source
- `cloud-jwt-algorithm-none` → Authentication bypass

---

### 8.2 E-Commerce Platform (e.g. Shopify app, WooCommerce plugin)

**Hypothesis:** Price manipulation, IDOR on orders, mass assignment

```bash
git clone https://github.com/merchant/storefront-api.git ~/bugbounty/repos/storefront

python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/storefront \
  --only ecommerce,universal \
  --severity WARNING \
  --out ~/bugbounty/reports/storefront
```

**Top rules to watch:**
- `ecom-price-from-user-input` → Client controls item price
- `ecom-cart-total-no-revalidation` → Client controls order total
- `ecom-order-idor` → Access other users' orders
- `ecom-user-role-mass-assignment` → Escalate to admin via bulk update
- `ecom-coupon-single-use-race` → Use discount codes multiple times

---

### 8.3 Healthcare Portal (e.g. patient portal, telehealth)

**Hypothesis:** PHI exposure, IDOR on medical records, HIPAA violations

```bash
git clone https://github.com/healthco/patient-portal.git ~/bugbounty/repos/patient-portal

python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/patient-portal \
  --only healthcare \
  --severity WARNING \
  --out ~/bugbounty/reports/patient-portal
```

**Top rules to watch:**
- `health-medical-record-idor` → Any patient's records by ID
- `health-phi-in-url-params` → SSN/DOB in URLs (logged)
- `health-phi-written-to-log` → PHI in application logs
- `health-fhir-endpoint-no-auth` → Unauthenticated FHIR API
- `health-provider-role-from-request` → Escalate to doctor role

> **Note:** Healthcare programmes often pay well for HIPAA-adjacent findings.
> Even informational-level PHI exposure (e.g. SSN in logs) can be reportable.

---

### 8.4 SaaS / Cloud Platform (e.g. Atlassian, Okta, HubSpot)

**Hypothesis:** Tenant isolation bypass, SSRF, hardcoded cloud credentials

```bash
git clone https://github.com/saasco/platform-api.git ~/bugbounty/repos/platform-api

python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/platform-api \
  --only cloud \
  --severity WARNING \
  --mode per-file \
  --out ~/bugbounty/reports/platform-api
```

**Top rules to watch:**
- `cloud-tenant-id-from-request` → Access other tenants' data
- `cloud-aws-metadata-ssrf-risk` → SSRF to AWS metadata service
- `cloud-saml-signature-not-verified` → SAML auth bypass
- `cloud-s3-user-controlled-key` → Path traversal on S3 objects
- `cloud-iam-wildcard-action` → Overpermissive IAM → blast radius

---

### 8.5 Government Portal (e.g. DoD, state DMV)

**Hypothesis:** SQLi, command injection, XXE, unprotected citizen data APIs

```bash
git clone https://github.com/agency/citizen-portal.git ~/bugbounty/repos/citizen-portal

python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/citizen-portal \
  --only government \
  --severity WARNING \
  --out ~/bugbounty/reports/citizen-portal
```

**Top rules to watch:**
- `gov-efiling-sql-injection` → SQLi on tax/benefits forms
- `gov-xml-efiling-xxe` → XXE on XML form submissions
- `gov-admin-command-injection` → RCE via shell command in admin panel
- `gov-ssn-in-url` → PII in URLs (logged everywhere)
- `gov-citizen-record-idor` → Any citizen's records by ID

---

## 9. Advanced Usage Patterns

### 9.1 Chain with `jq` for custom triage

```bash
# Show only IDOR findings sorted by file
cat ~/bugbounty/reports/target/latest_findings.json | python3 -c "
import json, sys
data = json.load(sys.stdin)
idors = [r for r in data['results']
         if 'idor' in r['check_id'].lower()
         or '639' in str(r['extra'].get('metadata',{}).get('cwe',[]))]
for f in sorted(idors, key=lambda x: x['path']):
    print(f\"{f['path']}:{f['start']['line']}  {f['check_id']}\")
"
```

### 9.2 Diff scans across commits

When a company pushes new code after you begin testing:

```bash
# Scan the old commit
git -C ~/bugbounty/repos/target checkout abc1234
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules --target ~/bugbounty/repos/target \
  --out ~/bugbounty/reports/target_old --no-html --quiet

# Scan the new commit  
git -C ~/bugbounty/repos/target checkout main
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules --target ~/bugbounty/repos/target \
  --out ~/bugbounty/reports/target_new --no-html --quiet

# Find new findings introduced in the new commit
python3 - << 'EOF'
import json

old_ids = set()
new_ids = set()

old = json.load(open('/root/bugbounty/reports/target_old/latest_findings.json'))
new = json.load(open('/root/bugbounty/reports/target_new/latest_findings.json'))

for r in old['results']:
    old_ids.add((r['check_id'], r['path'], r['start']['line']))

for r in new['results']:
    key = (r['check_id'], r['path'], r['start']['line'])
    if key not in old_ids:
        print(f"NEW: {r['check_id']}  {r['path']}:{r['start']['line']}")
EOF
```

### 9.3 Filter out known false positives

After triaging, save a list of rule IDs that produced noise and exclude them:

```bash
# Create a suppress list
cat > ~/bugbounty/suppress.txt << 'EOF'
universal-hardcoded-secret-assignment
universal-debug-enabled-production
EOF

# Filter results
python3 - << 'EOF'
import json

suppress = set(open('/root/bugbounty/suppress.txt').read().splitlines())
data = json.load(open('/root/bugbounty/reports/target/latest_findings.json'))

real = [r for r in data['results'] if r['check_id'] not in suppress]
print(f"After suppression: {len(real)} findings (was {len(data['results'])})")
for f in real:
    print(f"  [{f['extra']['severity']}] {f['check_id']} — {f['path']}:{f['start']['line']}")
EOF
```

### 9.4 Write a custom rule for a target-specific pattern

When you notice a pattern unique to a target (e.g. their custom auth framework),
add a rule to a new YAML file:

```yaml
# custom-target.yaml
rules:
  - id: custom-target-auth-bypass
    pattern: |
      if $REQUEST.headers.get("X-Internal-Token") == "debug":
          return admin_view()
    message: "Internal debug bypass using hardcoded token [CWE-798]"
    languages: [python]
    severity: ERROR
    metadata:
      cwe: ["CWE-798"]
      category: security
      tags: [custom, auth-bypass]
```

```bash
# Validate your custom rule
python3 ~/bugbounty/tools/termscan.py validate custom-target.yaml

# Scan with custom rule alongside standard rulesets
python3 ~/bugbounty/tools/bb_scan.py \
  --rules ~/bugbounty/rules \
  --target ~/bugbounty/repos/target \
  --only cloud,custom-target \
  --out ~/bugbounty/reports/target
```

---

## 10. Termux-Specific Notes

### Storage Paths

Termux maps to Android storage. Repos can be large — check available space:

```bash
df -h ~/                             # Internal storage usage
df -h /sdcard/                       # SD card if available
du -sh ~/bugbounty/repos/*/          # Per-repo sizes
```

For large monorepos, clone to SD card and symlink:

```bash
git clone https://github.com/target/monorepo.git /sdcard/bugbounty/repos/monorepo
ln -s /sdcard/bugbounty/repos/monorepo ~/bugbounty/repos/monorepo
```

### Performance Tuning

Termux on most Android devices has 4-8 CPU cores available. Adjust `--jobs`
to match your device:

```bash
# Check available cores
nproc

# Recommended: use 75% of cores to avoid thermal throttle
python3 bb_scan.py --rules ./rules --target ./repo --jobs 6
```

### Low-Storage Mode

When scanning a large repo on limited storage:

```bash
python3 bb_scan.py \
  --rules ./rules \
  --target ./repo \
  --no-html \              # Skip HTML report (~50-200KB saved)
  --quiet \                # Suppress terminal output
  --out /sdcard/reports    # Write to SD card
```

### Background Scanning

Use Termux's session support to scan in the background while you read findings
from a previous scan:

```bash
# In session 1: start the scan
python3 bb_scan.py --rules ./rules --target ./repo --quiet &
echo "Scan PID: $!"

# In session 2 (swipe right for new session): read previous results
cat reports/latest_findings.json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for r in data['results']:
    if r['extra']['severity'] == 'ERROR':
        print(r['check_id'], r['path'])
"
```

---

## 11. Troubleshooting

### "No rules loaded" / "YAML parse error"

```bash
# Diagnose the failing file
python3 tools/diagnose_rules.py rules/failing-file.yaml

# Auto-repair and retry
python3 tools/diagnose_rules.py rules/ --fix-inplace
python3 tools/bb_scan.py --rules rules/ --target ./repo
```

### "termscan.py not found"

`bb_scan.py` searches for `termscan.py` in the same directory as itself, then
in the current working directory. If it is somewhere else:

```bash
python3 bb_scan.py --rules ./rules --target ./repo \
  --termscan /path/to/termscan.py
```

### Scan produces 0 findings on a large repo

This usually means the rulesets do not match the languages in the repo.

```bash
# Check what languages termscan detected
python3 tools/termscan.py scan \
  --rules rules/bb-cloud-saas.yaml \
  --verbose \
  --output /dev/null \
  ./repo 2>&1 | grep -E "lang|skip|detect" | head -20
```

If the repo is primarily TypeScript and the rules only cover JavaScript,
this is expected — but most bb-*.yaml rules list both `javascript` and `typescript`.

### HTML report not opening in Termux browser

```bash
# Use termux-open (requires Termux:API)
pkg install termux-api
termux-open reports/latest_report.html

# Or serve it locally and open in Android browser
cd reports && python3 -m http.server 8080 &
# Then open http://localhost:8080/latest_report.html in your browser
```

### Rule file passes `diagnose_rules.py` but fails `termscan.py validate`

`diagnose_rules.py` checks YAML syntax. `termscan.py validate` additionally checks
rule schema (required fields, valid severity levels, no unsupported operators).
Check for:

```bash
# Look for unsupported operators: metavariable-pattern, metavariable-comparison, join
grep -n "metavariable-pattern\|metavariable-comparison\|^\s*join:" rules/your-file.yaml

# Check for missing required fields
python3 -c "
import yaml
rules = yaml.safe_load(open('rules/your-file.yaml'))['rules']
for r in rules:
    for field in ['id', 'message', 'languages', 'severity']:
        if not r.get(field):
            print(f'Missing {field} in rule: {r.get(\"id\", \"<unknown>\")}')
"
```

---

## 12. Quick Reference Card

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  BB_SCAN.PY  —  QUICK REFERENCE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  STANDARD SCAN (errors only, fast)
  python3 bb_scan.py --rules ./rules --target ./repo \
    --severity ERROR --quiet

  FULL SCAN (all warnings, per-ruleset stats)
  python3 bb_scan.py --rules ./rules --target ./repo \
    --severity WARNING --mode per-file

  TARGETED SCAN (specific company type)
  python3 bb_scan.py --rules ./rules --target ./repo \
    --only crypto,cloud

  SAVE REPORTS (custom output directory)
  python3 bb_scan.py --rules ./rules --target ./repo \
    --out ~/reports/target-name

  LIGHTWEIGHT (no HTML, summary only)
  python3 bb_scan.py --rules ./rules --target ./repo \
    --no-html --quiet

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  SUPPORTING TOOLS

  Validate all rulesets:
    for f in rules/*.yaml; do
      python3 termscan.py validate "$f"; done

  Repair broken rulesets:
    python3 diagnose_rules.py rules/ --fix-inplace

  Curate clean ruleset folder:
    python3 copy_valid_rules.py rules/ --out rules_clean/ \
      --auto-fix

  Quick single-file check:
    python3 termscan.py scan --rules rules/bb-crypto-web3.yaml \
      --text wallet.js

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  EXIT CODES
    0 = clean     1 = findings found     2 = error

  SEVERITY TIERS
    ERROR   = report immediately (high confidence)
    WARNING = verify manually before reporting
    INFO    = low signal, background noise

  COMPANY → RULESET MAPPING
    crypto/DeFi/NFT    → --only crypto
    e-commerce/retail  → --only ecommerce
    social/community   → --only social
    cloud/SaaS/devtools→ --only cloud
    healthcare/HIPAA   → --only healthcare
    gaming/esports     → --only gaming
    telecom/messaging  → --only telecom
    automotive/EV      → --only automotive
    education/LMS      → --only edtech
    streaming/media    → --only media
    government/public  → --only government

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

*TermScan Bug Bounty Framework — bb_scan.py v1.0 + termscan.py v1.0*
