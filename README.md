# Bug Bounty Static Analysis Framework

<p align="left">
  <a href="https://github.com/Black0ffR"><img src="https://img.shields.io/badge/Author-Black0ffR-ff69b4?style=flat-square"></a>
  <img src="https://img.shields.io/badge/Language-Python-3776AB?style=flat-square">
  <img src="https://img.shields.io/badge/Platform-Termux%20%7C%20Linux-brightgreen?style=flat-square">
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square">
</p>

A Termux-native static analysis toolkit for bug bounty hunting.
Built around `termscan.py` (Semgrep-compatible engine) with
company-type-specific detection rulesets and an orchestration layer.

## Quick Start

```bash
# 1. Install dependency
pip install pyyaml

# 2. Validate all rulesets load cleanly
for f in rules/*.yaml; do
  python3 tools/termscan.py validate "$f"
done

# 3. Clone a target repo
git clone https://github.com/target-company/backend-api ./repos/target

# 4. Run the scanner
python3 tools/bb_scan.py \
  --rules ./rules \
  --target ./repos/target \
  --severity WARNING \
  --out ./reports
```

## Folder Structure

```
bb-framework/
├── tools/
│   ├── termscan.py           Core scan engine (Semgrep-compatible)
│   ├── bb_scan.py            Orchestrator — runs all rulesets, reports
│   ├── diagnose_rules.py     YAML debugger and auto-repair
│   └── copy_valid_rules.py   Validates + copies only passing rule files
│
├── rules/
│   ├── bugbounty_rules.yaml  Universal + Fintech + IoT + Travel + DevTools
│   ├── bb-ecommerce.yaml     Shopify, Amazon, eBay, WooCommerce
│   ├── bb-social-media.yaml  Meta, Twitter/X, Reddit, Discord
│   ├── bb-cloud-saas.yaml    AWS, Okta, Salesforce, Twilio
│   ├── bb-healthcare.yaml    Epic, Cerner, telehealth, insurance
│   ├── bb-gaming.yaml        EA, Valve, Roblox, Epic Games
│   ├── bb-crypto-web3.yaml   Coinbase, Binance, OpenSea, Uniswap
│   ├── bb-telecom.yaml       Twilio, Vonage, RingCentral
│   ├── bb-automotive.yaml    Tesla, GM, Ford, BMW, Rivian
│   ├── bb-edtech.yaml        Canvas, Moodle, Coursera, Blackboard
│   ├── bb-media-streaming.yaml  Netflix, Spotify, YouTube
│   └── bb-government.yaml    DoD, CISA, IRS e-file, DMV, VA
│
├── docs/
│   ├── bb_scan_docs.md       Full reference + workflow walkthrough
│   └── README-bb-rulesets.md Ruleset index and CWE coverage table
│
├── reports/                  Scan output goes here (auto-created)
└── README.md                 This file
```

## Common Commands

```bash
# Errors only — fast triage pass
python3 tools/bb_scan.py --rules ./rules --target ./repo \
  --severity ERROR --quiet

# Targeted scan by company type
python3 tools/bb_scan.py --rules ./rules --target ./repo \
  --only crypto,cloud --severity WARNING

# Per-ruleset mode — shows live hit counts per file
python3 tools/bb_scan.py --rules ./rules --target ./repo \
  --mode per-file

# Repair broken rulesets
python3 tools/diagnose_rules.py rules/ --fix-inplace
```

## Documentation

See `docs/bb_scan_docs.md` for the complete reference including:
- All CLI arguments
- Full 5-phase bug bounty workflow
- Target-type walkthroughs (crypto, e-commerce, healthcare, etc.)
- Advanced patterns (diff scans, custom rules, false-positive suppression)
- Termux-specific notes and troubleshooting
