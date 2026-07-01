# TermScan Bug Bounty Ruleset Collection
# Usage guide and company type index

## Files in this collection

| File                    | Company Types Covered                                     | Rules |
|-------------------------|-----------------------------------------------------------|-------|
| bugbounty_rules.yaml    | Universal + Fintech + IoT + Travel + DevTools (existing)  | ~60   |
| bb-ecommerce.yaml       | Shopify, Amazon, eBay, Etsy, WooCommerce, Magento         | ~20   |
| bb-social-media.yaml    | Meta, Twitter/X, TikTok, Reddit, Discord, LinkedIn        | ~22   |
| bb-cloud-saas.yaml      | Salesforce, Okta, Twilio, SendGrid, AWS, GCP, Azure       | ~24   |
| bb-healthcare.yaml      | Epic, Cerner, Philips, telehealth portals, insurance      | ~22   |
| bb-gaming.yaml          | EA, Valve, Roblox, Epic Games, Riot, Discord              | ~20   |
| bb-crypto-web3.yaml     | Coinbase, Binance, OpenSea, Uniswap, Alchemy, Infura      | ~20   |
| bb-telecom.yaml         | Twilio, Vonage, AT&T portals, RingCentral, Bandwidth      | ~18   |
| bb-automotive.yaml      | Tesla, GM, Ford, BMW, Rivian, EV charging platforms       | ~20   |
| bb-edtech.yaml          | Canvas, Moodle, Coursera, Chegg, Duolingo, Blackboard     | ~18   |
| bb-media-streaming.yaml | Netflix, Spotify, Disney+, YouTube, SoundCloud            | ~18   |
| bb-government.yaml      | DoD, CISA, GSA, IRS e-file, DMV, VA, state portals        | ~20   |

## Termux Quick Start

### Scan a single cloned repo against one ruleset:
```bash
python3 termscan.py scan --rules bb-ecommerce.yaml --text ./target-repo
```

### Scan against all rulesets at once:
```bash
cat bb-*.yaml bugbounty_rules.yaml > all-rules.yaml
python3 termscan.py scan --rules all-rules.yaml --text ./target-repo
```

### Scan only for high severity findings:
```bash
python3 termscan.py scan --rules bb-cloud-saas.yaml \
  --severity ERROR --text ./target-repo
```

### Save results to JSON for triage:
```bash
python3 termscan.py scan --rules bb-crypto-web3.yaml \
  --text -o findings.json ./target-repo
```

### Validate all rules before scanning:
```bash
for f in bb-*.yaml; do
  echo "--- $f ---"
  python3 termscan.py validate "$f"
done
```

### Auto-diagnose and fix YAML issues:
```bash
python3 diagnose_rules.py ./  --fix-inplace
```

## Reconnaissance Workflow

1. Identify program scope and company type
2. Clone/download the target GitHub repo
3. Pick the matching ruleset from the table above
4. Run: `python3 termscan.py scan --rules bb-<type>.yaml --text --severity ERROR ./repo`
5. Review ERROR-level findings first (highest signal)
6. Re-run with `--severity WARNING` for additional coverage
7. Cross-reference findings with the program's out-of-scope list

## Rule Categories by CWE

| CWE     | Description                      | Common in                |
|---------|----------------------------------|--------------------------|
| CWE-20  | Improper Input Validation        | All types                |
| CWE-22  | Path Traversal                   | E-com, Gov, Media        |
| CWE-79  | XSS                              | Social, Gaming, Media    |
| CWE-89  | SQL Injection                    | E-com, Gov, Healthcare   |
| CWE-200 | Information Disclosure           | All types                |
| CWE-284 | Improper Access Control          | Cloud, Crypto, Automotive|
| CWE-285 | Improper Authorization           | EdTech, Media, Gov       |
| CWE-307 | Brute Force / Rate Limiting      | Social, Telecom, E-com   |
| CWE-338 | Weak RNG                         | Fintech, Gaming, Telecom |
| CWE-345 | Insufficient Verification        | IoT, Automotive, Crypto  |
| CWE-347 | Improper Signature Verification  | Cloud (JWT/SAML), Crypto |
| CWE-362 | Race Condition                   | Fintech, Gaming, Crypto  |
| CWE-532 | Info in Log                      | Healthcare, Gov, Cloud   |
| CWE-601 | Open Redirect                    | Universal                |
| CWE-611 | XXE                              | Gov, Healthcare          |
| CWE-639 | IDOR                             | All types                |
| CWE-732 | Incorrect Permission Assignment  | Cloud (S3/IAM)           |
| CWE-798 | Hardcoded Credentials            | All types                |
| CWE-915 | Mass Assignment                  | E-com, Social            |
| CWE-918 | SSRF                             | Cloud, Social, Gov       |

## Notes on False Positives

- Rules with `confidence: low` will produce more noise — review carefully
- Pattern rules for secrets (regex-based) may match test/example values
- IDOR rules fire on any fetch by user-supplied ID — verify auth middleware exists
- Always check if matched code path is behind auth middleware before reporting
