# Azure AI Security Auditor

[![CI](https://github.com/ApepC/azure-ai-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ApepC/azure-ai-audit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Azure SDK](https://img.shields.io/badge/Azure-SDK_for_Python-0078D4?logo=microsoftazure&logoColor=white)
![Claude](https://img.shields.io/badge/Claude-AI_remediation-D97757)

A Python tool that checks an Azure subscription for common security misconfigurations and
then asks the Anthropic Claude API to write plain-English steps to fix what it found.

A portfolio project by [ApepC](https://github.com/ApepC).

---

## What it checks

| Area | Checks |
|---|---|
| **NSG rules** | SSH, RDP, SQL, PostgreSQL, MySQL, Redis or MongoDB ports open to the internet |
| **Storage accounts** | Public blob access, HTTP allowed, TLS below 1.2, network ACL that allows all traffic |
| **Key Vaults** | Soft delete off, legacy access policies instead of RBAC, network ACL that allows all traffic |
| **Virtual machines** | No managed identity, Trusted Launch not configured |
| **Governance** | Resource groups missing the tags `environment`, `project`, `owner`, `managed_by` |

Each finding gets a severity (CRITICAL, HIGH, MEDIUM, LOW or PASS) and a suggested fix. The
Claude step is optional: without an API key, or with `--no-ai`, you still get the full audit.

---

## Quick start

You need read access to an Azure subscription (the Reader role is enough).

```bash
# 1. Clone and install
git clone https://github.com/ApepC/azure-ai-audit.git
cd azure-ai-audit
pip install -r requirements.txt

# 2. Optional: put your Anthropic API key in .env for AI remediation advice
cp .env.example .env

# 3. Sign in to Azure
az login

# 4. Run the audit
python scripts/azure_audit.py

# Other options
python scripts/azure_audit.py --subscription-id <SUB_ID>   # pick a subscription
python scripts/azure_audit.py --output report.json         # also save a JSON report
python scripts/azure_audit.py --no-ai                      # skip the Claude step
```

The tool signs in with `DefaultAzureCredential`, so it also works with a service principal
or managed identity.

---

## What the output looks like

This example is illustrative, not from a real subscription.

```text
╭──────────────────────────────────────────────────╮
│  Azure AI Security Auditor                       │
│  Subscription: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxx  │
╰──────────────────────────────────────────────────╯
┌──────────┬───────┐
│ Severity │ Count │
├──────────┼───────┤
│ CRITICAL │     1 │
│ HIGH     │     2 │
│ MEDIUM   │     1 │
│ PASS     │    18 │
└──────────┴───────┘

AI Remediation Advice (Claude):
1. For the NSG exposing port 22 to the internet: remove the allow-all inbound
   rule and use Azure Bastion for SSH/RDP access instead...
```

---

## Tests and CI

`ci.yml` runs a lint check and unit tests on every push. The tests replace the Azure and
Claude clients with fakes, so they need no Azure account, API key or network:

```bash
pip install -r requirements-dev.txt
pytest
```

`audit.yml` runs a real audit, but only when you start it from the Actions tab. It needs the
secrets `AZURE_CREDENTIALS` and `AZURE_SUBSCRIPTION_ID`, plus `ANTHROPIC_API_KEY` for AI
advice, and uploads the JSON report as an artifact.

---

## Project structure

```
azure-ai-audit/
├── scripts/
│   └── azure_audit.py     # the auditor: Azure SDK checks + Claude advice
├── tests/
│   └── test_azure_audit.py
├── .github/workflows/
│   ├── ci.yml             # lint + tests on every push
│   └── audit.yml          # real audit, started by hand
├── requirements.txt
├── requirements-dev.txt
├── pytest.ini
├── .env.example
└── LICENSE
```

---

## License

[MIT](LICENSE)
