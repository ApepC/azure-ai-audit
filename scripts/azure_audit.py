"""
azure_audit.py — Azure infrastructure security auditor with AI remediation advice
================================================================================
Author: ApepC (github.com/ApepC)

Connects to an Azure subscription, checks resources for common security
misconfigurations, and uses the Anthropic Claude API to write plain-English
remediation steps for what it finds.

Checks:
    - NSGs: dangerous ports open to the internet
    - Storage: public blob access, HTTP allowed, TLS version, open network ACL
    - Key Vaults: soft delete, RBAC authorization, network ACLs
    - VMs: managed identity, Trusted Launch
    - Resource groups: required tags

Usage:
    az login
    python azure_audit.py
    python azure_audit.py --output report.json
    python azure_audit.py --subscription-id <SUB_ID>
    python azure_audit.py --no-ai
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

try:
    import anthropic
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.keyvault import KeyVaultManagementClient
    from azure.mgmt.network import NetworkManagementClient
    from azure.mgmt.resource.resources import ResourceManagementClient
    from azure.mgmt.resource.subscriptions import SubscriptionClient
    from azure.mgmt.storage import StorageManagementClient
    from dotenv import load_dotenv
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except ImportError as e:
    print(f"Missing dependency: {e}\nRun: pip install -r requirements.txt")
    sys.exit(1)

load_dotenv()  # reads ANTHROPIC_API_KEY from a .env file, if there is one
console = Console()

MODEL = "claude-haiku-5-5"
REQUIRED_TAGS = {"environment", "project", "owner", "managed_by"}
DANGEROUS_PORTS = {
    22: "SSH",
    3389: "RDP",
    1433: "MSSQL",
    5432: "PostgreSQL",
    3306: "MySQL",
    6379: "Redis",
    27017: "MongoDB",
}
INTERNET_SOURCES = {"*", "internet", "0.0.0.0/0", "any"}

SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "PASS": "green",
}


def _value(x):
    """Return an SDK enum's string value, or the input unchanged."""
    return getattr(x, "value", x)


# ── Finding ──────────────────────────────────────────────────
class Finding:
    def __init__(self, resource, category, severity, message, remediation=""):
        self.resource = resource
        self.category = category
        self.severity = severity
        self.message = message
        self.remediation = remediation
        self.ts = datetime.now(timezone.utc).isoformat()

    def to_dict(self):
        fields = ["resource", "category", "severity", "message", "remediation", "ts"]
        return {k: getattr(self, k) for k in fields}


# ── AI remediation via Claude ────────────────────────────────
def get_ai_remediation(findings: list, client=None) -> str:
    """Ask Claude for plain-English remediation steps for every non-passing finding."""
    issues = [f"{f.severity}: {f.resource} — {f.message}" for f in findings if f.severity != "PASS"]
    if not issues:
        return "No issues found."

    if client is None:
        api_key = os.getenv("ANTHROPIC_API_KEY", "")
        if not api_key:
            return "Set ANTHROPIC_API_KEY to get AI remediation advice."
        client = anthropic.Anthropic(api_key=api_key)

    prompt = (
        "You are an Azure cloud security expert. Below are security findings from an "
        "automated audit. For each issue, give a concise, plain-English remediation step "
        "that a junior engineer can follow. Be specific and actionable.\n\n"
        "Findings:\n" + "\n".join(issues) + "\n\nProvide numbered remediation steps:"
    )
    message = client.messages.create(
        model=MODEL,
        max_tokens=1024,
        messages=[{"role": "user", "content": prompt}],
    )
    return message.content[0].text


# ── Audit: NSGs ──────────────────────────────────────────────
def _ports_in(port_ranges) -> set:
    """Expand NSG port specs such as '22', '1000-2000' and '*' into port numbers we check."""
    ports = set()
    for spec in port_ranges:
        if not spec:
            continue
        if spec == "*":
            ports.update(DANGEROUS_PORTS)
        elif "-" in spec:
            low, high = spec.split("-", 1)
            ports.update(p for p in DANGEROUS_PORTS if int(low) <= p <= int(high))
        elif spec.isdigit():
            ports.add(int(spec))
    return ports


def audit_nsgs(cred, sub_id: str) -> list:
    findings = []
    client = NetworkManagementClient(cred, sub_id)
    for nsg in client.network_security_groups.list_all():
        name = nsg.name or "unknown"
        for rule in nsg.security_rules or []:
            if _value(rule.access) != "Allow" or _value(rule.direction) != "Inbound":
                continue
            sources = [rule.source_address_prefix] + list(rule.source_address_prefixes or [])
            if not any((s or "").lower() in INTERNET_SOURCES for s in sources):
                continue
            port_specs = [rule.destination_port_range] + list(rule.destination_port_ranges or [])
            exposed = _ports_in(port_specs) & set(DANGEROUS_PORTS)
            if exposed:
                port_str = ", ".join(f"{p}/{DANGEROUS_PORTS[p]}" for p in sorted(exposed))
                findings.append(
                    Finding(
                        f"NSG: {name}",
                        "Network",
                        "CRITICAL",
                        f"Rule '{rule.name}' exposes {port_str} to the internet",
                        "Restrict the source to a specific CIDR. "
                        "Use Azure Bastion for admin access.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        f"NSG: {name}",
                        "Network",
                        "PASS",
                        f"Rule '{rule.name}': no dangerous ports exposed",
                    )
                )
    return findings


# ── Audit: Storage ───────────────────────────────────────────
def audit_storage(cred, sub_id: str) -> list:
    findings = []
    client = StorageManagementClient(cred, sub_id)
    for acct in client.storage_accounts.list():
        label = f"Storage: {acct.name or 'unknown'}"

        if acct.allow_blob_public_access:
            findings.append(
                Finding(label, "Storage", "HIGH", "Public blob access enabled",
                        "Set allowBlobPublicAccess=false.")
            )
        else:
            findings.append(Finding(label, "Storage", "PASS", "Public blob access disabled"))

        if acct.enable_https_traffic_only is False:
            findings.append(
                Finding(label, "Storage", "HIGH", "HTTP traffic allowed",
                        "Enable supportsHttpsTrafficOnly.")
            )
        else:
            findings.append(Finding(label, "Storage", "PASS", "HTTPS-only enforced"))

        tls = str(_value(acct.minimum_tls_version) or "TLS1_0")
        if tls in ("TLS1_0", "TLS1_1"):
            findings.append(
                Finding(label, "Storage", "MEDIUM", f"Minimum TLS version is {tls}",
                        "Set minimumTlsVersion=TLS1_2.")
            )
        else:
            findings.append(Finding(label, "Storage", "PASS", f"Minimum TLS version is {tls}"))

        rules = acct.network_rule_set
        if not rules or _value(rules.default_action) == "Allow":
            findings.append(
                Finding(label, "Storage", "HIGH", "Network ACL default action is Allow",
                        "Set networkAcls.defaultAction=Deny and allow specific networks.")
            )
        else:
            findings.append(Finding(label, "Storage", "PASS", "Network ACL default action is Deny"))
    return findings


# ── Audit: Key Vaults ────────────────────────────────────────
def audit_key_vaults(cred, sub_id: str) -> list:
    findings = []
    client = KeyVaultManagementClient(cred, sub_id)
    # list_by_subscription returns full Vault objects; list() returns generic resources
    for vault in client.vaults.list_by_subscription():
        label = f"Key Vault: {vault.name or 'unknown'}"
        props = vault.properties

        # Azure turns soft delete on by default; it is only off if explicitly False.
        if props.enable_soft_delete is False:
            findings.append(
                Finding(label, "Key Vault", "HIGH", "Soft delete disabled",
                        "Enable soft delete (it cannot be turned off once enabled).")
            )
        else:
            days = props.soft_delete_retention_in_days or 90
            findings.append(
                Finding(label, "Key Vault", "PASS", f"Soft delete enabled ({days} days)")
            )

        if not props.enable_rbac_authorization:
            findings.append(
                Finding(label, "Key Vault", "MEDIUM", "Using legacy access policies",
                        "Set enableRbacAuthorization=true for fine-grained access control.")
            )
        else:
            findings.append(Finding(label, "Key Vault", "PASS", "RBAC authorization enabled"))

        acls = props.network_acls
        if not acls or _value(acls.default_action) == "Allow":
            findings.append(
                Finding(label, "Key Vault", "HIGH", "Network ACL allows all traffic",
                        "Set networkAcls.defaultAction=Deny and allow specific networks.")
            )
        else:
            findings.append(
                Finding(label, "Key Vault", "PASS", "Network ACL default action is Deny")
            )
    return findings


# ── Audit: VMs ───────────────────────────────────────────────
def audit_vms(cred, sub_id: str) -> list:
    findings = []
    client = ComputeManagementClient(cred, sub_id)
    for vm in client.virtual_machines.list_all():
        label = f"VM: {vm.name or 'unknown'}"

        identity_type = _value(vm.identity.type) if vm.identity else None
        if not identity_type or identity_type == "None":
            findings.append(
                Finding(label, "VM Security", "MEDIUM", "No managed identity assigned",
                        "Assign a system-assigned managed identity.")
            )
        else:
            findings.append(
                Finding(label, "VM Security", "PASS", f"Managed identity: {identity_type}")
            )

        sec = vm.security_profile
        if sec and _value(sec.security_type) == "TrustedLaunch":
            findings.append(Finding(label, "VM Security", "PASS", "Trusted Launch enabled"))
        else:
            findings.append(
                Finding(label, "VM Security", "LOW", "Trusted Launch not configured",
                        "Use securityType=TrustedLaunch with Secure Boot and vTPM.")
            )
    return findings


# ── Audit: Tags ──────────────────────────────────────────────
def audit_tags(cred, sub_id: str) -> list:
    findings = []
    client = ResourceManagementClient(cred, sub_id)
    for rg in client.resource_groups.list():
        label = f"Resource Group: {rg.name or 'unknown'}"
        missing = sorted(REQUIRED_TAGS - set((rg.tags or {}).keys()))
        if missing:
            findings.append(
                Finding(label, "Governance", "MEDIUM", f"Missing tags: {', '.join(missing)}",
                        f"Add tags: {', '.join(missing)}")
            )
        else:
            findings.append(Finding(label, "Governance", "PASS", "All required tags present"))
    return findings


# ── Report ───────────────────────────────────────────────────
def build_report(findings: list, sub_id: str, ai_advice: str) -> dict:
    return {
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "subscription_id": sub_id,
        "total": len(findings),
        "summary": {s: sum(1 for f in findings if f.severity == s) for s in SEV_COLOR},
        "findings": [f.to_dict() for f in findings],
        "ai_remediation": ai_advice,
    }


def print_report(findings: list, sub_id: str, ai_advice: str):
    console.print()
    console.print(
        Panel.fit(
            "[bold cyan]Azure AI Security Auditor[/bold cyan]\n"
            f"[dim]Subscription: {sub_id}[/dim]\n"
            f"[dim]{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}[/dim]",
            border_style="cyan",
        )
    )

    summary = Table(box=box.ROUNDED, show_header=True, header_style="bold")
    summary.add_column("Severity")
    summary.add_column("Count", justify="right")
    for sev, color in SEV_COLOR.items():
        count = sum(1 for f in findings if f.severity == sev)
        summary.add_row(f"[{color}]{sev}[/{color}]", str(count))
    console.print(summary)

    issues = [f for f in findings if f.severity != "PASS"]
    if issues:
        table = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold white",
                      title="[bold]Findings[/bold]")
        table.add_column("Severity", no_wrap=True)
        table.add_column("Category", no_wrap=True)
        table.add_column("Resource", overflow="fold")
        table.add_column("Issue", overflow="fold")
        table.add_column("Remediation", overflow="fold", style="dim")
        for f in sorted(issues, key=lambda x: list(SEV_COLOR).index(x.severity)):
            color = SEV_COLOR[f.severity]
            table.add_row(f"[{color}]{f.severity}[/{color}]", f.category, f.resource,
                          f.message, f.remediation)
        console.print(table)

    if ai_advice:
        console.print(
            Panel(f"[bold cyan]AI Remediation Advice (Claude)[/bold cyan]\n\n{ai_advice}",
                  border_style="cyan")
        )


# ── Main ─────────────────────────────────────────────────────
CHECKS = [
    ("NSGs", audit_nsgs),
    ("Storage", audit_storage),
    ("Key Vaults", audit_key_vaults),
    ("VMs", audit_vms),
    ("Tags", audit_tags),
]


def main():
    parser = argparse.ArgumentParser(description="Azure AI Security Auditor")
    parser.add_argument("--subscription-id", help="Azure subscription ID")
    parser.add_argument("--output", help="Export JSON report to file")
    parser.add_argument("--no-ai", action="store_true", help="Skip AI remediation advice")
    args = parser.parse_args()

    cred = DefaultAzureCredential()
    sub_id = args.subscription_id or os.getenv("AZURE_SUBSCRIPTION_ID")
    if not sub_id:
        subs = list(SubscriptionClient(cred).subscriptions.list())
        if not subs:
            console.print("[red]No Azure subscriptions found. Run 'az login'.[/red]")
            sys.exit(1)
        sub_id = subs[0].subscription_id

    console.print(f"[cyan]Auditing subscription: {sub_id}[/cyan]")
    findings = []
    for name, check in CHECKS:
        console.print(f"  Scanning {name}...")
        findings.extend(check(cred, sub_id))

    ai_advice = "" if args.no_ai else get_ai_remediation(findings)
    print_report(findings, sub_id, ai_advice)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fp:
            json.dump(build_report(findings, sub_id, ai_advice), fp, indent=2)
        console.print(f"[green]Report saved to: {args.output}[/green]")


if __name__ == "__main__":
    main()
