"""Tests for azure_audit.py.

Fake Azure and Claude clients stand in for the real ones, so the tests need no Azure
account, API key or network.
"""

import enum
from types import SimpleNamespace as NS

import azure_audit as audit


class Access(str, enum.Enum):
    """Mimics the string enums the Azure SDK returns."""

    ALLOW = "Allow"
    DENY = "Deny"


class Tls(str, enum.Enum):
    TLS1_0 = "TLS1_0"
    TLS1_2 = "TLS1_2"


def rule(name, port="22", source="*", access="Allow", direction="Inbound", sources=None):
    return NS(
        name=name,
        access=access,
        direction=direction,
        source_address_prefix=source,
        source_address_prefixes=sources or [],
        destination_port_range=port,
        destination_port_ranges=[],
    )


def fake_client(attr, method, items):
    """Build a stand-in SDK client class whose <attr>.<method>() returns items."""

    def factory(*args, **kwargs):
        return NS(**{attr: NS(**{method: lambda: items})})

    return factory


def severities(findings):
    return [f.severity for f in findings]


def test_nsg_check_flags_dangerous_ports_open_to_the_internet(monkeypatch):
    nsg = NS(
        name="nsg-web",
        security_rules=[
            rule("ssh-open", port="22"),
            rule("https", port="443"),
            rule("rdp-range", port="3380-3390", source="Internet"),
            rule("deny-ssh", port="22", access="Deny"),
            rule("outbound", port="22", direction="Outbound"),
            rule("office-only", port="3389", source="203.0.113.5/32"),
            rule("source-list", port="1433", source=None, sources=["0.0.0.0/0"]),
            rule("enum-access", port="22", access=Access.ALLOW),
        ],
    )
    monkeypatch.setattr(
        audit, "NetworkManagementClient", fake_client("network_security_groups", "list_all", [nsg])
    )

    findings = audit.audit_nsgs(None, "sub")

    by_rule = {f.message.split("'")[1]: f for f in findings}
    assert set(by_rule) == {"ssh-open", "https", "rdp-range", "source-list", "enum-access"}
    assert by_rule["ssh-open"].severity == "CRITICAL"
    assert by_rule["https"].severity == "PASS"
    assert "3389/RDP" in by_rule["rdp-range"].message
    assert by_rule["source-list"].severity == "CRITICAL"
    assert by_rule["enum-access"].severity == "CRITICAL"


def test_storage_check_flags_each_weak_setting(monkeypatch):
    weak = NS(
        name="stweak",
        allow_blob_public_access=True,
        enable_https_traffic_only=False,
        minimum_tls_version=Tls.TLS1_0,
        network_rule_set=NS(default_action="Allow"),
    )
    locked = NS(
        name="stlocked",
        allow_blob_public_access=False,
        enable_https_traffic_only=True,
        minimum_tls_version=Tls.TLS1_2,
        network_rule_set=NS(default_action="Deny"),
    )
    monkeypatch.setattr(
        audit, "StorageManagementClient", fake_client("storage_accounts", "list", [weak, locked])
    )

    findings = audit.audit_storage(None, "sub")

    weak_findings = [f for f in findings if f.resource == "Storage: stweak"]
    locked_findings = [f for f in findings if f.resource == "Storage: stlocked"]
    assert severities(weak_findings) == ["HIGH", "HIGH", "MEDIUM", "HIGH"]
    assert "TLS1_0" in weak_findings[2].message
    assert severities(locked_findings) == ["PASS"] * 4


def test_key_vault_check_treats_unset_soft_delete_as_on(monkeypatch):
    default_vault = NS(
        name="kv-default",
        properties=NS(
            enable_soft_delete=None,
            soft_delete_retention_in_days=None,
            enable_rbac_authorization=None,
            network_acls=None,
        ),
    )
    hardened = NS(
        name="kv-hardened",
        properties=NS(
            enable_soft_delete=True,
            soft_delete_retention_in_days=30,
            enable_rbac_authorization=True,
            network_acls=NS(default_action="Deny"),
        ),
    )
    monkeypatch.setattr(
        audit,
        "KeyVaultManagementClient",
        fake_client("vaults", "list_by_subscription", [default_vault, hardened]),
    )

    findings = audit.audit_key_vaults(None, "sub")

    default_findings = [f for f in findings if f.resource == "Key Vault: kv-default"]
    hardened_findings = [f for f in findings if f.resource == "Key Vault: kv-hardened"]
    assert severities(default_findings) == ["PASS", "MEDIUM", "HIGH"]
    assert severities(hardened_findings) == ["PASS", "PASS", "PASS"]
    assert "30 days" in hardened_findings[0].message


def test_vm_check_looks_for_identity_and_trusted_launch(monkeypatch):
    bare = NS(name="vm-bare", identity=None, security_profile=None)
    hardened = NS(
        name="vm-hardened",
        identity=NS(type="SystemAssigned"),
        security_profile=NS(security_type="TrustedLaunch"),
    )
    monkeypatch.setattr(
        audit,
        "ComputeManagementClient",
        fake_client("virtual_machines", "list_all", [bare, hardened]),
    )

    findings = audit.audit_vms(None, "sub")

    assert severities(findings) == ["MEDIUM", "LOW", "PASS", "PASS"]


def test_tag_check_lists_missing_tags(monkeypatch):
    groups = [
        NS(name="rg-partial", tags={"environment": "dev"}),
        NS(name="rg-complete", tags={tag: "x" for tag in audit.REQUIRED_TAGS}),
    ]
    monkeypatch.setattr(
        audit, "ResourceManagementClient", fake_client("resource_groups", "list", groups)
    )

    findings = audit.audit_tags(None, "sub")

    assert findings[0].severity == "MEDIUM"
    assert findings[0].message == "Missing tags: managed_by, owner, project"
    assert findings[1].severity == "PASS"


def test_ai_advice_is_skipped_when_nothing_failed():
    assert audit.get_ai_remediation([audit.Finding("x", "c", "PASS", "ok")]) == "No issues found."


def test_ai_advice_without_a_key_explains_how_to_turn_it_on(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    advice = audit.get_ai_remediation([audit.Finding("x", "c", "HIGH", "bad")])

    assert "ANTHROPIC_API_KEY" in advice


def test_ai_advice_sends_only_failing_findings_to_claude():
    calls = []

    def create(**kwargs):
        calls.append(kwargs)
        return NS(content=[NS(text="1. Turn off public blob access.")])

    client = NS(messages=NS(create=create))
    findings = [
        audit.Finding("Storage: st1", "Storage", "HIGH", "Public blob access enabled"),
        audit.Finding("Storage: st1", "Storage", "PASS", "HTTPS-only enforced"),
    ]

    advice = audit.get_ai_remediation(findings, client=client)

    assert advice == "1. Turn off public blob access."
    prompt = calls[0]["messages"][0]["content"]
    assert "HIGH: Storage: st1 — Public blob access enabled" in prompt
    assert "HTTPS-only" not in prompt
    assert calls[0]["model"] == audit.MODEL


def test_report_counts_findings_by_severity():
    findings = [
        audit.Finding("a", "c", "HIGH", "m"),
        audit.Finding("b", "c", "PASS", "m"),
        audit.Finding("c", "c", "HIGH", "m"),
    ]

    report = audit.build_report(findings, "sub-123", "advice")

    assert report["total"] == 3
    assert report["summary"]["HIGH"] == 2
    assert report["summary"]["PASS"] == 1
    assert report["subscription_id"] == "sub-123"
    assert report["findings"][0]["resource"] == "a"
