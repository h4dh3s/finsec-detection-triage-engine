import os
import json
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional
import requests


class ContainmentGuardrailError(Exception):
    """Raised when an automated containment target violates banking blast-radius guardrails."""
    pass


class SafeContainmentEngine:
    """
    Confirmation-gated SOAR/L2 containment module for banking environments.
    Supports:
      1. CrowdStrike Falcon Host Network Containment (OAuth2 REST API)
      2. Palo Alto PAN-OS / FortiGate External Dynamic List (EDL) IP Blocking
    """

    PROTECTED_CIDRS = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "100.64.0.0/10",
        "203.0.113.0/28",
    ]

    PROTECTED_HOST_PREFIXES = (
        "prd-cbs-db",
        "prd-hsm-",
        "prd-bifast-switch",
    )

    TEST_NET_CIDRS = (
        ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
        ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
        ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    )

    def __init__(
        self,
        dry_run: bool = True,
        edl_file_path: str = "state/edl_blocklist.txt",
        audit_log_path: str = "logs/containment_audit.jsonl",
        allow_test_nets: bool = True,
    ):
        self.dry_run = dry_run
        self.edl_path = Path(edl_file_path)
        self.audit_path = Path(audit_log_path)
        self.allow_test_nets = allow_test_nets

        self.cs_base_url = os.getenv("FALCON_BASE_URL", "https://api.crowdstrike.com")
        self.cs_client_id = os.getenv("FALCON_CLIENT_ID")
        self.cs_client_secret = os.getenv("FALCON_CLIENT_SECRET")

    def validate_ip_for_edl(self, ip_str: str) -> str:
        try:
            target_ip = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            raise ContainmentGuardrailError(f"Invalid IP address format: '{ip_str}'")

        for cidr in self.PROTECTED_CIDRS:
            if target_ip in ipaddress.ip_network(cidr):
                raise ContainmentGuardrailError(
                    f"GUARDRAIL BLOCKED: IP '{ip_str}' belongs to protected banking subnet '{cidr}'."
                )

        is_rfc5737_test_net = any(target_ip in net for net in self.TEST_NET_CIDRS)
        if target_ip.is_loopback or target_ip.is_multicast or target_ip.is_unspecified or target_ip.is_link_local:
            raise ContainmentGuardrailError(
                f"GUARDRAIL BLOCKED: IP '{ip_str}' is a non-routable/internal address."
            )
        if target_ip.is_private and not (self.allow_test_nets and is_rfc5737_test_net):
            raise ContainmentGuardrailError(
                f"GUARDRAIL BLOCKED: IP '{ip_str}' is a non-routable/internal address."
            )

        return str(target_ip)

    def validate_host_for_isolation(self, hostname: str, aid: str) -> None:
        if not aid or len(aid.strip()) != 32:
            raise ContainmentGuardrailError(
                f"Invalid CrowdStrike Agent ID (AID): '{aid}' (expected 32-char hex string)."
            )

        norm_host = (hostname or "").lower().strip()
        if norm_host.startswith(self.PROTECTED_HOST_PREFIXES):
            raise ContainmentGuardrailError(
                f"GUARDRAIL BLOCKED: Host '{hostname}' matches Tier-0 protected prefix "
                f"{self.PROTECTED_HOST_PREFIXES}. Requires Emergency CAB approval."
            )

    def _prompt_operator_confirmation(
        self,
        action_name: str,
        target_summary: str,
        incident_severity: str
    ) -> Optional[str]:
        print("\n" + "!" * 78)
        print(f"  [SOC L2 CONTAINMENT GATE] ACTION REQUESTED: {action_name}")
        print("!" * 78)
        print(f"  Target        : {target_summary}")
        print(f"  Severity      : {incident_severity}")
        print(f"  Execution Mode: {'DRY-RUN (Simulated)' if self.dry_run else 'LIVE PRODUCTION API'}")
        print("-" * 78)

        ticket_id = input("  1. Enter Incident Ticket ID (e.g., INC-2026-9041) or 'q' to abort: ").strip()
        if not ticket_id or ticket_id.lower() in ("q", "quit", "no", "exit"):
            print("  [-] Containment aborted by operator (no ticket ID provided).")
            return None

        confirm = input(f"  2. Type 'CONTAIN' to execute [{action_name}] under {ticket_id}: ").strip()
        if confirm != "CONTAIN":
            print("  [-] Confirmation string mismatch. Containment aborted.")
            return None

        return ticket_id

    def _write_audit_log(self, record: Dict[str, Any]) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        record["timestamp_utc"] = datetime.now(timezone.utc).isoformat()
        record["operator_user"] = os.getenv("USER") or os.getenv("USERNAME") or "soc_l2_operator"
        record["dry_run"] = self.dry_run
        with self.audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

    def _get_falcon_oauth_token(self) -> str:
        if not self.cs_client_id or not self.cs_client_secret:
            raise RuntimeError("Missing FALCON_CLIENT_ID or FALCON_CLIENT_SECRET environment variables.")

        resp = requests.post(
            f"{self.cs_base_url}/oauth2/token",
            data={
                "client_id": self.cs_client_id,
                "client_secret": self.cs_client_secret,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=10,
        )
        resp.raise_for_status()
        return resp.json()["access_token"]

    def contain_crowdstrike_host(
        self,
        aid: str,
        hostname: str,
        incident_severity: str,
        auto_approve_ticket: Optional[str] = None
    ) -> Dict[str, Any]:
        self.validate_host_for_isolation(hostname=hostname, aid=aid)

        ticket_id = auto_approve_ticket or self._prompt_operator_confirmation(
            action_name="CROWDSTRIKE_HOST_CONTAINMENT",
            target_summary=f"Host='{hostname}' (AID={aid})",
            incident_severity=incident_severity,
        )

        if not ticket_id:
            result = {"status": "ABORTED_BY_OPERATOR", "action": "contain_host", "hostname": hostname, "aid": aid}
            self._write_audit_log(result)
            return result

        api_endpoint = f"{self.cs_base_url}/devices/entities/devices-actions/v2"
        payload = {"ids": [aid]}
        params = {"action_name": "contain"}

        if self.dry_run:
            result = {
                "status": "SUCCESS_DRY_RUN",
                "ticket_id": ticket_id,
                "action": "CROWDSTRIKE_CONTAIN",
                "hostname": hostname,
                "aid": aid,
                "simulated_request": {
                    "method": "POST",
                    "url": f"{api_endpoint}?action_name=contain",
                    "json_body": payload,
                },
            }
            self._write_audit_log(result)
            return result

        token = self._get_falcon_oauth_token()
        resp = requests.post(
            api_endpoint,
            params=params,
            json=payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            timeout=15,
        )
        resp.raise_for_status()
        result = {
            "status": "SUCCESS_LIVE",
            "ticket_id": ticket_id,
            "action": "CROWDSTRIKE_CONTAIN",
            "hostname": hostname,
            "aid": aid,
            "falcon_api_response": resp.json(),
        }
        self._write_audit_log(result)
        return result

    def push_ip_to_firewall_edl(
        self,
        c2_ip: str,
        reason: str,
        incident_severity: str,
        auto_approve_ticket: Optional[str] = None
    ) -> Dict[str, Any]:
        validated_ip = self.validate_ip_for_edl(c2_ip)

        ticket_id = auto_approve_ticket or self._prompt_operator_confirmation(
            action_name="FIREWALL_EDL_IP_BLOCK",
            target_summary=f"IP='{validated_ip}' | Reason='{reason}'",
            incident_severity=incident_severity,
        )

        if not ticket_id:
            result = {"status": "ABORTED_BY_OPERATOR", "action": "edl_block_ip", "ip": validated_ip}
            self._write_audit_log(result)
            return result

        self.edl_path.parent.mkdir(parents=True, exist_ok=True)
        existing_entries: List[str] = []
        if self.edl_path.exists():
            existing_entries = [
                line.split("#")[0].strip()
                for line in self.edl_path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]

        already_present = validated_ip in existing_entries
        edl_line = f"{validated_ip} # Ticket:{ticket_id} | Added:{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} | {reason}"

        if not self.dry_run and not already_present:
            with self.edl_path.open("a", encoding="utf-8") as f:
                f.write(edl_line + "\n")

        result = {
            "status": "ALREADY_BLOCKED" if already_present else ("SUCCESS_DRY_RUN" if self.dry_run else "SUCCESS_LIVE"),
            "ticket_id": ticket_id,
            "action": "FIREWALL_EDL_APPEND",
            "blocked_ip": validated_ip,
            "edl_file": str(self.edl_path),
            "edl_entry_preview": edl_line,
        }
        self._write_audit_log(result)
        return result


if __name__ == "__main__":
    engine = SafeContainmentEngine(dry_run=True)

    print("=== TEST 1: GUARDRAIL BLOCK ON PROTECTED BANKING SUBNET ===")
    try:
        engine.push_ip_to_firewall_edl(
            c2_ip="10.10.20.45",
            reason="Accidental internal DMZ IP submission",
            incident_severity="P0",
            auto_approve_ticket="INC-2026-9900"
        )
    except ContainmentGuardrailError as err:
        print(f"[PASS] Guardrail successfully blocked bad containment: {err}\n")

    print("=== TEST 2: GUARDRAIL BLOCK ON TIER-0 CORE BANKING DB HOST ===")
    try:
        engine.contain_crowdstrike_host(
            aid="77889900aabbccddeeff112233445566",
            hostname="prd-cbs-db-01",
            incident_severity="P0",
            auto_approve_ticket="INC-2026-9900"
        )
    except ContainmentGuardrailError as err:
        print(f"[PASS] Guardrail successfully blocked Tier-0 host isolation: {err}\n")

    print("=== TEST 3: VALIDATED A2B KILL-CHAIN CONTAINMENT (DRY-RUN) ===")
    cs_res = engine.contain_crowdstrike_host(
        aid="77889900aabbccddeeff112233445566",
        hostname="dmz-b2b-pay-01",
        incident_severity="P0 - CRITICAL INCIDENT",
        auto_approve_ticket="INC-2026-8841"
    )
    print(json.dumps(cs_res, indent=2))

    edl_res = engine.push_ip_to_firewall_edl(
        c2_ip="203.0.113.195",
        reason="F5 ASM SSRF + CrowdStrike Shell + Palo Alto C2 Beacon",
        incident_severity="P0 - CRITICAL INCIDENT",
        auto_approve_ticket="INC-2026-8841"
    )
    print(json.dumps(edl_res, indent=2))
