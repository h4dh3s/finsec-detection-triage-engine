import re
from dataclasses import dataclass, asdict
from typing import List, Optional, Dict, Any

@dataclass
class NormalizedAlert:
    source_product: str          # AWS_WAF | F5_ASM | PURVIEW_DLP | PALO_ALTO_THREAT | CROWDSTRIKE_EDR
    timestamp: str
    src_ip: Optional[str]        # External attacker IP or internal originating host IP
    dst_ip: Optional[str]        # Destination IP (e.g., C2 server or DMZ VIP)
    hostname: Optional[str]      # Endpoint/Server hostname (from EDR/FW)
    target_app_or_user: str      # URI path, username, or process lineage
    action: str                  # BLOCKED | ALLOWED | AUDIT_ONLY
    rule_id: str                 # Signature ID, Policy ID, or EDR Event/Technique
    attack_type: str
    raw_evidence: Dict[str, Any]


class TelemetryNormalizer:
    @staticmethod
    def from_aws_waf(raw: dict) -> NormalizedAlert:
        req = raw.get("httpRequest", {})
        action_raw = raw.get("action", "UNKNOWN").upper()
        return NormalizedAlert(
            source_product="AWS_WAF",
            timestamp=str(raw.get("timestamp")),
            src_ip=req.get("clientIp"),
            dst_ip=None,
            hostname=raw.get("httpSourceId"),
            target_app_or_user=req.get("uri", "/"),
            action="BLOCKED" if action_raw == "BLOCK" else "ALLOWED",
            rule_id=raw.get("terminatingRuleId", "NONE"),
            attack_type=raw.get("terminatingRuleType", "WAF_RULE"),
            raw_evidence={
                "method": req.get("httpMethod"),
                "country": req.get("country"),
                "response_code": raw.get("responseCodeSent", 200),
            },
        )

    @staticmethod
    def from_f5_asm(raw: dict) -> NormalizedAlert:
        status = raw.get("request_status", "").lower()
        return NormalizedAlert(
            source_product="F5_ASM",
            timestamp=raw.get("date_time", ""),
            src_ip=raw.get("ip_client"),
            dst_ip=raw.get("management_ip_address"),
            hostname=raw.get("unit_hostname"),
            target_app_or_user=raw.get("uri", "/"),
            action="BLOCKED" if status == "blocked" else "ALLOWED",
            rule_id=str(raw.get("sig_ids", "")),
            attack_type=raw.get("attack_type", raw.get("violations", "ASM_VIOLATION")),
            raw_evidence={
                "support_id": raw.get("support_id"),
                "response_code": raw.get("response_code"),
                "enforcement_mode": raw.get("Enforcement_Mode"),
            },
        )

    @staticmethod
    def from_purview_dlp(raw: dict) -> NormalizedAlert:
        policy_details = raw.get("PolicyDetails", [{}])[0]
        actions = raw.get("Actions", ["AuditOnly"])
        return NormalizedAlert(
            source_product="PURVIEW_DLP",
            timestamp=raw.get("CreationTime", ""),
            src_ip=raw.get("ClientIP"),
            dst_ip=None,
            hostname=None,
            target_app_or_user=raw.get("UserId", "unknown_user"),
            action="BLOCKED" if "BlockAccess" in actions else "AUDIT_ONLY",
            rule_id=policy_details.get("PolicyId", "DLP_POLICY"),
            attack_type="SENSITIVE_DATA_EXFIL_ATTEMPT",
            raw_evidence={
                "workload": raw.get("Workload"),
                "object_id": raw.get("ObjectId"),
                "sensitive_info_types": raw.get("SensitiveInfoTypeData", []),
            },
        )

    @staticmethod
    def from_palo_alto_threat(raw: dict) -> NormalizedAlert:
        pa_action = raw.get("Action", "alert").lower()
        return NormalizedAlert(
            source_product="PALO_ALTO_THREAT",
            timestamp=raw.get("TimeGenerated", ""),
            src_ip=raw.get("SourceAddress"),
            dst_ip=raw.get("DestinationAddress"),
            hostname=raw.get("VirtualSystem"),
            target_app_or_user=raw.get("RuleName", "UNKNOWN_FW_RULE"),
            action="BLOCKED" if pa_action in ("drop", "reset-both", "reset-client", "reset-server", "block-url") else "ALLOWED",
            rule_id=str(raw.get("ThreatID", "")),
            attack_type=f"{raw.get('Subtype', 'threat').upper()}:{raw.get('Category', 'unknown')}",
            raw_evidence={
                "src_zone": raw.get("SourceZone"),
                "dst_zone": raw.get("DestinationZone"),
                "dst_port": raw.get("DestinationPort"),
                "url_filename": raw.get("URL_Filename"),
                "severity": raw.get("Severity"),
            },
        )

    @staticmethod
    def from_crowdstrike_edr(raw: dict) -> NormalizedAlert:
        ev = raw.get("event", {})
        meta = raw.get("metadata", {})
        disp_val = ev.get("PatternDispositionValue", 0)
        parent = ev.get("ParentBaseFileName", "unknown")
        child = ev.get("ImageFileName", "unknown")
        cmd = ev.get("CommandLine", "")

        cmd_ips = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", cmd)

        return NormalizedAlert(
            source_product="CROWDSTRIKE_EDR",
            timestamp=str(meta.get("eventCreationTime", "")),
            src_ip=ev.get("LocalAddressIP4"),
            dst_ip=cmd_ips[0] if cmd_ips else None,
            hostname=ev.get("ComputerName"),
            target_app_or_user=f"{parent} -> {child}",
            action="BLOCKED" if disp_val > 0 else "ALLOWED",
            rule_id=f"{ev.get('Tactic', 'Execution')}:{ev.get('Technique', 'CommandLine')}",
            attack_type="SUSPICIOUS_PROCESS_LINEAGE",
            raw_evidence={
                "aid": ev.get("aid"),
                "user": ev.get("UserName"),
                "command_line": cmd,
                "sha256": ev.get("SHA256HashData"),
                "disposition": ev.get("PatternDispositionDescription"),
            },
        )


def correlate_and_triage(alerts: List[NormalizedAlert], fw_logs: List[dict]) -> dict:
    findings = []
    tuning_recommendations = []
    containment_actions = []
    severity = "P3 - INFORMATIONAL"

    waf_alerts = [a for a in alerts if a.source_product in ("AWS_WAF", "F5_ASM")]
    edr_alerts = [a for a in alerts if a.source_product == "CROWDSTRIKE_EDR"]
    pa_alerts  = [a for a in alerts if a.source_product == "PALO_ALTO_THREAT"]
    dlp_alerts = [a for a in alerts if a.source_product == "PURVIEW_DLP"]

    for waf in waf_alerts:
        resp_code = waf.raw_evidence.get("response_code", 403)
        if waf.action != "BLOCKED" and resp_code in (200, 500):
            matching_edr = [
                e for e in edr_alerts
                if e.dst_ip == waf.src_ip
                or (e.dst_ip is None and "sh -c" in e.raw_evidence.get("command_line", ""))
            ]
            matching_pa  = [p for p in pa_alerts if p.dst_ip == waf.src_ip and p.action != "BLOCKED"]

            if matching_edr and matching_pa:
                severity = "P0 - CRITICAL INCIDENT (Confirmed App-to-Backend RCE + C2 Callback)"
                edr_ev = matching_edr[0]
                pa_ev = matching_pa[0]
                findings.append(
                    f"[A2B KILL-CHAIN CONFIRMED] {waf.source_product} allowed {waf.attack_type} from {waf.src_ip} "
                    f"on {waf.target_app_or_user} (HTTP {resp_code}) -> CrowdStrike detected '{edr_ev.target_app_or_user}' "
                    f"on host {edr_ev.hostname} ({edr_ev.src_ip}) -> Palo Alto logged unblocked C2 callback "
                    f"({pa_ev.rule_id}) to {pa_ev.dst_ip}:{pa_ev.raw_evidence.get('dst_port')}."
                )
                containment_actions.extend([
                    f"CrowdStrike RTR: Contain host '{edr_ev.hostname}' (AID: {edr_ev.raw_evidence.get('aid')})",
                    f"Palo Alto / FortiGate: Block C2 IP '{waf.src_ip}' in EDL (External Dynamic List)",
                    f"{waf.source_product}: Promote signature(s) '{waf.rule_id}' from transparent/count to blocking"
                ])
                tuning_recommendations.append(
                    f"Change Palo Alto Spyware Profile on rule '{pa_ev.target_app_or_user}' from 'alert' to 'reset-both' for critical C2 signatures."
                )
            else:
                if not severity.startswith("P0"):
                    severity = "P1 - HIGH (WAF Bypass / Unblocked Exploit Attempt Reaching Backend)"
                findings.append(
                    f"[{waf.source_product}] Unblocked {waf.attack_type} from {waf.src_ip} "
                    f"to {waf.target_app_or_user} resulted in HTTP {resp_code}."
                )
                tuning_recommendations.append(
                    f"Switch {waf.source_product} rule '{waf.rule_id}' to Block after verifying parameter parser on {waf.target_app_or_user}."
                )

    for dlp in dlp_alerts:
        egress_matches = [
            fw for fw in fw_logs
            if fw.get("srcip") == dlp.src_ip and int(fw.get("sentbyte", 0)) > 5_000_000
        ]
        if egress_matches:
            if not severity.startswith("P0"):
                severity = "P1 - CRITICAL (Confirmed DLP Match + High-Volume Firewall Egress)"
            findings.append(
                f"[PURVIEW_DLP + FW] User {dlp.target_app_or_user} triggered DLP policy {dlp.rule_id} "
                f"from {dlp.src_ip} with matching {egress_matches[0].get('sentbyte')} byte outbound transfer."
            )
            containment_actions.append(
                f"Entra ID / AD: Revoke active sessions for '{dlp.target_app_or_user}' and quarantine OneDrive share."
            )

    return {
        "calculated_severity": severity,
        "correlated_findings": findings,
        "automated_containment_playbook": containment_actions,
        "detection_engineering_tuning": tuning_recommendations,
        "normalized_events": [asdict(a) for a in alerts],
    }
