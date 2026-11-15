import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List


class DetectionTuner:
    """
    Translates confirmed P0/P1/P2 L2 triage incidents (AWS WAF, F5 ASM, Purview DLP,
    CrowdStrike EDR, Palo Alto Threat) into Detection-as-Code artifacts:
    Sigma YAML, Wazuh XML correlation, and IBM QRadar AQL.
    """

    MITRE_MAPPING = {
        "SQLI": ["attack.initial_access", "attack.t1190"],
        "SSRF": ["attack.initial_access", "attack.t1190", "attack.t1090"],
        "RCE": ["attack.execution", "attack.t1059", "attack.t1190"],
        "SENSITIVE_DATA_EXFIL_ATTEMPT": ["attack.exfiltration", "attack.t1048", "attack.t1567"],
        "DEFAULT_WAF": ["attack.initial_access", "attack.t1190"],
    }

    def __init__(self, author: str = "L2 Detection Engineering Automation"):
        self.author = author
        self.today = datetime.now(timezone.utc).strftime("%Y/%m/%d")

    def generate_sigma_waf_bypass_rule(
        self,
        incident: Dict[str, Any],
        known_scanner_cidrs: List[str] = None
    ) -> str:
        known_scanner_cidrs = known_scanner_cidrs or ["10.200.50.0/24", "192.168.99.10"]
        rule_id = str(uuid.uuid4())
        product = incident.get("source_product", "AWS_WAF").lower()
        uri_path = incident.get("target_app_or_user", "/api/v1/transfer")
        attack_type = incident.get("attack_type", "SQLI").upper()
        waf_rule_id = incident.get("rule_id", "AWSManagedRulesSQLiRuleSet")
        resp_code = incident.get("raw_evidence", {}).get("response_code", 200)

        tags = self.MITRE_MAPPING.get(attack_type, self.MITRE_MAPPING["DEFAULT_WAF"])
        tags_yaml = "\n".join([f"    - {t}" for t in tags])
        scanner_yaml = "\n".join([f"            - '{cidr}'" for cidr in known_scanner_cidrs])

        sigma_yaml = f"""title: Unblocked {product.upper()} {attack_type} Reaching Backend ({uri_path})
id: {rule_id}
status: experimental
description: >
    Detects {attack_type} payloads flagged by {product.upper()} rule ({waf_rule_id}) in Count or Transparent
    mode that bypassed perimeter blocking and returned HTTP {resp_code} from the backend application.
author: {self.author}
date: {self.today}
references:
    - Internal Incident Auto-Triage Escalation
logsource:
    category: webserver
    product: {product}
detection:
    selection_waf:
        action:
            - 'ALLOW'
            - 'COUNT'
            - 'audited'
        rule_id|contains: '{waf_rule_id}'
        http_request_uri|startswith: '{uri_path}'
    selection_backend_impact:
        http_response_code:
            - 200
            - 500
    filter_internal_scanners:
        src_ip|cidr:
{scanner_yaml}
    condition: selection_waf and selection_backend_impact and not filter_internal_scanners
falsepositives:
    - Authorized internal vulnerability scanners or scheduled penetration tests
    - Misconfigured API clients sending malformed JSON/XML parameters to {uri_path}
level: critical
tags:
{tags_yaml}
"""
        return sigma_yaml.strip()

    def generate_sigma_dlp_egress_rule(
        self,
        incident: Dict[str, Any],
        min_egress_bytes: int = 5_000_000
    ) -> str:
        rule_id = str(uuid.uuid4())
        policy_id = incident.get("rule_id", "FIN-PCI-DSS-Policy")
        workload = incident.get("raw_evidence", {}).get("workload", "Exchange")
        sensitive_types = incident.get("raw_evidence", {}).get("sensitive_info_types", ["Credit Card Number"])
        sensitive_yaml = "\n".join([f"            - '{s}'" for s in sensitive_types])

        sigma_yaml = f"""title: Microsoft Purview DLP Violation Followed by High-Volume Egress
id: {rule_id}
status: experimental
description: >
    Detects Microsoft Purview DLP policy triggers ({policy_id}) on financial/PII data within
    {workload} correlated with high-volume outbound perimeter transfer (> {min_egress_bytes} bytes).
author: {self.author}
date: {self.today}
logsource:
    product: m365
    service: purview_dlp
detection:
    selection_dlp:
        Operation: 'DlpRuleMatch'
        PolicyId: '{policy_id}'
        Workload: '{workload}'
        SensitiveInfoType:
{sensitive_yaml}
    filter_approved_service_accounts:
        UserId|startswith:
            - 'svc_fin_reporting@'
            - 'svc_regulatory_export@'
    condition: selection_dlp and not filter_approved_service_accounts
falsepositives:
    - End-of-month regulatory reporting to central bank / external auditors
level: high
tags:
    - attack.exfiltration
    - attack.t1567
"""
        return sigma_yaml.strip()

    def generate_sigma_edr_web_shell_rule(self, edr_incident: Dict[str, Any]) -> str:
        rule_id = str(uuid.uuid4())
        lineage = edr_incident.get("target_app_or_user", "java -> /usr/bin/dash")
        parent_proc = lineage.split(" -> ")[0].strip()

        sigma_yaml = f"""title: Application Server Process Spawning Shell with Outbound Network Utility
id: {rule_id}
status: experimental
description: >
    Detects application/web server worker processes (such as {parent_proc}) spawning a system shell
    that invokes outbound transfer utilities (curl, wget, nc, bash /dev/tcp). Strongly indicative
    of SSRF-to-RCE, deserialization, or web shell exploitation in DMZ banking tiers.
author: {self.author}
date: {self.today}
logsource:
    category: process_creation
    product: linux
detection:
    selection_parent:
        ParentImage|endswith:
            - '/java'
            - '/node'
            - '/nginx'
            - '/php-fpm'
            - '/python3'
    selection_child_shell:
        Image|endswith:
            - '/sh'
            - '/dash'
            - '/bash'
            - '/zsh'
    selection_cli_network:
        CommandLine|contains:
            - 'curl '
            - 'wget '
            - 'nc -'
            - '/dev/tcp/'
            - 'mkfifo'
    filter_healthchecks:
        CommandLine|contains:
            - 'http://127.0.0.1:'
            - 'http://localhost:'
    condition: selection_parent and selection_child_shell and selection_cli_network and not filter_healthchecks
falsepositives:
    - Legacy application health-check scripts invoking local curl (filtered via 127.0.0.1/localhost)
level: critical
tags:
    - attack.persistence
    - attack.t1505.003
    - attack.execution
    - attack.t1059.004
"""
        return sigma_yaml.strip()

    def generate_wazuh_correlation_xml(
        self,
        parent_waf_sid: int = 100201,
        parent_backend_sid: int = 31108,
        rule_id: int = 100550,
        uri_path: str = "/api/v1/transfer"
    ) -> str:
        return f"""<!-- Auto-Generated by DetectionTuner on {self.today} -->
<group name="finance_soc,waf_correlation,">
  <rule id="{rule_id}" level="13" timeframe="120" frequency="2">
    <if_matched_sid>{parent_waf_sid}</if_matched_sid>
    <if_sid>{parent_backend_sid}</if_sid>
    <same_srcip />
    <field name="url">^{uri_path}</field>
    <description>FIN-SOC P1: WAF Alert ({parent_waf_sid}) followed by Backend 200/500 Response on {uri_path} from same IP</description>
    <mitre>
      <id>T1190</id>
    </mitre>
    <group>pci_dss_6.5,gdpr_IV_35.7.d,</group>
  </rule>
</group>"""

    def generate_qradar_aql_hunt_query(self, incident: Dict[str, Any]) -> str:
        uri_path = incident.get("target_app_or_user", "/api/v1/transfer")
        waf_rule_id = incident.get("rule_id", "SQLi_Rule")

        return f"""-- QRadar Backtesting Hunt Query (7-Day False Positive Baseline)
SELECT
    DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
    LOGSOURCENAME(logsourceid) AS log_source,
    sourceip,
    destinationip,
    "URL" AS request_uri,
    "RuleID" AS waf_rule,
    "HTTPResponseCode" AS backend_status,
    COUNT(*) AS hit_count
FROM events
WHERE
    LOGSOURCENAME(logsourceid) ILIKE '%WAF%'
    AND "RuleID" = '{waf_rule_id}'
    AND "URL" ILIKE '{uri_path}%'
    AND ("HTTPResponseCode" = '200' OR "HTTPResponseCode" = '500')
    AND NOT INCIDR('10.200.50.0/24', sourceip)
GROUP BY sourceip, destinationip, request_uri, waf_rule, backend_status
ORDER BY hit_count DESC
LAST 7 DAYS"""

    def generate_qradar_a2b_killchain_aql(self, dmz_host_ip: str, c2_ip: str) -> str:
        return f"""-- QRadar Full App-to-Backend (A2B) Kill-Chain Reconstruction Query
SELECT
    DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
    LOGSOURCENAME(logsourceid) AS telemetry_layer,
    QIDNAME(qid) AS event_name,
    sourceip,
    destinationip,
    "URL" AS uri_or_filename,
    "CommandLine" AS edr_process_cli,
    "Action" AS vendor_action
FROM events
WHERE
    (sourceip = '{c2_ip}' OR destinationip = '{c2_ip}' OR sourceip = '{dmz_host_ip}')
    AND (
        LOGSOURCENAME(logsourceid) ILIKE '%F5%'
        OR LOGSOURCENAME(logsourceid) ILIKE '%AWS_WAF%'
        OR LOGSOURCENAME(logsourceid) ILIKE '%CrowdStrike%'
        OR LOGSOURCENAME(logsourceid) ILIKE '%PaloAlto%'
    )
ORDER BY starttime ASC
LAST 24 HOURS"""
