import json
from pathlib import Path
import pytest

from normalizers.waf_normalizer import TelemetryNormalizer, correlate_and_triage
from engine.detection_tuner import DetectionTuner
from engine.containment import SafeContainmentEngine, ContainmentGuardrailError

LOG_DIR = Path(__file__).parent / "synthetic_logs"


def test_normalizers_and_p0_a2b_correlation():
    aws_raw = json.loads((LOG_DIR / "aws_waf_sqli_count.json").read_text())
    f5_raw = json.loads((LOG_DIR / "f5_asm_ssrf_transparent.json").read_text())
    dlp_raw = json.loads((LOG_DIR / "purview_dlp_pci_exfil.json").read_text())
    pa_raw = json.loads((LOG_DIR / "paloalto_threat_c2.json").read_text())
    cs_raw = json.loads((LOG_DIR / "crowdstrike_edr_webshell.json").read_text())
    fw_logs = json.loads((LOG_DIR / "fortigate_egress_traffic.json").read_text())

    batch = [
        TelemetryNormalizer.from_aws_waf(aws_raw),
        TelemetryNormalizer.from_f5_asm(f5_raw),
        TelemetryNormalizer.from_purview_dlp(dlp_raw),
        TelemetryNormalizer.from_palo_alto_threat(pa_raw),
        TelemetryNormalizer.from_crowdstrike_edr(cs_raw),
    ]

    report = correlate_and_triage(batch, fw_logs)
    assert report["calculated_severity"].startswith("P0")
    assert any("[A2B KILL-CHAIN CONFIRMED]" in f for f in report["correlated_findings"])
    assert any("[PURVIEW_DLP + FW]" in f for f in report["correlated_findings"])
    assert len(report["normalized_events"]) == 5


def test_detection_tuner_avoids_ephemeral_iocs():
    tuner = DetectionTuner()
    f5_raw = json.loads((LOG_DIR / "f5_asm_ssrf_transparent.json").read_text())
    f5_event = TelemetryNormalizer.from_f5_asm(f5_raw)

    sigma_waf = tuner.generate_sigma_waf_bypass_rule(
        {
            "source_product": f5_event.source_product,
            "target_app_or_user": f5_event.target_app_or_user,
            "attack_type": f5_event.attack_type,
            "rule_id": f5_event.rule_id,
            "raw_evidence": f5_event.raw_evidence,
        }
    )
    assert "203.0.113.195" not in sigma_waf
    assert "filter_internal_scanners" in sigma_waf
    assert "/api/v1/disbursement/webhook-verify" in sigma_waf

    aql = tuner.generate_qradar_a2b_killchain_aql("10.10.20.45", "203.0.113.195")
    assert "LAST 24 HOURS" in aql
    assert "203.0.113.195" in aql


def test_containment_guardrails_and_dry_run(tmp_path):
    engine = SafeContainmentEngine(
        dry_run=True,
        edl_file_path=str(tmp_path / "edl.txt"),
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )

    with pytest.raises(ContainmentGuardrailError):
        engine.push_ip_to_firewall_edl("10.10.20.45", "internal", "P0", "INC-1")

    with pytest.raises(ContainmentGuardrailError):
        engine.push_ip_to_firewall_edl("203.0.113.5", "partner vip", "P0", "INC-1")

    with pytest.raises(ContainmentGuardrailError):
        engine.contain_crowdstrike_host("77889900aabbccddeeff112233445566", "prd-cbs-db-01", "P0", "INC-1")

    cs_res = engine.contain_crowdstrike_host(
        "77889900aabbccddeeff112233445566", "dmz-b2b-pay-01", "P0", "INC-2026-8841"
    )
    assert cs_res["status"] == "SUCCESS_DRY_RUN"

    edl_res = engine.push_ip_to_firewall_edl(
        "203.0.113.195", "A2B C2", "P0", "INC-2026-8841"
    )
    assert edl_res["status"] == "SUCCESS_DRY_RUN"
    assert (tmp_path / "audit.jsonl").exists()
