import json
from pathlib import Path
from normalizers.waf_normalizer import TelemetryNormalizer, correlate_and_triage
from engine.detection_tuner import DetectionTuner
from engine.containment import SafeContainmentEngine

def run_demo():
    log_dir = Path("tests/synthetic_logs")

    aws_raw = json.loads((log_dir / "aws_waf_sqli_count.json").read_text())
    f5_raw  = json.loads((log_dir / "f5_asm_ssrf_transparent.json").read_text())
    dlp_raw = json.loads((log_dir / "purview_dlp_pci_exfil.json").read_text())
    pa_raw  = json.loads((log_dir / "paloalto_threat_c2.json").read_text())
    cs_raw  = json.loads((log_dir / "crowdstrike_edr_webshell.json").read_text())
    fw_logs = json.loads((log_dir / "fortigate_egress_traffic.json").read_text())

    # 1. Normalize all 5 enterprise security telemetry sources
    normalized_batch = [
        TelemetryNormalizer.from_aws_waf(aws_raw),
        TelemetryNormalizer.from_f5_asm(f5_raw),
        TelemetryNormalizer.from_purview_dlp(dlp_raw),
        TelemetryNormalizer.from_palo_alto_threat(pa_raw),
        TelemetryNormalizer.from_crowdstrike_edr(cs_raw),
    ]

    # 2. Run Multi-Layer L2 Triage & Kill-Chain Correlation
    triage_report = correlate_and_triage(normalized_batch, fw_logs)
    print("=" * 80)
    print("1. MULTI-LAYER L2 TRIAGE & A2B KILL-CHAIN CORRELATION")
    print("=" * 80)
    print(json.dumps(triage_report, indent=2))

    # 3. Generate Detection Engineering Artifacts
    tuner = DetectionTuner(author="Pepbri Tisna Setiawan - Detection Engineering")
    print("\n" + "=" * 80)
    print("2. AUTO-GENERATED SIGMA RULE (CROWDSTRIKE EDR WEB-WORKER SHELL SPAWN)")
    print("=" * 80)
    print(tuner.generate_sigma_edr_web_shell_rule(triage_report["normalized_events"][4]))

    print("\n" + "=" * 80)
    print("3. AUTO-GENERATED QRADAR AQL (A2B KILL-CHAIN TIMELINE RECONSTRUCTION)")
    print("=" * 80)
    print(tuner.generate_qradar_a2b_killchain_aql(dmz_host_ip="10.10.20.45", c2_ip="203.0.113.195"))

    # 4. Trigger Gated Containment for Confirmed P0 A2B Incidents
    if triage_report["calculated_severity"].startswith("P0"):
        print("\n" + "=" * 80)
        print("4. GATED SOAR CONTAINMENT EXECUTION (CROWDSTRIKE & PALO ALTO/FORTIGATE EDL)")
        print("=" * 80)

        containment = SafeContainmentEngine(dry_run=True)

        edr_event = next(e for e in triage_report["normalized_events"] if e["source_product"] == "CROWDSTRIKE_EDR")
        waf_event = next(e for e in triage_report["normalized_events"] if e["source_product"] == "F5_ASM")

        host_isolation = containment.contain_crowdstrike_host(
            aid=edr_event["raw_evidence"]["aid"],
            hostname=edr_event["hostname"],
            incident_severity=triage_report["calculated_severity"],
            auto_approve_ticket="INC-2026-8841"
        )
        print(json.dumps(host_isolation, indent=2))

        edl_block = containment.push_ip_to_firewall_edl(
            c2_ip=waf_event["src_ip"],
            reason=f"A2B RCE C2 Callback ({waf_event['rule_id']})",
            incident_severity=triage_report["calculated_severity"],
            auto_approve_ticket="INC-2026-8841"
        )
        print(json.dumps(edl_block, indent=2))

if __name__ == "__main__":
    run_demo()
