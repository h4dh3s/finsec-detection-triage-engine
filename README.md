# FinSec-AutoTriage: Multi-Layer SOC L2 Triage & Detection-as-Code Engine

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![PowerShell](https://img.shields.io/badge/PowerShell-7.x%20%7C%205.1-5391FE)
![Bash](https://img.shields.io/badge/Bash-Linux%20DMZ-4EAA25)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh%20%7C%20IBM%20QRadar-critical)
![Detection](https://img.shields.io/badge/Detection--as--Code-Sigma-orange)

**FinSec-AutoTriage** is a modular Security Operations (SOC L2) triage automation and Detection Engineering framework designed for **enterprise banking and financial services environments**.

---

## Key Operational Problems Solved

1. **App-to-Backend (A2B) Kill-Chain Triage (AWS WAF, F5 ASM, CrowdStrike EDR, Palo Alto):**
   * Distinguishes harmless perimeter-blocked noise from **unblocked or `COUNT`/`transparent` mode payloads** that return HTTP `200`/`500` from banking APIs, trigger web-worker shell execution (`java -> /usr/bin/dash`), and initiate outbound C2 callbacks.
2. **Insider Threat & Data Exfiltration Correlation (Microsoft Purview DLP + Perimeter Firewall):**
   * Correlates Microsoft 365 Purview DLP policy matches (PCI-DSS PAN & Indonesian NIK data) with **FortiGate/Palo Alto** outbound byte volume (`sentbyte > 5MB`) and local endpoint staging telemetry (`Event ID 4688` + Active Directory privileged group context).
3. **Automated Detection Engineering & Backtesting (`engine/detection_tuner.py`):**
   * Converts confirmed P0/P1/P2 incidents into **behavioral Sigma rules** (omitting ephemeral attacker IPs and embedding false-positive filter blocks), **Wazuh correlation XML rules**, and **IBM QRadar AQL** backtesting/timeline queries.
4. **Blast-Radius-Gated Containment (`engine/containment.py`):**
   * Protects RFC1918 subnets, payment partner VIPs, and Tier-0 banking hosts (`prd-cbs-db-*`, `prd-hsm-*`, `prd-bifast-switch*`) while supporting CrowdStrike Falcon OAuth2 host isolation and zero-commit External Dynamic List (EDL) IP blocking with an immutable JSONL audit trail.

---

## System Architecture

```mermaid
flowchart TD
    classDef telemetry fill:#1e293b,stroke:#475569,stroke-width:2px,color:#f8fafc
    classDef normalizer fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#38bdf8
    classDef collector fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#e0e7ff
    classDef engine fill:#31102f,stroke:#f472b6,stroke-width:2px,color:#fdf2f8
    classDef output fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#ecfdf5
    classDef guardrail fill:#450a0a,stroke:#f87171,stroke-width:2px,color:#fef2f2

    subgraph L1 ["1. Enterprise Banking Telemetry Sources"]
        direction LR
        AWS["AWS WAF<br/>(JSON Logs)"]:::telemetry
        F5["F5 BIG-IP ASM<br/>(JSON/Syslog)"]:::telemetry
        CS["CrowdStrike Falcon<br/>(ProcessRollup2)"]:::telemetry
        PA["Palo Alto / FortiGate<br/>(Threat & Egress Logs)"]:::telemetry
        DLP["MS Purview DLP<br/>(O365 Audit JSON)"]:::telemetry
    end

    subgraph L2 ["2. Schema Normalization Layer (normalizers/waf_normalizer.py)"]
        NORM["TelemetryNormalizer<br/>Maps heterogeneous vendor payloads into unified 'NormalizedAlert' dataclass"]:::normalizer
    end

    subgraph L3 ["3. Live Host & Identity Triage Collectors"]
        direction LR
        BASH["collect_dmz_linux.sh (Bash)<br/>• Nginx/Apache HTTP 200/500 counts<br/>• Web-worker egress sockets (ss -tupn)"]:::collector
        PS1["Collect-HostDLPContext.ps1 (PowerShell)<br/>• AD Finance/VIP group verification<br/>• Event ID 4688 archiver/exfil LOLBins"]:::collector
    end

    subgraph L4 ["4. Cross-Layer Kill-Chain Correlator (correlate_and_triage)"]
        CORR{"Multi-Layer Correlation<br/>& Deterministic Scoring"}:::engine
        CHAIN1["Chain 1: App-to-Backend (A2B) RCE<br/>WAF Allowed/Count + HTTP 200/500<br/>+ CrowdStrike Web Shell + Palo Alto C2"]:::engine
        CHAIN2["Chain 2: Data Exfiltration<br/>Purview DLP Policy Match (PAN/NIK)<br/>+ AD Context + Firewall Egress > 5MB"]:::engine
    end

    subgraph L5A ["5A. Detection-as-Code Engine (detection_tuner.py)"]
        SIGMA["Behavioral Sigma Rules (.yml)<br/>• Web-worker shell & WAF bypass logic<br/>• Built-in scanner/batch filter blocks"]:::output
        WAZUH["Wazuh Correlation XML<br/>• local_rules.xml (same_srcip / timeframe)"]:::output
        QRADAR["IBM QRadar AQL Queries<br/>• 7-day FP backtesting & timeline hunt"]:::output
    end

    subgraph L5B ["5B. Gated Containment Engine (containment.py)"]
        GUARD{"Blast-Radius Guardrails<br/>• Block RFC1918 / Partner VIPs<br/>• Protect Tier-0 Core DB / HSM<br/>• Require Ticket ID & Operator Gate"}:::guardrail
        CS_API["CrowdStrike OAuth2 API<br/>POST /devices-actions/v2 (contain)"]:::output
        EDL["Palo Alto / FortiGate EDL<br/>Zero-commit Threat Feed IP append"]:::output
        AUDIT["Immutable Audit Log<br/>logs/containment_audit.jsonl"]:::output
    end

    AWS & F5 & CS & PA & DLP --> NORM
    NORM --> CORR
    BASH --> CORR
    PS1 --> CORR

    CORR --> CHAIN1 & CHAIN2
    CHAIN1 & CHAIN2 -->|"True Positive Incident"| SIGMA & WAZUH & QRADAR
    CHAIN1 & CHAIN2 -->|"P0 / P1 Escalation"| GUARD

    GUARD -->|"Validated & Approved"| CS_API & EDL
    CS_API & EDL --> AUDIT
```

---

## Repository Structure

```text
finsec-detection-triage-engine/
├── README.md                              # Architecture, runbooks & Detection-as-Code docs
├── main.py                                # End-to-end 5-source CLI demo & dispatcher
├── requirements.txt                       # Python dependencies (requests, pytest)
├── collectors/
│   ├── collect_dmz_linux.sh               # Bash: DMZ web server HTTP status & socket triage
│   └── Collect-HostDLPContext.ps1         # PowerShell: AD posture & Event 4688 staging check
├── normalizers/
│   └── waf_normalizer.py                  # Multi-vendor normalizer & A2B/DLP correlator
├── engine/
│   ├── detection_tuner.py                 # Sigma YAML, Wazuh XML & QRadar AQL generator
│   └── containment.py                     # Blast-radius-gated CrowdStrike & EDL containment
└── tests/
    ├── test_pipeline.py                   # Pytest unit tests for normalizer, tuner & guardrails
    └── synthetic_logs/                    # Sanitized banking attack telemetry (RFC 5737 IPs)
        ├── aws_waf_sqli_count.json
        ├── f5_asm_ssrf_transparent.json
        ├── purview_dlp_pci_exfil.json
        ├── fortigate_egress_traffic.json
        ├── paloalto_threat_c2.json
        └── crowdstrike_edr_webshell.json
```

---

## Quick Start

```bash
git clone https://github.com/pepbritisnasetiawan/finsec-detection-triage-engine.git
cd finsec-detection-triage-engine
pip install -r requirements.txt
python3 main.py
python3 engine/containment.py
pytest -v
```
