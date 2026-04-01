#!/usr/bin/env python3
"""
CyberShield — Security Operations & NIS2/DORA Cyber Compliance MCP v1.0.0
Port 12601 | Part of ToolOracle Whitelabel MCP Platform

12 Tools:
  ── Threat Intelligence ──
  1.  threat_landscape      — Current threat landscape overview (ENISA categories)
  2.  cve_risk_score        — CVE risk prioritization (CVSS + EPSS + KEV)
  3.  attack_surface_check  — Attack surface assessment checklist
  4.  phishing_indicators   — Phishing email/URL indicator analysis

  ── Compliance ──
  5.  nis2_compliance       — NIS2 Directive compliance assessment
  6.  nis2_incident_report  — NIS2 incident notification template (24h/72h/1mo)
  7.  iso27001_gap          — ISO 27001:2022 gap analysis (Annex A controls)
  8.  dora_ict_risk         — DORA Art. 5-12 ICT risk management check

  ── Operations ──
  9.  password_policy       — Password policy generator (NIST SP 800-63B)
 10.  incident_playbook     — Incident response playbook generator
 11.  risk_matrix           — Risk assessment matrix (likelihood x impact)
 12.  security_metrics      — Security KPI/metrics dashboard template

NO external APIs — cybersecurity knowledge engine.
"""
import os, sys, json, logging, hashlib, re
from datetime import datetime, timezone

sys.path.insert(0, "/root/whitelabel")
from shared.utils.mcp_base import WhitelabelMCPServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [CyberShield] %(levelname)s: %(message)s",
    handlers=[logging.StreamHandler(), logging.FileHandler("/root/whitelabel/logs/cybershield.log", mode="a")])
logger = logging.getLogger("CyberShield")

PRODUCT_NAME = "CyberShield"
VERSION = "1.0.0"
PORT_MCP = 12601
PORT_HEALTH = 12602

def ts(): return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

async def handle_threat_landscape(args: dict) -> dict:
    """Current threat landscape per ENISA categories."""
    sector = args.get("sector", "general")
    return {
        "enisa_top_threats_2025_2026": [
            {"rank":1,"threat":"Ransomware","trend":"STABLE HIGH","sectors":["healthcare","finance","manufacturing","public_admin"],"mitigation":["Offline backups","Network segmentation","EDR/XDR","Patch management"]},
            {"rank":2,"threat":"Supply Chain Attacks","trend":"RISING","sectors":["software","critical_infrastructure"],"mitigation":["SBOM (Software Bill of Materials)","Vendor risk assessment","Code signing verification"]},
            {"rank":3,"threat":"Social Engineering / Phishing","trend":"RISING (AI-enhanced)","sectors":["all"],"mitigation":["Security awareness training","Email filtering (DMARC/SPF/DKIM)","MFA enforcement"]},
            {"rank":4,"threat":"Data Breach / Exfiltration","trend":"STABLE","sectors":["finance","healthcare","tech"],"mitigation":["DLP solutions","Encryption at rest/transit","Access reviews"]},
            {"rank":5,"threat":"DDoS","trend":"STABLE","sectors":["finance","public_admin","telco"],"mitigation":["CDN/DDoS protection","Rate limiting","Failover infrastructure"]},
            {"rank":6,"threat":"AI-powered Attacks","trend":"RAPIDLY RISING","sectors":["all"],"mitigation":["AI-based detection","Deepfake awareness training","Behavioral analytics"]},
            {"rank":7,"threat":"Insider Threats","trend":"STABLE","sectors":["finance","defense","tech"],"mitigation":["Least privilege","UEBA","Exit procedures"]},
            {"rank":8,"threat":"Zero-Day Exploitation","trend":"RISING","sectors":["critical_infrastructure","defense"],"mitigation":["Virtual patching","Threat intelligence feeds","Network monitoring"]},
        ],
        "sector_specific": f"Sector '{sector}' — filter above list for targeted risk assessment",
        "source": "Based on ENISA Threat Landscape 2024/2025, BSI Lagebericht, CISA advisories",
        "retrieved_at": ts(),
    }

async def handle_cve_risk(args: dict) -> dict:
    """CVE risk prioritization."""
    cve_id = args.get("cve_id", "")
    cvss_score = float(args.get("cvss_score", 0))
    epss_score = float(args.get("epss_score", 0))  # 0-1
    in_kev = args.get("in_kev_catalog", False)
    exploit_available = args.get("public_exploit", False)
    internet_facing = args.get("internet_facing", False)
    affected_systems = int(args.get("affected_systems", 1))

    # Weighted priority score
    priority = cvss_score * 10  # Base: 0-100
    if in_kev: priority += 30
    if exploit_available: priority += 25
    if internet_facing: priority += 20
    if epss_score > 0.5: priority += 15
    if affected_systems > 10: priority += 10
    priority = min(100, priority)

    rating = "CRITICAL" if priority >= 80 else "HIGH" if priority >= 60 else "MEDIUM" if priority >= 40 else "LOW"
    sla = {"CRITICAL": "24 hours", "HIGH": "72 hours", "MEDIUM": "30 days", "LOW": "90 days"}

    return {
        "cve": cve_id,
        "cvss_score": cvss_score,
        "epss_score": epss_score,
        "in_kev": in_kev,
        "exploit_available": exploit_available,
        "priority_score": round(priority, 1),
        "priority_rating": rating,
        "recommended_sla": sla[rating],
        "scoring_factors": {
            "cvss_base": f"{cvss_score * 10:.0f}/100",
            "kev_bonus": "+30" if in_kev else "0",
            "exploit_bonus": "+25" if exploit_available else "0",
            "internet_facing_bonus": "+20" if internet_facing else "0",
            "epss_bonus": "+15" if epss_score > 0.5 else "0",
        },
        "action": "PATCH IMMEDIATELY" if rating == "CRITICAL" else "Patch within SLA, apply compensating controls if delay" if rating == "HIGH" else "Schedule patching",
        "sources": ["NVD (NIST)", "CISA KEV Catalog", "FIRST EPSS", "ExploitDB"],
        "retrieved_at": ts(),
    }

async def handle_attack_surface(args: dict) -> dict:
    """Attack surface assessment checklist."""
    has_web_apps = args.get("web_applications", False)
    has_remote_access = args.get("remote_access_vpn", False)
    has_cloud = args.get("cloud_services", False)
    has_iot = args.get("iot_devices", False)
    has_email = args.get("email_system", True)
    employee_count = int(args.get("employee_count", 50))

    checks = []
    if has_web_apps:
        checks.extend([
            {"area":"Web Apps","check":"WAF (Web Application Firewall) deployed","priority":"HIGH"},
            {"area":"Web Apps","check":"OWASP Top 10 assessment completed","priority":"HIGH"},
            {"area":"Web Apps","check":"TLS 1.3 enforced, HSTS enabled","priority":"HIGH"},
            {"area":"Web Apps","check":"Security headers (CSP, X-Frame-Options)","priority":"MEDIUM"},
        ])
    if has_remote_access:
        checks.extend([
            {"area":"Remote Access","check":"MFA enforced on all VPN/RDP connections","priority":"CRITICAL"},
            {"area":"Remote Access","check":"Split tunneling disabled or controlled","priority":"HIGH"},
            {"area":"Remote Access","check":"VPN firmware up-to-date","priority":"HIGH"},
        ])
    if has_cloud:
        checks.extend([
            {"area":"Cloud","check":"Cloud Security Posture Management (CSPM)","priority":"HIGH"},
            {"area":"Cloud","check":"IAM roles follow least privilege","priority":"CRITICAL"},
            {"area":"Cloud","check":"Storage buckets not publicly accessible","priority":"CRITICAL"},
            {"area":"Cloud","check":"Cloud audit logging enabled","priority":"HIGH"},
        ])
    if has_email:
        checks.extend([
            {"area":"Email","check":"SPF, DKIM, DMARC configured","priority":"HIGH"},
            {"area":"Email","check":"Email filtering/sandboxing active","priority":"HIGH"},
            {"area":"Email","check":"Phishing simulation programme running","priority":"MEDIUM"},
        ])
    if has_iot:
        checks.extend([
            {"area":"IoT","check":"IoT devices on isolated network segment","priority":"CRITICAL"},
            {"area":"IoT","check":"Default credentials changed","priority":"CRITICAL"},
            {"area":"IoT","check":"Firmware update process established","priority":"HIGH"},
        ])

    checks.extend([
        {"area":"General","check":"Asset inventory complete and current","priority":"CRITICAL"},
        {"area":"General","check":"Vulnerability scanning (min. monthly)","priority":"HIGH"},
        {"area":"General","check":"Penetration test (min. annually)","priority":"HIGH"},
        {"area":"General","check":"Endpoint Detection & Response (EDR)","priority":"HIGH"},
        {"area":"General","check":"Network segmentation implemented","priority":"HIGH"},
        {"area":"General","check":"Security awareness training (quarterly)","priority":"MEDIUM"},
    ])

    return {
        "total_checks": len(checks),
        "critical_count": len([c for c in checks if c["priority"]=="CRITICAL"]),
        "checks": checks,
        "attack_vectors": ["External (internet-facing)", "Email/Phishing", "Supply Chain", "Insider", "Physical"],
        "recommended_frameworks": ["NIST CSF 2.0", "CIS Controls v8", "ISO 27001:2022", "MITRE ATT&CK"],
        "retrieved_at": ts(),
    }

async def handle_phishing(args: dict) -> dict:
    """Phishing indicator analysis."""
    email_from = args.get("sender_email", "")
    subject = args.get("subject", "")
    url = args.get("suspicious_url", "")
    has_urgency = args.get("creates_urgency", False)
    has_attachment = args.get("has_unexpected_attachment", False)
    asks_credentials = args.get("asks_for_credentials", False)

    indicators = []
    score = 0

    if email_from:
        domain = email_from.split("@")[-1] if "@" in email_from else ""
        if any(s in domain for s in ["gmail.com", "yahoo.com", "hotmail.com"]) and not args.get("expected_freemail", False):
            indicators.append({"indicator": "Free email provider for business communication", "weight": 20})
            score += 20
        if re.search(r'\d{3,}', domain):
            indicators.append({"indicator": "Domain contains suspicious number sequences", "weight": 15})
            score += 15
        if any(c in domain for c in ['0', '1', 'l'] if domain.count(c) > 2):
            indicators.append({"indicator": "Possible homoglyph/typosquatting domain", "weight": 25})
            score += 25

    if has_urgency:
        indicators.append({"indicator": "Creates sense of urgency (pressure tactic)", "weight": 20})
        score += 20
    if has_attachment:
        indicators.append({"indicator": "Unexpected attachment (potential malware)", "weight": 25})
        score += 25
    if asks_credentials:
        indicators.append({"indicator": "Requests credentials/passwords (major red flag)", "weight": 30})
        score += 30

    if url:
        if not url.startswith("https://"):
            indicators.append({"indicator": "URL not using HTTPS", "weight": 15})
            score += 15
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            indicators.append({"indicator": "URL contains IP address instead of domain", "weight": 25})
            score += 25
        if len(url) > 100:
            indicators.append({"indicator": "Suspiciously long URL", "weight": 10})
            score += 10

    score = min(100, score)
    verdict = "LIKELY PHISHING" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOW RISK"

    return {
        "verdict": verdict,
        "phishing_score": score,
        "indicators": indicators,
        "recommended_actions": [
            "Do NOT click links or open attachments",
            "Report to IT security team",
            "Check sender domain via WHOIS",
            "Forward to phishing@company.com or abuse@provider.com",
        ] if score >= 30 else ["Appears low-risk but remain vigilant"],
        "training_note": "Regular phishing simulations reduce click rates by 50-75% (SANS Institute)",
        "retrieved_at": ts(),
    }

async def handle_nis2(args: dict) -> dict:
    """NIS2 Directive compliance assessment."""
    sector = args.get("sector", "")
    employee_count = int(args.get("employee_count", 0))
    annual_turnover = float(args.get("annual_turnover_meur", 0))
    has_risk_mgmt = args.get("risk_management", False)
    has_incident_handling = args.get("incident_handling", False)
    has_bcm = args.get("business_continuity", False)
    has_supply_chain_sec = args.get("supply_chain_security", False)
    has_vuln_mgmt = args.get("vulnerability_management", False)
    has_cyber_hygiene = args.get("cyber_hygiene_training", False)
    has_crypto = args.get("cryptography_policy", False)
    has_access_control = args.get("access_control", False)
    has_mfa = args.get("mfa_deployed", False)
    has_reporting = args.get("incident_reporting_process", False)

    essential_sectors = ["energy", "transport", "banking", "financial_market", "health", "water",
                         "digital_infrastructure", "ict_service_management", "public_administration", "space"]
    important_sectors = ["postal", "waste", "chemicals", "food", "manufacturing", "digital_providers", "research"]

    is_essential = sector.lower() in essential_sectors
    is_important = sector.lower() in important_sectors
    is_large = employee_count >= 250 or annual_turnover >= 50
    is_medium = (employee_count >= 50 or annual_turnover >= 10)

    applicable = (is_essential or is_important) and (is_large or is_medium)

    art21_measures = [
        {"measure": "Risk analysis & information security policies", "article": "Art. 21(2)(a)", "met": has_risk_mgmt},
        {"measure": "Incident handling", "article": "Art. 21(2)(b)", "met": has_incident_handling},
        {"measure": "Business continuity & crisis management", "article": "Art. 21(2)(c)", "met": has_bcm},
        {"measure": "Supply chain security", "article": "Art. 21(2)(d)", "met": has_supply_chain_sec},
        {"measure": "Vulnerability handling & disclosure", "article": "Art. 21(2)(e)", "met": has_vuln_mgmt},
        {"measure": "Cybersecurity hygiene & training", "article": "Art. 21(2)(f)", "met": has_cyber_hygiene},
        {"measure": "Cryptography & encryption policies", "article": "Art. 21(2)(g)", "met": has_crypto},
        {"measure": "HR security & access control", "article": "Art. 21(2)(h)", "met": has_access_control},
        {"measure": "Multi-factor authentication (MFA)", "article": "Art. 21(2)(i)", "met": has_mfa},
        {"measure": "Incident notification process", "article": "Art. 23", "met": has_reporting},
    ]

    met = [m for m in art21_measures if m["met"]]
    missing = [m for m in art21_measures if not m["met"]]
    score = len(met) / len(art21_measures) * 100

    return {
        "applicable": applicable,
        "entity_type": "Essential" if is_essential and is_large else "Important" if applicable else "Out of scope",
        "sector": sector,
        "compliance_score": round(score),
        "measures_met": met, "measures_missing": missing,
        "incident_reporting": {
            "early_warning": "Within 24 hours of becoming aware",
            "incident_notification": "Within 72 hours with initial assessment",
            "final_report": "Within 1 month of notification",
            "authority_de": "BSI (Bundesamt für Sicherheit in der Informationstechnik)",
        },
        "penalties": {
            "essential_entities": "Max €10M or 2% of global annual turnover",
            "important_entities": "Max €7M or 1.4% of global annual turnover",
            "management_liability": "Personal liability of management (Art. 20(1)) — cannot be delegated",
        },
        "de_implementation": "NIS2-Umsetzungsgesetz (NIS2UmsuCG) — Referentenentwurf 2024, erwartet 2025",
        "legal_basis": "Directive (EU) 2022/2555 (NIS2), in force 16.01.2023, transposition deadline 17.10.2024",
        "retrieved_at": ts(),
    }

async def handle_nis2_incident(args: dict) -> dict:
    """NIS2 incident notification template."""
    incident_type = args.get("incident_type", "cyber_attack")
    severity = args.get("severity", "significant")
    affected_services = args.get("affected_services", "")
    affected_users = int(args.get("affected_users_estimate", 0))
    cross_border = args.get("cross_border_impact", False)

    return {
        "templates": {
            "early_warning_24h": {
                "deadline": "Within 24 hours of becoming aware",
                "content": [
                    f"Incident type: {incident_type}",
                    "Whether the incident is suspected to be caused by unlawful or malicious acts",
                    "Whether it could have cross-border impact",
                    "Initial indicators of compromise (IoCs)",
                ],
                "submit_to": "CSIRT and/or competent authority (BSI in DE)",
            },
            "incident_notification_72h": {
                "deadline": "Within 72 hours of becoming aware",
                "content": [
                    "Update on early warning information",
                    f"Initial assessment of severity: {severity}",
                    f"Affected services: {affected_services}",
                    f"Estimated affected users: {affected_users}",
                    f"Cross-border impact: {cross_border}",
                    "Impact assessment",
                    "Indicators of compromise (updated)",
                ],
            },
            "final_report_1month": {
                "deadline": "Within 1 month of incident notification",
                "content": [
                    "Detailed description of the incident",
                    "Root cause analysis",
                    "Mitigation measures applied",
                    "Cross-border impact (if any)",
                    "Lessons learned and improvements planned",
                ],
            },
        },
        "significant_incident_criteria": [
            "Caused or capable of causing severe operational disruption or financial loss",
            "Affected or capable of affecting other natural or legal persons by causing material damage",
        ],
        "legal_basis": "NIS2 Art. 23 (Incident reporting obligations)",
        "retrieved_at": ts(),
    }

async def handle_iso27001(args: dict) -> dict:
    """ISO 27001:2022 Annex A gap analysis."""
    controls_status = args.get("controls", {})

    annex_a_themes = {
        "A.5": {"name": "Organisational controls", "control_count": 37, "examples": ["Information security policies", "Roles & responsibilities", "Segregation of duties", "Threat intelligence"]},
        "A.6": {"name": "People controls", "control_count": 8, "examples": ["Screening", "Terms of employment", "Awareness training", "Disciplinary process"]},
        "A.7": {"name": "Physical controls", "control_count": 14, "examples": ["Physical security perimeters", "Secure areas", "Equipment protection", "Clear desk"]},
        "A.8": {"name": "Technological controls", "control_count": 34, "examples": ["User endpoint devices", "Privileged access", "Access restriction", "Secure coding", "Data masking", "DLP"]},
    }

    total_controls = sum(t["control_count"] for t in annex_a_themes.values())

    return {
        "standard": "ISO/IEC 27001:2022",
        "annex_a_overview": annex_a_themes,
        "total_controls": total_controls,
        "new_in_2022": [
            "A.5.7 Threat intelligence (NEW)",
            "A.5.23 Information security for cloud services (NEW)",
            "A.5.30 ICT readiness for business continuity (NEW)",
            "A.7.4 Physical security monitoring (NEW)",
            "A.8.9 Configuration management (NEW)",
            "A.8.10 Information deletion (NEW)",
            "A.8.11 Data masking (NEW)",
            "A.8.12 Data leakage prevention (NEW)",
            "A.8.16 Monitoring activities (NEW)",
            "A.8.23 Web filtering (NEW)",
            "A.8.28 Secure coding (NEW)",
        ],
        "certification_process": [
            "Stage 1: Documentation review (ISMS scope, policy, SoA, risk assessment)",
            "Stage 2: Implementation audit (evidence of controls, interviews, testing)",
            "Surveillance: Annual audits (Year 1 + Year 2)",
            "Recertification: Full audit every 3 years",
        ],
        "transition_deadline": "31 October 2025 (from ISO 27001:2013 to :2022)",
        "cost_estimate": "SME (50-250 MA): €15,000-€40,000 for initial certification",
        "synergies": ["Maps to NIS2 Art. 21 measures", "Supports DORA ICT risk management (Art. 5-12)", "Aligns with TISAX (automotive)"],
        "retrieved_at": ts(),
    }

async def handle_dora_ict(args: dict) -> dict:
    """DORA Art. 5-12 ICT risk management check."""
    has_ict_framework = args.get("ict_risk_framework", False)
    has_asset_inventory = args.get("ict_asset_inventory", False)
    has_protection = args.get("protection_prevention", False)
    has_detection = args.get("detection_measures", False)
    has_response = args.get("response_recovery", False)
    has_learning = args.get("learning_evolving", False)
    has_communication = args.get("communication_plans", False)

    articles = [
        {"article": "Art. 5", "title": "ICT risk management framework", "met": has_ict_framework,
         "requirements": ["Board-approved framework", "ICT risk tolerance levels", "Annual review"]},
        {"article": "Art. 7", "title": "ICT systems, protocols and tools", "met": has_asset_inventory,
         "requirements": ["Complete ICT asset inventory", "Dependency mapping", "Legacy system identification"]},
        {"article": "Art. 8", "title": "Identification", "met": has_asset_inventory,
         "requirements": ["Business function to ICT mapping", "Risk assessment", "Threat landscape monitoring"]},
        {"article": "Art. 9", "title": "Protection and prevention", "met": has_protection,
         "requirements": ["Network security", "Access management", "Patch management", "Encryption policies"]},
        {"article": "Art. 10", "title": "Detection", "met": has_detection,
         "requirements": ["Monitoring and logging", "Anomaly detection", "Multiple layers of control"]},
        {"article": "Art. 11", "title": "Response and recovery", "met": has_response,
         "requirements": ["ICT incident response plan", "Backup and recovery procedures", "BCP/DRP tested annually"]},
        {"article": "Art. 12", "title": "Learning and evolving", "met": has_learning,
         "requirements": ["Post-incident reviews", "Threat intelligence sharing", "Training programme updates"]},
        {"article": "Art. 14", "title": "Communication", "met": has_communication,
         "requirements": ["Crisis communication plan", "Staff notification procedures", "Regulator notification process"]},
    ]

    met = [a for a in articles if a["met"]]
    missing = [a for a in articles if not a["met"]]
    score = len(met) / len(articles) * 100

    return {
        "compliance_score": round(score),
        "status": "COMPLIANT" if not missing else "NON-COMPLIANT",
        "articles_met": len(met), "articles_missing": len(missing),
        "detail": articles,
        "deadline": "17 January 2025 (DORA in force)",
        "authority_de": "BaFin (Bundesanstalt für Finanzdienstleistungsaufsicht)",
        "penalties": "Administrative penalties and remedial measures per national transposition",
        "cross_reference": "Maps to ISO 27001 Annex A, NIS2 Art. 21, BSI IT-Grundschutz",
        "legal_basis": "Regulation (EU) 2022/2554 (DORA) Art. 5-15",
        "retrieved_at": ts(),
    }

async def handle_password_policy(args: dict) -> dict:
    """Password policy generator per NIST SP 800-63B."""
    return {
        "nist_sp_800_63b_2024": {
            "minimum_length": 15,
            "maximum_length": 64,
            "complexity_rules": "NOT RECOMMENDED (NIST discourages complexity mandates)",
            "password_expiry": "NOT RECOMMENDED (only on evidence of compromise)",
            "mfa_required": True,
            "breached_password_check": "MANDATORY (check against known breach databases)",
            "password_hints": "PROHIBITED",
            "knowledge_based_auth": "PROHIBITED (security questions)",
        },
        "recommended_policy": {
            "min_length": 15,
            "max_length": 128,
            "composition": "No forced complexity — allow all Unicode including spaces",
            "rotation": "Only on compromise evidence, not time-based",
            "mfa": "Mandatory for all accounts (TOTP, WebAuthn, or hardware key)",
            "lockout": "Max 10 failed attempts, then progressive delay (not permanent lockout)",
            "storage": "bcrypt/scrypt/Argon2id with appropriate cost factor",
            "breached_check": "Check haveibeenpwned.com API or equivalent on creation and login",
            "password_manager": "ENCOURAGE — organization should provide enterprise password manager",
        },
        "bsi_recommendations_de": {
            "note": "BSI no longer recommends forced password rotation (seit 2020)",
            "reference": "BSI IT-Grundschutz ORP.4, BSI Empfehlung 2024",
        },
        "common_mistakes": [
            "Forced 90-day rotation leads to predictable patterns (Password1!, Password2!)",
            "Complexity rules reduce usable password space",
            "SMS-based MFA is vulnerable to SIM swapping — prefer TOTP/WebAuthn",
            "Storing passwords in plaintext or reversible encryption",
        ],
        "retrieved_at": ts(),
    }

async def handle_incident_playbook(args: dict) -> dict:
    """Incident response playbook generator."""
    incident_type = args.get("incident_type", "ransomware")

    playbooks = {
        "ransomware": {
            "severity": "CRITICAL",
            "phases": {
                "1_detection": ["Isolate affected systems from network IMMEDIATELY", "Preserve evidence (RAM dump, disk image)", "Identify ransomware variant (ID Ransomware)", "Check for lateral movement indicators"],
                "2_containment": ["Disable affected accounts", "Block C2 domains/IPs at firewall", "Segment network to prevent spread", "Activate backup systems"],
                "3_eradication": ["Identify initial access vector", "Remove malware artifacts", "Reset all potentially compromised credentials", "Patch exploited vulnerability"],
                "4_recovery": ["Restore from clean backups (verify integrity!)", "Rebuild affected systems from gold images", "Monitor for reinfection indicators", "Gradual network reconnection"],
                "5_lessons_learned": ["Timeline reconstruction", "Root cause analysis", "Update detection rules", "Improve backup procedures"],
            },
            "do_NOT": ["Pay ransom (no guarantee of decryption, funds criminal enterprise)", "Negotiate without law enforcement involvement", "Restore from untested backups"],
        },
        "data_breach": {
            "severity": "HIGH",
            "phases": {
                "1_detection": ["Identify scope (what data, how many records)", "Determine if breach is ongoing", "Preserve logs and evidence"],
                "2_containment": ["Revoke compromised access", "Change affected credentials", "Block unauthorized access paths"],
                "3_notification": ["GDPR: 72h to DPA (Art. 33)", "NIS2: 24h early warning to CSIRT", "Notify affected individuals if high risk (GDPR Art. 34)", "US: Check state breach notification laws"],
                "4_recovery": ["Implement additional access controls", "Enhanced monitoring on affected systems", "Offer identity protection to affected individuals"],
                "5_lessons_learned": ["DLP controls review", "Access review", "Classification policy update"],
            },
        },
        "phishing_compromise": {
            "severity": "HIGH",
            "phases": {
                "1_detection": ["Identify compromised accounts", "Check email forwarding rules (common persistence)", "Review login locations/IPs"],
                "2_containment": ["Reset passwords for compromised accounts", "Revoke active sessions", "Block malicious sender/domain", "Quarantine related emails organization-wide"],
                "3_eradication": ["Remove unauthorized forwarding rules", "Check for OAuth app consents", "Scan for dropped payloads"],
                "4_recovery": ["Re-enable accounts with MFA enforced", "Notify contacts of potential phishing from compromised account", "Update email filtering rules"],
                "5_lessons_learned": ["Phishing simulation results review", "Awareness training update", "Email authentication (DMARC) enforcement"],
            },
        },
    }

    playbook = playbooks.get(incident_type, playbooks["ransomware"])

    return {
        "incident_type": incident_type,
        "playbook": playbook,
        "general_contacts": {
            "DE_BSI": "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Cyber-Sicherheit/Themen/Lage/Meldungen.html",
            "DE_BKA": "Zentrale Ansprechstelle Cybercrime (ZAC) der Landeskriminalämter",
            "EU_ENISA": "https://www.enisa.europa.eu/topics/incident-reporting",
            "insurance": "Cyber-Versicherung sofort informieren (Fristwahrung!)",
        },
        "legal_obligations": [
            "GDPR Art. 33: Notification to DPA within 72 hours",
            "GDPR Art. 34: Notification to affected individuals (high risk)",
            "NIS2 Art. 23: 24h early warning, 72h notification, 1 month final report",
            "DORA Art. 19: ICT-related incident reporting to competent authority",
        ],
        "retrieved_at": ts(),
    }

async def handle_risk_matrix(args: dict) -> dict:
    """Risk assessment matrix."""
    risks = args.get("risks", [])
    if isinstance(risks, str):
        try: risks = json.loads(risks)
        except: return {"error": "Provide 'risks' as JSON array [{name, likelihood(1-5), impact(1-5)}]"}

    if not risks:
        return {
            "template": {
                "likelihood_scale": {"1": "Rare", "2": "Unlikely", "3": "Possible", "4": "Likely", "5": "Almost Certain"},
                "impact_scale": {"1": "Negligible", "2": "Minor", "3": "Moderate", "4": "Major", "5": "Catastrophic"},
                "risk_score": "Likelihood × Impact",
                "risk_levels": {"1-4": "LOW (accept)", "5-9": "MEDIUM (mitigate)", "10-15": "HIGH (priority action)", "16-25": "CRITICAL (immediate action)"},
            },
            "note": "Provide 'risks' array [{name, likelihood, impact}] for assessment",
            "retrieved_at": ts(),
        }

    assessed = []
    for r in risks:
        l = int(r.get("likelihood", 3))
        i = int(r.get("impact", 3))
        score = l * i
        level = "LOW" if score <= 4 else "MEDIUM" if score <= 9 else "HIGH" if score <= 15 else "CRITICAL"
        assessed.append({"risk": r.get("name", ""), "likelihood": l, "impact": i,
                        "score": score, "level": level})

    assessed.sort(key=lambda x: x["score"], reverse=True)

    return {
        "risks_assessed": len(assessed),
        "risk_register": assessed,
        "summary": {
            "critical": len([r for r in assessed if r["level"]=="CRITICAL"]),
            "high": len([r for r in assessed if r["level"]=="HIGH"]),
            "medium": len([r for r in assessed if r["level"]=="MEDIUM"]),
            "low": len([r for r in assessed if r["level"]=="LOW"]),
        },
        "methodology": "ISO 31000 / ISO 27005 qualitative risk assessment",
        "retrieved_at": ts(),
    }

async def handle_security_metrics(args: dict) -> dict:
    """Security KPI/metrics template."""
    return {
        "recommended_kpis": {
            "detection": [
                {"kpi": "MTTD (Mean Time to Detect)", "target": "<24 hours", "measurement": "Average time from compromise to detection"},
                {"kpi": "Detection coverage", "target": ">90%", "measurement": "% of systems with EDR/monitoring"},
            ],
            "response": [
                {"kpi": "MTTR (Mean Time to Respond)", "target": "<4 hours (critical)", "measurement": "Time from detection to containment"},
                {"kpi": "MTTC (Mean Time to Contain)", "target": "<24 hours", "measurement": "Time from detection to full containment"},
            ],
            "vulnerability": [
                {"kpi": "Patch compliance rate", "target": ">95%", "measurement": "% of systems patched within SLA"},
                {"kpi": "Critical vuln remediation time", "target": "<7 days", "measurement": "Days to patch CVSS 9.0+ vulnerabilities"},
                {"kpi": "Vulnerability scan coverage", "target": "100%", "measurement": "% of assets regularly scanned"},
            ],
            "awareness": [
                {"kpi": "Phishing click rate", "target": "<5%", "measurement": "% of employees clicking simulated phishing"},
                {"kpi": "Security training completion", "target": ">95%", "measurement": "% of staff completed annual training"},
            ],
            "compliance": [
                {"kpi": "Audit finding closure rate", "target": ">90% within SLA", "measurement": "% of findings remediated on time"},
                {"kpi": "Policy review compliance", "target": "100%", "measurement": "% of policies reviewed annually"},
            ],
        },
        "board_reporting": "Present top 5-7 KPIs quarterly. Focus on trend (improving/worsening), not just current values.",
        "frameworks": "NIST CSF 2.0 measurement, CIS Controls metrics, ISO 27004",
        "retrieved_at": ts(),
    }


def main():
    server = WhitelabelMCPServer(product_name=PRODUCT_NAME, product_slug="cybershield",
                                 version=VERSION, port_mcp=PORT_MCP, port_health=PORT_HEALTH)

    server.register_tool("threat_landscape", "Current cyber threat landscape overview per ENISA categories. Top 8 threats with sector relevance and mitigations.",
        {"sector":{"type":"string","description":"energy|finance|healthcare|manufacturing|public_admin|general"}}, handle_threat_landscape, credits=1)
    server.register_tool("cve_risk_score", "CVE risk prioritization combining CVSS, EPSS, KEV catalog, exploit availability. Returns weighted priority score with patching SLA.",
        {"cve_id":{"type":"string"},"cvss_score":{"type":"number"},"epss_score":{"type":"number","description":"0-1 EPSS probability"},"in_kev_catalog":{"type":"boolean"},"public_exploit":{"type":"boolean"},"internet_facing":{"type":"boolean"},"affected_systems":{"type":"integer"}}, handle_cve_risk, credits=2)
    server.register_tool("attack_surface_check", "Attack surface assessment checklist. Web apps, remote access, cloud, IoT, email. Prioritized security checks.",
        {"web_applications":{"type":"boolean"},"remote_access_vpn":{"type":"boolean"},"cloud_services":{"type":"boolean"},"iot_devices":{"type":"boolean"},"employee_count":{"type":"integer"}}, handle_attack_surface, credits=2)
    server.register_tool("phishing_indicators", "Analyze email/URL for phishing indicators. Scores sender, urgency, attachments, URL patterns. Returns verdict and recommended actions.",
        {"sender_email":{"type":"string"},"subject":{"type":"string"},"suspicious_url":{"type":"string"},"creates_urgency":{"type":"boolean"},"has_unexpected_attachment":{"type":"boolean"},"asks_for_credentials":{"type":"boolean"}}, handle_phishing, credits=1)
    server.register_tool("nis2_compliance", "NIS2 Directive (EU 2022/2555) compliance assessment. All 10 Art. 21 measures, entity classification, penalties, incident reporting.",
        {"sector":{"type":"string"},"employee_count":{"type":"integer"},"annual_turnover_meur":{"type":"number"},"risk_management":{"type":"boolean"},"incident_handling":{"type":"boolean"},"business_continuity":{"type":"boolean"},"supply_chain_security":{"type":"boolean"},"vulnerability_management":{"type":"boolean"},"cyber_hygiene_training":{"type":"boolean"},"cryptography_policy":{"type":"boolean"},"access_control":{"type":"boolean"},"mfa_deployed":{"type":"boolean"},"incident_reporting_process":{"type":"boolean"}}, handle_nis2, credits=3)
    server.register_tool("nis2_incident_report", "NIS2 incident notification template. 24h early warning, 72h notification, 1-month final report templates.",
        {"incident_type":{"type":"string"},"severity":{"type":"string"},"affected_services":{"type":"string"},"affected_users_estimate":{"type":"integer"},"cross_border_impact":{"type":"boolean"}}, handle_nis2_incident, credits=2)
    server.register_tool("iso27001_gap", "ISO 27001:2022 Annex A gap analysis. All 93 controls across 4 themes, new 2022 controls highlighted, certification process.",
        {"controls":{"type":"object","description":"Optional: status of specific controls"}}, handle_iso27001, credits=2)
    server.register_tool("dora_ict_risk", "DORA Art. 5-12 ICT risk management compliance check. 8 articles assessed with specific requirements per article.",
        {"ict_risk_framework":{"type":"boolean"},"ict_asset_inventory":{"type":"boolean"},"protection_prevention":{"type":"boolean"},"detection_measures":{"type":"boolean"},"response_recovery":{"type":"boolean"},"learning_evolving":{"type":"boolean"},"communication_plans":{"type":"boolean"}}, handle_dora_ict, credits=2)
    server.register_tool("password_policy", "Generate password policy per NIST SP 800-63B (2024) and BSI recommendations. Modern best practices — no forced rotation.",
        {}, handle_password_policy, credits=1)
    server.register_tool("incident_playbook", "Incident response playbook for ransomware, data breach, phishing compromise. Phase-by-phase actions with legal obligations.",
        {"incident_type":{"type":"string","description":"ransomware | data_breach | phishing_compromise"}}, handle_incident_playbook, credits=2)
    server.register_tool("risk_matrix", "Risk assessment matrix (likelihood × impact). ISO 31000/27005 methodology. Provide risks for assessment or get template.",
        {"risks":{"type":"string","description":"JSON array [{name, likelihood(1-5), impact(1-5)}]"}}, handle_risk_matrix, credits=1)
    server.register_tool("security_metrics", "Security KPI/metrics dashboard template. MTTD, MTTR, patch compliance, phishing rate. Board-ready reporting guidance.",
        {}, handle_security_metrics, credits=1)

    logger.info(f"🚀 {PRODUCT_NAME} v{VERSION} starting on port {PORT_MCP}")
    server.run()

if __name__ == "__main__":
    main()
