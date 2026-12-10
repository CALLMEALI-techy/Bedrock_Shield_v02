import hashlib
import json
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Any

TOXIC_APK_COMBOS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.SYSTEM_ALERT_WINDOW"
}

OFFICIAL_GOV_DOMAINS = (".gov.in", ".nic.in")

def evaluate_evidence_gate(investigation_data: Dict[str, Any]) -> Dict[str, Any]:
    proven_artifacts: List[Dict[str, str]] = []
    severity = "INFO"

    # 1. Static APK Proof Checks
    apk_data = investigation_data.get("apk_analysis", {})
    if apk_data:
        perms = set(apk_data.get("permissions", []))
        matched_toxic = perms.intersection(TOXIC_APK_COMBOS)

        if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms and (
            "android.permission.READ_SMS" in perms or "android.permission.RECEIVE_SMS" in perms
        ):
            proven_artifacts.append({
                "type": "DETERMINISTIC_APK_TROJAN_SIGNATURE",
                "proof": f"Manifest combines Accessibility hijack with SMS interception: {sorted(list(matched_toxic))}"
            })
            severity = "CRITICAL"

        hardcoded_ips = apk_data.get("hardcoded_c2_ips", [])
        if hardcoded_ips:
            proven_artifacts.append({
                "type": "UNENCRYPTED_C2_ENDPOINT",
                "proof": f"Extracted raw IP endpoints in DEX bytecode: {hardcoded_ips}"
            })
            severity = "CRITICAL"

    # 2. URL & Phishing Sandbox Proof Checks
    url_data = investigation_data.get("url_analysis", {})
    if url_data:
        claimed_brand = url_data.get("claimed_entity", "").lower()
        final_domain = url_data.get("final_domain", "").lower()
        redirect_hops = url_data.get("redirect_chain", [])

        if any(k in claimed_brand for k in ["gst", "income tax", "parivahan", "rbi", "police", "cyber", "epfo", "sbi"]):
            if final_domain and not final_domain.endswith(OFFICIAL_GOV_DOMAINS):
                proven_artifacts.append({
                    "type": "SOVEREIGN_DOMAIN_IMPERSONATION_PROOF",
                    "proof": f"Impersonates '{claimed_brand}' but resolves to unverified domain '{final_domain}'"
                })
                severity = "CRITICAL"

        if url_data.get("triggers_auto_download") and str(url_data.get("downloaded_file", "")).endswith(".apk"):
            proven_artifacts.append({
                "type": "DRIVE_BY_APK_DROPPER",
                "proof": f"Redirect chain {redirect_hops} forces silent APK payload drop: {url_data.get('downloaded_file')}"
            })
            severity = "CRITICAL"

        if url_data.get("requests_sensitive_inputs") and not url_data.get("is_https", True):
            proven_artifacts.append({
                "type": "INSECURE_CREDENTIAL_HARVESTER",
                "proof": f"Page requests OTP/PIN/Password over unencrypted HTTP on '{final_domain}'"
            })
            severity = "CRITICAL"

    # 3. UPI Payment Link & QR Proof Checks
    upi_data = investigation_data.get("upi_analysis", {})
    if upi_data:
        upi_uri = upi_data.get("upi_uri", "")
        claimed = upi_data.get("claimed_purpose", "").lower()
        parsed = urlparse(upi_uri)
        params = parse_qs(parsed.query)
        pa = params.get("pa", [""])[0].lower()
        am = params.get("am", ["0"])[0]
        mode = params.get("mode", [""])[0]

        if not upi_uri.lower().startswith("upi://pay"):
            proven_artifacts.append({
                "type": "MALFORMED_UPI_PROTOCOL_SPOOF",
                "proof": f"Link '{upi_uri}' does not use authentic NPCI 'upi://pay' scheme."
            })
            severity = "CRITICAL"

        if mode == "02" or "refund" in claimed or "cashback" in claimed or "prize" in claimed:
            if pa:
                proven_artifacts.append({
                    "type": "UPI_COLLECT_DEBIT_TRAP",
                    "proof": f"UPI URI triggers an outgoing debit of Rs.{am} to VPA '{pa}' disguised as '{claimed}'."
                })
                severity = "CRITICAL"

        if any(g in claimed for g in ["gst", "gov", "tax", "electricity", "bescom", "hescom"]) and not pa.endswith((".gov@sbi", ".nic@sbi", "gov.in")):
            proven_artifacts.append({
                "type": "UNVERIFIED_GOV_VPA_HANDLE",
                "proof": f"VPA '{pa}' is a private consumer handle impersonating '{claimed}'."
            })
            severity = "CRITICAL"

    # 4. Fake PDF Invoice & Bank Tampering Proof Checks
    pdf_data = investigation_data.get("pdf_analysis", {})
    if pdf_data:
        hidden_urls = pdf_data.get("embedded_urls", [])
        if hidden_urls:
            suspicious_links = [u for u in hidden_urls if not any(ok in u for ok in [".gov.in", ".nic.in"])]
            if suspicious_links:
                proven_artifacts.append({
                    "type": "EMBEDDED_PDF_PHISHING_URI",
                    "proof": f"Invoice PDF contains hidden clickable redirect links: {suspicious_links[:3]}"
                })
                severity = "CRITICAL"

        if pdf_data.get("has_javascript"):
            proven_artifacts.append({
                "type": "MALICIOUS_PDF_JAVASCRIPT_ACTION",
                "proof": "PDF document contains embedded /JavaScript or /OpenAction auto-execution triggers."
            })
            severity = "CRITICAL"

        if pdf_data.get("metadata_tampered"):
            proven_artifacts.append({
                "type": "INVOICE_BANK_ACCOUNT_TAMPERING_PROOF",
                "proof": f"PDF modification timestamp differs from creation ({pdf_data.get('tamper_detail')}) alongside bank/IFSC fields."
            })
            severity = "CRITICAL"

    # 5. Canary Honeypot Trap Trigger Proof
    canary_data = investigation_data.get("canary_trigger", {})
    if canary_data:
        proven_artifacts.append({
            "type": "CANARY_HONEYPOT_INTRUSION_PROOF",
            "proof": f"Decoy file '{canary_data.get('trap_name')}' was opened by unauthorized IP {canary_data.get('attacker_ip')} ({canary_data.get('user_agent')})"
        })
        severity = "CRITICAL"

    # 6. Deterministic Gate Decision
    ai_hypothesis = investigation_data.get("llm_hypothesis", "No summary provided.")
    gate_passed = len(proven_artifacts) > 0

    if not gate_passed:
        severity = "UNVERIFIED_SUSPICION"

    if gate_passed:
        translations = {
            "en": "CRITICAL ALERT: Intrusion or scam proof verified! Do NOT install, pay, or share screen. Blocked by Bedrock Shield.",
            "kn": "ಎಚ್ಚರಿಕೆ! ನಿಮ್ಮ ಕಂಪ್ಯೂಟರ್ ಅಥವಾ ಫೋನ್‌ನಲ್ಲಿ ಅಪಾಯಕಾರಿ ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ. ತಕ್ಷಣ ಎಚ್ಚರವಹಿಸಿ!",
            "hi": "चेतावनी! प्रमाणित साइबर खतरा या घुसपैठ पकड़ी गई है। तुरंत सावधान हो जाएं!"
        }
    else:
        translations = {
            "en": "SAFE / UNVERIFIED: No malicious exploit signature was found. False alarm suppressed.",
            "kn": "ಸುರಕ್ಷಿತ: ಇದರಲ್ಲಿ ಯಾವುದೇ ಅಪಾಯಕಾರಿ ವೈರಸ್ ಸಾಕ್ಷ್ಯ ಕಂಡುಬಂದಿಲ್ಲ.",
            "hi": "सुरक्षित: इस फ़ाइल या लिंक में कोई खतरनाक सबूत नहीं मिला है।"
        }

    evidence_payload = {
        "system": "Bedrock Shield v2.1 (Canary Enabled)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "gate_passed": gate_passed,
        "enforced_severity": severity,
        "proven_artifacts": proven_artifacts,
        "ai_reasoning_summary": ai_hypothesis,
        "voice_alerts": translations
    }
    raw_bytes = json.dumps(evidence_payload, sort_keys=True).encode("utf-8")
    evidence_payload["sha256_integrity_hash"] = hashlib.sha256(raw_bytes).hexdigest()

    return evidence_payload
