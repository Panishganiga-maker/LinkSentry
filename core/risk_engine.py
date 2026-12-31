
from core.url_scanner import scan_url
from core.message_analyzer import analyze_message
from core.brand_detector import analyze_brand
from core.consistency_checker import check_message_url_consistency
from core.domain_intelligence import analyze_domain
from core.threat_intelligence import check_threat_intelligence
from core.ml_detector import analyze_url_ml
from urllib.parse import urlsplit
import math



def _has_random_looking_label(hostname):
    """Detect unusually long, high-entropy alphabetic hostname labels."""

    for label in hostname.lower().split("."):
        if len(label) < 14 or not label.isalpha():
            continue

        entropy = 0.0

        for char in set(label):
            probability = label.count(char) / len(label)
            entropy -= probability * math.log2(probability)

        if entropy >= 3.0:
            return True

    return False


def calculate_risk(url, message=""):
    """
    Combine all LinkSentry detection systems
    into one explainable risk report.
    """

    # 1. Run existing analysis modules
    url_result = scan_url(url)
    message_result = analyze_message(message)
    brand_result = analyze_brand(url)

    consistency_result = check_message_url_consistency(
        message,
        url
    )

    # 2. Validate input
    if (
        not url_result["valid"]
        or not brand_result["valid"]
        or not consistency_result["valid"]
    ):

        return {
            "valid": False,
            "score": 0,
            "level": "Invalid Input",
            "findings": ["Please provide a valid URL."],
            "url_result": url_result,
            "message_result": message_result,
            "brand_result": brand_result,
            "consistency_result": consistency_result
        }

    # 3. Domain intelligence
    domain_result = analyze_domain(url)

    # 4. Live threat intelligence
    threat_result = check_threat_intelligence(url)

    # 5. V7 machine-learning analysis
    ml_result = analyze_url_ml(url)

    # 6. Calculate weighted risk score
    url_score = url_result["score"]
    message_score = message_result["score"]
    brand_score = brand_result["score"]
    consistency_score = consistency_result["score"]

    final_score = (
        url_score * 0.40
        + message_score * 0.25
        + brand_score * 0.20
        + consistency_score * 0.15
    )

    final_score = round(final_score)

    # 6. Combined brand impersonation rule
    if (
        consistency_result["mismatch"]
        and brand_score >= 30
    ):

        final_score = max(final_score, 60)

        combined_warning = (
            "Strong combined warning: the message claims a supported "
            "brand identity, but the linked domain also shows "
            "brand impersonation patterns."
        )

    else:

        combined_warning = None

    # 7. Confirmed phishing detection
    if threat_result["is_phishing"]:

        final_score = max(final_score, 90)

    # 8. Raise overall risk when V7 flags phishing-like patterns.
    ml_risk_adjustment = (
        ml_result.get("available", False)
        and ml_result.get("is_phishing_like", False)
    )

    if ml_risk_adjustment:
        final_score = max(final_score, 60)

    # Combined hostname warning: require all three signals.
    hostname = urlsplit(url_result["url"]).hostname or ""
    hostname_labels = [part for part in hostname.split(".") if part]

    hostname_risk_adjustment = (
        len(hostname_labels) >= 6
        and _has_random_looking_label(hostname)
        and not domain_result.get("dns_resolved", False)
    )

    if hostname_risk_adjustment:
        final_score = max(final_score, 40)

    final_score = min(final_score, 100)

    # 8. Determine risk category
    if final_score < 25:

        level = "Low Risk"
        recommendation = (
            "No major warning signs found. "
            "Still verify the sender before trusting the link."
        )

    elif final_score < 50:

        level = "Moderate Risk"
        recommendation = (
            "Be cautious. Verify the link before proceeding."
        )

    elif final_score < 75:

        level = "High Risk"
        recommendation = (
            "Avoid opening this link until you verify it independently."
        )

    else:

        level = "Very High Risk"
        recommendation = (
            "Do not open or share sensitive information through this link."
        )

    # 9. Combine findings
    findings = []

    findings.extend(url_result["findings"])
    findings.extend(message_result["findings"])
    findings.extend(brand_result["findings"])
    findings.extend(consistency_result["findings"])
    findings.extend(domain_result["findings"])
    findings.extend(threat_result["findings"])

    if ml_result["available"]:
        findings.extend(ml_result["findings"])
    else:
        findings.append(
            "V7 machine-learning analysis was unavailable."
        )

    if ml_risk_adjustment:
        findings.append(
            "Overall risk raised to at least High Risk because "
            "V7 detected phishing-like URL patterns. This is a "
            "model warning, not confirmed proof of phishing."
        )

    if hostname_risk_adjustment:
        findings.append(
            "Combined hostname warning: multiple subdomains, a "
            "long high-entropy hostname label, and DNS resolution "
            "failure were detected. Overall risk raised to at "
            "least Moderate Risk. This is a caution signal, not "
            "proof of phishing."
        )

    if combined_warning:
        findings.append(combined_warning)

    return {
        "valid": True,
        "url": url_result["url"],
        "score": final_score,
        "level": level,
        "recommendation": recommendation,
        "findings": findings,

        "url_result": url_result,
        "message_result": message_result,
        "brand_result": brand_result,
        "consistency_result": consistency_result,

        "domain_result": domain_result,
        "threat_result": threat_result,
        "ml_result": ml_result
    }
