
import re


def analyze_message(message):
    """
    Analyze message text for common scam-related language.
    """

    findings = []
    score = 0

    if not message or not message.strip():
        return {
            "score": 0,
            "findings": ["No message provided."],
            "valid": True
        }

    text = message.lower()

    patterns = {
        "Urgency": [
            r"\bimmediately\b",
            r"\burgent\b",
            r"\bact now\b",
            r"\bwithin 24 hours\b",
            r"\bfinal warning\b"
        ],
        "Prize or reward claims": [
            r"\byou have won\b",
            r"\bcongratulations\b",
            r"\bclaim your prize\b",
            r"\bfree reward\b"
        ],
        "Account threats": [
            r"\baccount suspended\b",
            r"\baccount blocked\b",
            r"\baccount will be closed\b",
            r"\bsecurity alert\b"
        ],
        "Sensitive information requests": [
            r"\bshare your otp\b",
            r"\benter your otp\b",
            r"\bshare your password\b",
            r"\bprovide your password\b",
            r"\bverify your bank details\b",
            r"\benter your pin\b"
        ]
    }

    points = {
        "Urgency": 10,
        "Prize or reward claims": 15,
        "Account threats": 15,
        "Sensitive information requests": 25
    }

    for category, expressions in patterns.items():

        matched = []

        for pattern in expressions:
            if re.search(pattern, text):
                matched.append(pattern.replace(r"\b", "").replace("\\", ""))

        if matched:
            score += points[category]
            findings.append(
                f"{category} detected. Matching patterns: {', '.join(matched)}"
            )

    score = min(score, 100)

    if not findings:
        findings.append(
            "No common scam-related language detected."
        )

    return {
        "score": score,
        "findings": findings,
        "valid": True
    }
