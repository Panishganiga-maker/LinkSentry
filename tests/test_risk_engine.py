
from core.risk_engine import calculate_risk


import pytest
from core import risk_engine


@pytest.fixture(autouse=True)
def mock_external_services(monkeypatch):
    """Keep risk-engine tests independent of live network services."""

    monkeypatch.setattr(
        risk_engine,
        "analyze_domain",
        lambda url: {
            "valid": True,
            "domain": "test.example",
            "reachable": True,
            "dns_resolved": True,
            "https_supported": True,
            "certificate_valid": True,
            "findings": ["Mock domain analysis."]
        }
    )

    monkeypatch.setattr(
        risk_engine,
        "check_threat_intelligence",
        lambda url: {
            "valid": True,
            "checked": True,
            "is_phishing": False,
            "is_suspicious": False,
            "sources_checked": ["Test feed"],
            "sources_unavailable": [],
            "matches": [],
            "findings": ["Mock threat-feed result."],
            "feed_status": {"Test feed": "Mocked"}
        }
    )


def test_valid_url_report():
    result = calculate_risk("https://example.com")

    assert result["valid"] is True
    assert 0 <= result["score"] <= 100
    assert result["level"] == "Low Risk"


def test_suspicious_url_report():
    result = calculate_risk(
        "http://192.168.1.10/login",
        "URGENT! Share your OTP immediately."
    )

    assert result["valid"] is True
    assert result["score"] > 0
    assert len(result["findings"]) > 0


def test_invalid_url_report():
    result = calculate_risk("")

    assert result["valid"] is False


def test_v7_phishing_detection_raises_overall_risk(monkeypatch):
    from core import risk_engine

    monkeypatch.setattr(
        risk_engine,
        "analyze_url_ml",
        lambda url: {
            "available": True,
            "score": 0.98,
            "threshold": 0.74,
            "is_phishing_like": True,
            "prediction": "PHISHING-LIKE",
            "findings": ["V7 phishing-like test warning."],
            "error": None,
        },
    )

    monkeypatch.setattr(
        risk_engine,
        "analyze_domain",
        lambda url: {"findings": []},
    )

    monkeypatch.setattr(
        risk_engine,
        "check_threat_intelligence",
        lambda url: {
            "is_phishing": False,
            "findings": [],
        },
    )

    result = risk_engine.calculate_risk("https://example.com")

    assert result["score"] >= 60
    assert result["level"] == "High Risk"
    assert any(
        "V7 detected phishing-like URL patterns" in finding
        for finding in result["findings"]
    )


def test_combined_suspicious_hostname_raises_risk(monkeypatch):
    from core import risk_engine

    monkeypatch.setattr(
        risk_engine,
        "analyze_domain",
        lambda url: {
            "dns_resolved": False,
            "findings": ["Domain could not be resolved through DNS."]
        },
    )

    monkeypatch.setattr(
        risk_engine,
        "check_threat_intelligence",
        lambda url: {
            "is_phishing": False,
            "findings": []
        },
    )

    monkeypatch.setattr(
        risk_engine,
        "analyze_url_ml",
        lambda url: {
            "available": True,
            "score": 0.35,
            "threshold": 0.74,
            "is_phishing_like": False,
            "prediction": "BELOW MODEL THRESHOLD",
            "findings": [],
            "error": None
        },
    )

    url = "https://signin.eby.de.zukruygxctzmmqi.civpro.co.za"

    result = risk_engine.calculate_risk(url)

    assert result["valid"] is True
    assert result["score"] >= 40
    assert result["level"] in ("Moderate Risk", "High Risk", "Very High Risk")
    assert any(
        "Combined hostname warning" in finding
        for finding in result["findings"]
    )
