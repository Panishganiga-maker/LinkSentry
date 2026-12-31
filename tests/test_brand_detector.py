
from core.brand_detector import analyze_brand


def test_legitimate_brand_domain():
    result = analyze_brand("https://paypal.com")

    assert result["valid"] is True
    assert result["brand"] == "PayPal"
    assert result["score"] == 0


def test_legitimate_brand_subdomain():
    result = analyze_brand("https://www.paypal.com")

    assert result["valid"] is True
    assert result["brand"] == "PayPal"
    assert result["score"] == 0


def test_suspicious_brand_domain():
    result = analyze_brand("https://paypal-example.com")

    assert result["valid"] is True
    assert result["score"] > 0
    assert result["brand"] == "PayPal"


def test_misleading_subdomain():
    result = analyze_brand(
        "https://paypal.com.fake-site.example"
    )

    assert result["valid"] is True
    assert result["score"] > 0


def test_typo_domain():
    result = analyze_brand("https://paypa1.com")

    assert result["valid"] is True
    assert result["score"] > 0
    assert result["brand"] == "PayPal"


def test_empty_url():
    result = analyze_brand("")

    assert result["valid"] is False
