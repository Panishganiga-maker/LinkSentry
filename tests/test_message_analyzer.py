
from core.message_analyzer import analyze_message


def test_empty_message():
    result = analyze_message("")
    assert result["score"] == 0


def test_urgent_message():
    result = analyze_message(
        "URGENT! Act now to avoid account suspension."
    )
    assert result["score"] > 0


def test_otp_request():
    result = analyze_message(
        "Share your OTP to verify your bank details."
    )
    assert result["score"] > 0
