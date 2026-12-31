
import streamlit as st
from urllib.parse import urlparse

from core.risk_engine import calculate_risk
from utils.qr_scanner import scan_qr_code
from utils.database import (
    initialize_database,
    save_scan,
    get_history,
    get_statistics,
    delete_scan,
    clear_history
)


# ---------------- PAGE CONFIGURATION ----------------

st.set_page_config(
    page_title="LinkSentry | Smart Link Protection",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()


# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>
    .stApp {
        background-color: #0b1120;
        color: #f1f5f9;
    }

    .main-title {
        font-size: 38px;
        font-weight: 800;
        color: #60a5fa;
        margin-bottom: 5px;
    }

    .subtitle {
        color: #94a3b8;
        font-size: 16px;
        margin-bottom: 25px;
    }

    .report-card {
        background: #172337;
        padding: 20px;
        border-radius: 12px;
        border: 1px solid #26364d;
        margin-bottom: 15px;
    }

    .risk-score {
        font-size: 42px;
        font-weight: 800;
    }

    .stButton button {
        background-color: #2563eb;
        color: white;
        border-radius: 8px;
        border: none;
        font-weight: 600;
        width: 100%;
    }

    .stButton button:hover {
        background-color: #1d4ed8;
        color: white;
    }
</style>
""", unsafe_allow_html=True)


# ---------------- HELPER FUNCTIONS ----------------

def is_url(value):
    """Check whether extracted content looks like a web URL."""

    value = value.strip()

    if not value or any(char.isspace() for char in value):
        return False

    if "://" not in value:
        value = "https://" + value

    parsed = urlparse(value)

    return (
        parsed.scheme in ("http", "https")
        and bool(parsed.hostname)
        and "." in parsed.hostname
    )




def display_report(result):

    if not result["valid"]:
        st.error("Invalid URL. Please enter a valid web address.")
        return

    score = result["score"]
    level = result["level"]

    if level == "Low Risk":
        color = "#22c55e"
    elif level == "Moderate Risk":
        color = "#eab308"
    elif level == "High Risk":
        color = "#f97316"
    else:
        color = "#ef4444"

    st.markdown(f"""
    <div class="report-card">
        <div style="color:#94a3b8;">OVERALL RISK SCORE</div>
        <div class="risk-score" style="color:{color};">
            {score}/100
        </div>
        <h3 style="color:{color};">{level}</h3>
        <p style="color:#cbd5e1;">
            {result["recommendation"]}
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.progress(score / 100)

    # V7 machine-learning analysis
    st.subheader("V7 Machine Learning Analysis")

    ml = result.get("ml_result", {})

    if ml.get("available"):
        col1, col2, col3 = st.columns(3)

        col1.metric(
            "V7 Phishing-like Score",
            f'{ml["score"] * 100:.2f}%'
        )

        col2.metric(
            "V7 Threshold",
            f'{ml["threshold"] * 100:.2f}%'
        )

        col3.metric(
            "V7 Prediction",
            ml["prediction"]
        )

        if ml["is_phishing_like"]:
            st.warning(
                "V7 identified suspicious patterns associated "
                "with phishing URLs."
            )
        else:
            st.info(
                "V7 score is below its phishing threshold. "
                "This does not prove that the URL is safe."
            )

    else:
        st.warning(
            "V7 machine-learning analysis is unavailable. "
            "The other security checks are still displayed."
        )


    st.subheader("🔍 Explainable Risk Report")

    for finding in result["findings"]:
        st.warning(finding)

    # Individual analysis scores
    with st.expander("View individual analysis scores"):

        col1, col2 = st.columns(2)

        col1.metric(
            "URL Risk",
            f'{result["url_result"]["score"]}/100'
        )

        col2.metric(
            "Message Risk",
            f'{result["message_result"]["score"]}/100'
        )

        col3, col4 = st.columns(2)

        col3.metric(
            "Brand Risk",
            f'{result["brand_result"]["score"]}/100'
        )

        col4.metric(
            "Message–URL Consistency",
            f'{result["consistency_result"]["score"]}/100'
        )

    # Message–URL consistency details
    consistency = result["consistency_result"]

    st.subheader("🔗 Message–URL Consistency Analysis")

    if consistency["mismatch"]:

        st.error(
            "Brand mismatch detected! "
            "The message and website identity do not match."
        )

    elif consistency["detected_brands"]:

        st.success(
            "No brand mismatch detected for the supported brands."
        )

    else:

        st.info(
            "No supported brand was mentioned in the message. "
            "Consistency checking was not applicable."
        )

    if consistency["detected_brands"]:

        st.write(
            "**Brands detected in message:**",
            ", ".join(consistency["detected_brands"])
        )

    st.write(
        "**Consistency risk score:**",
        f'{consistency["score"]}/100'
    )

    for finding in consistency["findings"]:
        st.write(f"- {finding}")

    # Domain intelligence
    domain = result["domain_result"]

    st.subheader("🌐 Domain Intelligence")

    col1, col2 = st.columns(2)

    col1.metric(
        "DNS Resolution",
        "Successful" if domain["dns_resolved"] else "Failed"
    )

    col2.metric(
        "HTTPS Support",
        "Available" if domain["https_supported"] else "Not Verified"
    )

    col3, col4 = st.columns(2)

    col3.metric(
        "SSL Certificate",
        "Valid" if domain["certificate_valid"] else "Not Verified"
    )

    col4.metric(
        "HTTPS Connection",
        "Successful" if domain["reachable"] else "Not Verified"
    )

    with st.expander("View domain intelligence details"):

        st.write("**Domain:**", domain["domain"])

        for finding in domain["findings"]:
            st.write(f"- {finding}")

    # Live threat intelligence
    threat = result.get("threat_result", {})

    st.subheader("🛡️ Live Threat Intelligence")

    checked = threat.get("sources_checked", [])
    unavailable = threat.get("sources_unavailable", [])
    feed_status = threat.get("feed_status", {})

    st.write(
        "**Sources checked:**",
        ", ".join(checked) if checked else "None"
    )

    with st.expander("View individual threat-feed status"):
        for source_name, status in feed_status.items():
            st.write(f"**{source_name}:** {status}")

    if threat.get("is_phishing"):

        st.error(
            "Known phishing URL detected in the OpenPhish feed!"
        )

    elif threat.get("is_suspicious"):

        st.warning(
            "A threat indicator matched in another configured "
            "threat feed. Treat this URL with caution."
        )

    elif checked:

        st.success(
            "No exact threat indicator match was found in the "
            "available feeds. This does not guarantee safety."
        )

    else:

        st.warning(
            "No threat intelligence source was available. "
            "This URL could not be checked against the feeds."
        )

    for finding in threat.get("findings", []):
        st.write(f"- {finding}")

    st.caption(
        "Important: A successful DNS or HTTPS check does not prove "
        "that a website is genuine. Likewise, no threat-feed match "
        "does not guarantee that a website is safe. Risk scores are "
        "heuristic estimates, not absolute security guarantees."
    )

# ---------------- HEADER ----------------

st.markdown(
    '<div class="main-title">🛡️ LinkSentry</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'Smart Link & Scam Context Analyzer | '
    'Detect suspicious links before you trust them.'
    '</div>',
    unsafe_allow_html=True
)


# ---------------- MAIN TABS ----------------

tab1, tab2, tab3 = st.tabs([
    "🔗 Link Scanner",
    "📷 QR Scanner",
    "📊 History & Statistics"
])


# ==================================================
# TAB 1: LINK SCANNER
# ==================================================

with tab1:

    st.header("Smart URL Scanner")

    st.write(
        "Enter a website address and optionally paste the "
        "message in which you received the link."
    )

    url = st.text_input(
        "Website URL",
        placeholder="https://example.com"
    )

    message = st.text_area(
        "Message Context (Optional)",
        placeholder="Paste the SMS, email or message containing the link..."
    )




if st.button("🔍 Analyze Link", key="analyze_link"):

    # Remove previous result before starting a new analysis
    st.session_state.pop("last_result", None)

    if not url.strip():
        st.error("Please enter a URL.")

    elif not is_url(url):
        st.error("Please enter a valid HTTP or HTTPS web address.")

    else:
        result = calculate_risk(url, message)

        if result["valid"]:
            save_scan(result, message)
            st.session_state["last_result"] = result
            st.success("Analysis completed successfully!")

        else:
            st.error("Unable to analyze this URL.")


    if "last_result" in st.session_state:
        display_report(st.session_state["last_result"])


# ==================================================
# TAB 2: QR SCANNER
# ==================================================

with tab2:

    st.header("QR Code Scanner")

    st.write(
        "Upload an image containing a QR code to extract its content."
    )

    uploaded_file = st.file_uploader(
        "Upload QR Code Image",
        type=["png", "jpg", "jpeg"]
    )

    if uploaded_file is not None:

        st.image(
            uploaded_file,
            caption="Uploaded QR Code",
            width=250
        )

        if st.button("📷 Scan QR Code"):

            uploaded_file.seek(0)

            qr_result = scan_qr_code(uploaded_file)

            if qr_result["success"]:

                content = qr_result["content"]

                st.success("QR code successfully scanned!")

                st.subheader("Extracted Content")

                st.code(content)

                if is_url(content):

                    st.info(
                        "A web URL was detected. "
                        "It will be analyzed without opening it."
                    )

                    result = calculate_risk(content)

                    if result["valid"]:
                        save_scan(result)
                        st.session_state["qr_result"] = result

                else:
                    st.warning(
                        "The QR code does not contain a recognizable "
                        "web URL. It has not been opened."
                    )

            else:
                st.error(qr_result["message"])

    if "qr_result" in st.session_state:
        st.subheader("QR Link Risk Report")
        display_report(st.session_state["qr_result"])


# ==================================================
# TAB 3: HISTORY AND STATISTICS
# ==================================================

with tab3:

    st.header("Scan History & Statistics")

    stats = get_statistics()

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Scans", stats["total_scans"])

    col2.metric(
        "Average Risk Score",
        stats["average_score"]
    )

    col3.metric(
        "High / Very High Risk",
        stats["high_risk_scans"]
    )

    col4.metric(
        "Low Risk",
        stats["low_risk_scans"]
    )

    st.divider()

    st.subheader("Risk Distribution")

    chart_data = {
        "Risk Level": [
            "Low Risk",
            "Moderate Risk",
            "High / Very High Risk"
        ],
        "Number of Scans": [
            stats["low_risk_scans"],
            stats["moderate_risk_scans"],
            stats["high_risk_scans"]
        ]
    }

    for risk_name, count in zip(
        chart_data["Risk Level"],
        chart_data["Number of Scans"]
    ):
        st.write(f"**{risk_name} — {count} scans**")

        if stats["total_scans"] > 0:
            st.progress(count / stats["total_scans"])
        else:
            st.progress(0.0)
    st.divider()

    st.subheader("Previous Scans")


    st.subheader("Previous Scans")

    history = get_history(limit=100)

    if history:

        for record in history:

            with st.expander(
                f'{record["level"]} | {record["url"]}'
            ):

                st.write("**Scan ID:**", record["id"])
                st.write("**URL:**", record["url"])
                st.write("**Risk Score:**", record["score"])
                st.write("**Message:**", record["message"])
                st.write("**Scanned At:**", record["scanned_at"])

                st.write("**Findings:**")

                for finding in record["findings"]:
                    st.write(f"- {finding}")

                if st.button(
                    "🗑️ Delete This Scan",
                    key=f'delete_{record["id"]}'
                ):
                    delete_scan(record["id"])
                    st.success("Scan deleted successfully!")
                    st.rerun()

        st.divider()

        st.subheader("Manage Scan History")

        confirm_clear = st.checkbox(
            "I understand that this will permanently delete all scan history."
        )

        if st.button(
            "🗑️ Clear All Scan History",
            disabled=not confirm_clear
        ):
            clear_history()
            st.success("All scan history deleted successfully!")
            st.rerun()

    else:
        st.info("No scan history available.")



# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "LinkSentry | Smart Link & Scam Context Analyzer | "
    "Educational security prototype"
)
