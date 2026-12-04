import os
import sys
import tempfile

import pandas as pd
import streamlit as st

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from parser.parser import parse_email_file
from fusion.fusion import analyze_email
from geo_engine.geo_engine import lookup_ip
from forensics import auth_summary, file_sha256, received_hops, utc_now

st.set_page_config(page_title="Email Threat Detection", page_icon="📧")
st.title("Email Threat Detection & Forensics")
st.write("Upload an .eml file to analyze it.")

uploaded = st.file_uploader("Upload .eml file", type=["eml"])

if uploaded:
    raw = uploaded.getvalue()
    analyzed_at = utc_now()

    with tempfile.NamedTemporaryFile(delete=False, suffix=".eml") as tmp:
        tmp.write(raw)
        path = tmp.name

    try:
        email = parse_email_file(path)
        report = analyze_email(email)
    except Exception as e:
        st.error(f"Could not analyze this file: {e}")
        st.stop()
    finally:
        os.remove(path)

    level = report["risk_level"]
    colors = {"LOW": "green", "SUSPICIOUS": "orange", "HIGH": "red"}

    st.markdown(f"## Risk: :{colors[level]}[{level}]")
    st.metric("Risk score", report["risk_score"])

    if level == "SUSPICIOUS":
        st.info("Suspicious: worth a manual check. This is not a claim that the email is malicious.")

    unavailable = [
        r.engine_name for r in report["engine_results"] if r.verdict == "unknown"
    ]
    if unavailable:
        st.warning(
            "Partial analysis: " + ", ".join(unavailable)
            + " gave no result (no data or offline). The score uses the remaining engines."
        )

    digest = file_sha256(raw)

    st.subheader("Email details")
    st.write(f"**Subject:** {email.subject}")
    st.write(f"**From:** {email.sender}")
    st.write(f"**Origin IP:** {email.origin_ip}")

    st.subheader("Evidence integrity")
    st.write(f"**SHA-256:** `{digest}`")
    st.write(f"**Analyzed at:** {analyzed_at}")

    st.subheader("Sender authentication")
    auth = auth_summary(email.headers)
    for col, (name, value) in zip(st.columns(3), auth.items()):
        col.metric(name, value.upper())

    st.subheader("Received chain (oldest hop first)")
    hops = received_hops(email.received_lines, email.origin_ip)
    if hops:
        st.dataframe(pd.DataFrame(hops), hide_index=True)
    else:
        st.info("No Received headers in this email.")

    st.subheader("Origin location")
    geo = lookup_ip(email.origin_ip) if email.origin_ip else None
    if geo and "lat" in geo:
        st.map(pd.DataFrame({"lat": [geo["lat"]], "lon": [geo["lon"]]}), zoom=3)
        st.caption(
            f"{geo['city']}, {geo['regionName']}, {geo['country']} "
            f"({geo['lat']}, {geo['lon']}). The map background needs internet."
        )
    else:
        st.info("No origin location available for this email.")

    st.subheader("Engine results")
    for r in report["engine_results"]:
        with st.expander(f"{r.engine_name}: {r.verdict} ({r.score})", expanded=True):
            for e in r.evidence:
                st.write("- " + e)

    lines = [
        "FORENSIC REPORT",
        f"Analyzed at: {analyzed_at}",
        f"File: {uploaded.name}",
        f"SHA-256: {digest}",
        "",
        f"Risk: {level} ({report['risk_score']})",
    ]
    if unavailable:
        lines.append("Partial analysis, no result from: " + ", ".join(unavailable))
    lines += [
        "",
        f"Subject: {email.subject}",
        f"From: {email.sender}",
        f"Origin IP: {email.origin_ip}",
        "",
        "Authentication: " + "  ".join(f"{k}={v}" for k, v in auth.items()),
        "",
        "Received chain (oldest first):",
    ]
    for h in hops:
        lines.append(
            f"  {h['Hop']}. from {h['From']} [{h['IP']}] by {h['By']} at {h['Time']} {h['Origin']}".rstrip()
        )
    lines.append("")
    for r in report["engine_results"]:
        lines.append(f"[{r.engine_name}] {r.verdict} ({r.score})")
        lines += [f"  - {e}" for e in r.evidence]

    st.download_button(
        "Download forensic report",
        "\n".join(lines),
        file_name="forensic_report.txt",
    )