"""PhishGuard online checker (Streamlit).

Visitors paste an email's full source (or upload a .eml file) and get a
0-100 phishing score with the reasons. Nothing is saved: the email is checked
in memory and thrown away when the page reloads.

Run locally:  streamlit run streamlit_app.py
"""

from __future__ import annotations

import streamlit as st

from phishguard.detector import analyze

st.set_page_config(page_title="PhishGuard | Total Care Squad", page_icon="🛡️", layout="centered")

st.title("🛡️ PhishGuard")
st.write(
    "**Your first line of defense against phishing.** Paste a suspicious email below and "
    "PhishGuard checks the sender, the links, the wording and the attachments, then tells "
    "you how risky it looks and why."
)

with st.expander("How do I copy an email's full source?"):
    st.markdown(
        """
The full source includes hidden details (like where the email really came from) that make the check much more accurate.

**Gmail (computer):** open the email, click the three dots **⋮** next to Reply, choose **Show original**, then click **Copy to clipboard**.

**Outlook.com:** open the email, click the three dots **…**, choose **View > View message source**, then select all the text and copy it.

**Outlook (desktop app):** open the email, go to **File > Properties**, and copy the text in **Internet headers**. Then paste the email text below it.

**Apple Mail:** open the email, choose **View > Message > Raw Source**, then select all and copy.

You can also save the email as a **.eml** file and upload it instead.
"""
    )

tab_paste, tab_upload = st.tabs(["Paste email", "Upload .eml file"])
raw: str | bytes | None = None

with tab_paste:
    text = st.text_area("Email source", height=260, placeholder="Paste the full email here…")
    if st.button("Check this email", type="primary", key="check_paste"):
        if text.strip():
            raw = text
        else:
            st.warning("Paste an email first.")

with tab_upload:
    upload = st.file_uploader("Email file", type=["eml", "txt"])
    if st.button("Check this file", type="primary", key="check_upload"):
        if upload is not None:
            raw = upload.getvalue()
        else:
            st.warning("Choose a file first.")

if raw is not None:
    try:
        result = analyze(raw)
    except Exception:
        st.error("Sorry, PhishGuard couldn't read that email. Try copying the full source again.")
    else:
        st.divider()
        if result.verdict == "LIKELY PHISHING":
            st.error(f"### 🚨 Likely phishing  ·  score {result.score}/100")
            st.write("Don't click any links, open attachments, or reply. Delete it or report it as phishing.")
        elif result.verdict == "SUSPICIOUS":
            st.warning(f"### ⚠️ Suspicious  ·  score {result.score}/100")
            st.write("Be careful. If it asks you to act, contact the sender another way (a number or website you already trust).")
        else:
            st.success(f"### ✅ Looks safe  ·  score {result.score}/100")
            st.write("No strong warning signs were found. Still trust your gut if something feels off.")

        st.progress(min(max(result.score, 0), 100) / 100)

        if result.subject or result.sender:
            st.caption(f"**Subject:** {result.subject or '(none)'}  \n**From:** {result.sender or '(unknown)'}")

        if result.findings:
            st.subheader("Why")
            for f in result.findings:
                st.markdown(f"- {f.reason}")
        if not result.sender:
            st.info("Tip: you pasted only the message text. Pasting the full source gives a more accurate result.")

st.divider()
st.caption(
    "PhishGuard by [Total Care Squad](https://www.totalcaresquad.com). Emails you check are not stored. "
    "PhishGuard uses warning-sign rules and can miss new tricks, so treat the result as advice, not a guarantee."
)
