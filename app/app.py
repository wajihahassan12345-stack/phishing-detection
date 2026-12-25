from pathlib import Path
from urllib.parse import urlparse
import ipaddress
import socket
import joblib
import pandas as pd
import streamlit as st

st.set_page_config(page_title="Phishing Website Detection", page_icon="🛡️", layout="wide")

model = joblib.load(Path(__file__).parent.parent / "models" / "phishing_model.pkl")
features = model.feature_names_in_

groups = {
    "Web address": ["having_IPhaving_IP_Address", "URLURL_Length", "Shortining_Service",
                    "having_At_Symbol", "double_slash_redirecting", "Prefix_Suffix",
                    "having_Sub_Domain", "HTTPS_token"],
    "Security and domain": ["SSLfinal_State", "Domain_registeration_length", "age_of_domain",
                            "port", "DNSRecord", "Abnormal_URL", "Favicon"],
    "Page content": ["Request_URL", "URL_of_Anchor", "Links_in_tags", "SFH",
                     "Submitting_to_email", "Redirect", "on_mouseover", "RightClick",
                     "popUpWidnow", "Iframe"],
    "Reputation": ["web_traffic", "Page_Rank", "Google_Index", "Links_pointing_to_page",
                   "Statistical_report"],
}

three_values = ["URLURL_Length", "having_Sub_Domain", "SSLfinal_State", "URL_of_Anchor",
                "Links_in_tags", "SFH", "web_traffic", "Links_pointing_to_page"]

labels = {1: "Safe (1)", 0: "Suspicious (0)", -1: "Phishing sign (-1)"}
names = {"having_IPhaving_IP_Address": "Having IP address", "URLURL_Length": "URL length",
         "popUpWidnow": "Popup window", "Domain_registeration_length": "Domain registration length"}

with st.sidebar:
    st.header("About this project")
    st.write("A machine learning app that predicts whether a website is legitimate or phishing.")
    st.metric("Test accuracy", "94.79%")
    st.write("Model: Random Forest")
    st.write("Features: 30")
    st.write("Developed by Wajiha Hassan")

st.title("🛡️ Phishing Website Detection")
st.write("Look up a website's IP address, set its features, then check the website.")

ip_index = 0

with st.container(border=True):
    st.subheader("IP address lookup")
    url = st.text_input("Enter website URL", placeholder="google.com")
    if url:
        host = ""
        try:
            text = url.strip()
            if "://" not in text:
                text = "http://" + text
            host = urlparse(text).hostname
            addresses = sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
            st.write("Full IP address:")
            for address in addresses:
                st.code(address)
        except (OSError, ValueError):
            st.warning("IP address not found. Check the URL and your internet connection.")
        try:
            ipaddress.ip_address(host)
            ip_index = 1
        except ValueError:
            ip_index = 0

st.subheader("Website features")
values = {}

for tab, group in zip(st.tabs(list(groups)), groups.values()):
    with tab:
        columns = st.columns(3)
        for i, feature in enumerate(group):
            if feature == "Redirect":
                options = [0, 1]
            elif feature in three_values:
                options = [1, 0, -1]
            else:
                options = [1, -1]
            title = names.get(feature, feature.replace("_", " "))
            text = str if feature == "Redirect" else labels.get
            index = ip_index if feature == "having_IPhaving_IP_Address" else 0
            values[feature] = columns[i % 3].selectbox(title, options, index=index, format_func=text)

if st.button("Check website", type="primary", use_container_width=True):
    data = pd.DataFrame([values], columns=features)
    result = model.predict(data)[0]
    confidence = model.predict_proba(data).max() * 100
    if result == 1:
        st.success(f"✅ Legitimate website ({confidence:.1f}% confidence)")
    else:
        st.error(f"⚠️ Phishing website ({confidence:.1f}% confidence)")
    st.progress(int(confidence))