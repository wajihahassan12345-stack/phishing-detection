from pathlib import Path
import joblib
import pandas as pd
import streamlit as st

model = joblib.load(Path(__file__).parent.parent / "models" / "phishing_model.pkl")
features = model.feature_names_in_

three_values = ["URLURL_Length", "having_Sub_Domain", "SSLfinal_State", "URL_of_Anchor",
                "Links_in_tags", "SFH", "web_traffic", "Links_pointing_to_page"]

labels = {1: "Safe (1)", 0: "Suspicious (0)", -1: "Phishing sign (-1)"}
names = {"having_IPhaving_IP_Address": "Having IP Address", "URLURL_Length": "URL Length"}

st.title("Phishing Website Detection")
st.write("Website ke features select karein aur Check button dabayein.")

columns = st.columns(3)
values = {}

for i, feature in enumerate(features):
    if feature == "Redirect":
        options = [0, 1]
    elif feature in three_values:
        options = [1, 0, -1]
    else:
        options = [1, -1]
    title = names.get(feature, feature.replace("_", " "))
    text = str if feature == "Redirect" else labels.get
    values[feature] = columns[i % 3].selectbox(title, options, format_func=text)

if st.button("Check Website"):
    data = pd.DataFrame([values], columns=features)
    result = model.predict(data)[0]
    confidence = model.predict_proba(data).max() * 100
    if result == 1:
        st.success(f"Legitimate Website ({confidence:.1f}% confidence)")
    else:
        st.error(f"Phishing Website ({confidence:.1f}% confidence)")