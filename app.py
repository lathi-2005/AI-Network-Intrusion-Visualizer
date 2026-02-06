import streamlit as st
from capture.packet_capture import capture_packets
from detector.classifier import predict

st.set_page_config(page_title="AI Network Intrusion Visualizer", layout="wide")

st.title("AI-Powered Network Intrusion Detection System")

if st.button("Capture & Analyze Traffic"):
    df = capture_packets(120)

    if not df.empty:
        result = predict(df)

        st.subheader("Packet Analysis")
        st.dataframe(result)

        st.subheader("Attack Distribution")
        st.bar_chart(result["attack"].value_counts())

        alerts = result[result["attack"] != "Normal"]
        if not alerts.empty:
            st.error("⚠ Intrusions Detected!")
            st.dataframe(alerts)
        else:
            st.success("No attacks detected.")
    else:
        st.warning("No packets captured.")
