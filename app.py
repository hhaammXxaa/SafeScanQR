import os
import io
from typing import List, Tuple, Optional

import streamlit as st
from PIL import Image
import numpy as np
import joblib
from dotenv import load_dotenv
import pandas as pd

from features import build_feature_frame
from backend import SecurityAnalyzer


APP_TITLE = "SafeScanQR"


def load_model() -> Optional[object]:
    model_paths = [
        os.path.join("ML model", "best_model.pkl"),
        os.path.join("ML model", "best_model.sav"),
        "best_model.pkl",
    ]
    for model_path in model_paths:
        if os.path.exists(model_path):
            try:
                return joblib.load(model_path)
            except Exception:
                continue
    return None


def predict_with_model(model, urls: List[str]):
    if model is None or not urls:
        return None
    frame = build_feature_frame(urls)
    X = frame.drop(['url'], axis=1)
    # Ensure numeric
    try:
        X = X.apply(pd.to_numeric, errors='coerce').fillna(0)
    except Exception:
        pass
    # Try aligning to model's expected features
    try:
        if hasattr(model, 'feature_names_in_'):
            expected = list(model.feature_names_in_)
            aligned = X.reindex(columns=expected, fill_value=0)
            return model.predict(aligned)
        if hasattr(model, 'n_features_in_'):
            n = int(getattr(model, 'n_features_in_', X.shape[1]))
            subset = X.iloc[:, :n]
            return model.predict(subset)
        # Fallback direct
        return model.predict(X)
    except Exception:
        # If the model was saved as a Pipeline, try with raw frame
        try:
            return model.predict(frame)
        except Exception:
            return None


def color_for_verdict(verdict: str) -> str:
    v = (verdict or "").lower()
    if v == "malicious":
        return "#ff4d4f"
    if v == "suspicious":
        return "#faad14"
    return "#52c41a"


def color_for_level(level: str) -> str:
    l = (level or "").lower()
    if l in ("unsafe", "dangerous"):
        return "#ff4d4f"
    if l in ("caution", "be cautious"):
        return "#faad14"
    if l in ("safe",):
        return "#52c41a"
    return "#64748b"  # unknown


def main():
    st.set_page_config(page_title=APP_TITLE, page_icon="🔍", layout="wide")
    # Load .env at startup for local development convenience
    load_dotenv(override=False)
    # Secrets file not used; keys are embedded in backend

    # Optional status strip (no inputs shown to users)
    gsb_ok = bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY"))
    abuse_ok = bool(os.getenv("ABUSEIPDB_API_KEY"))
    model_ok = st.session_state.get('model') is not None

    st.markdown(
        f"""
        <style>
        .primary-title {{
            font-size: 2.2rem;
            font-weight: 700;
            margin-bottom: .25rem;
        }}
        .subtitle {{
            color: #6b7280;
            margin-bottom: 1rem;
        }}
        .card {{
            background: white;
            border-radius: 12px;
            padding: 16px 18px;
            border: 1px solid #eef2f7;
            box-shadow: 0 3px 12px rgba(16,24,40,.06);
            margin-bottom: 12px;
        }}
        .pill {{
            display: inline-block;
            padding: 4px 10px;
            border-radius: 999px;
            font-weight: 600;
            font-size: 12px;
            color: white;
        }}
        .section-title {{
            font-weight: 700;
            font-size: 1.05rem;
            margin-bottom: .5rem;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(f"<div class='primary-title'>{APP_TITLE}</div>", unsafe_allow_html=True)
    st.markdown("<div class='subtitle'>Scan or paste a link. We’ll check if it looks safe using Google, network reputation, smart rules, and AI.</div>", unsafe_allow_html=True)

    with st.container():
        col1, col2, col3 = st.columns([1, 1, 1])
        with col1:
            uploaded_image = st.file_uploader("Upload QR image", type=["png", "jpg", "jpeg"], help="Image containing a QR code")
        with col2:
            camera_image = st.camera_input("Scan via webcam")
        with col3:
            input_url = st.text_input("Or paste a URL", placeholder="https://example.com/login")

    urls: List[str] = []
    status_messages: List[str] = []

    # QR image via upload
    if uploaded_image is not None:
        try:
            pil = Image.open(uploaded_image).convert('RGB')
            urls_from_qr, status, msg = SecurityAnalyzer.decode_qr_code(pil)
            status_messages.append(f"Upload: {msg}")
            urls.extend(urls_from_qr)
        except Exception as e:
            status_messages.append(f"Upload error: {str(e)}")

    # QR image via camera
    if camera_image is not None:
        try:
            pil_cam = Image.open(camera_image).convert('RGB')
            urls_from_qr, status, msg = SecurityAnalyzer.decode_qr_code(pil_cam)
            status_messages.append(f"Camera: {msg}")
            urls.extend(urls_from_qr)
        except Exception as e:
            status_messages.append(f"Camera error: {str(e)}")

    # Manual URL
    if input_url and input_url.strip():
        urls.append(input_url.strip())

    urls = [u for u in {u.strip() for u in urls if u and isinstance(u, str)}]

    # Action
    analyze = st.button("Analyze", type="primary")

    # Load model lazily
    model = None
    if 'model_loaded' not in st.session_state:
        st.session_state['model_loaded'] = False
    if 'model' not in st.session_state:
        st.session_state['model'] = None
    # Preload model once app starts
    if not st.session_state['model_loaded']:
        with st.spinner("Loading ML model..."):
            st.session_state['model'] = load_model()
            st.session_state['model_loaded'] = True

    if analyze:
        with st.spinner("Analyzing..."):
            model = st.session_state['model']

            if not urls:
                st.warning("Provide a URL or a QR image with an embedded URL.")
            else:
                # Perform analyses
                all_results = []
                for url in urls:
                    results = SecurityAnalyzer.analyze_url(url)
                    all_results.append(results)

                predictions = None
                try:
                    predictions = predict_with_model(model, urls)
                except Exception:
                    predictions = None
                st.session_state['last_urls'] = urls
                st.session_state['last_results'] = all_results
                st.session_state['last_predictions'] = predictions

    # Status messages
    if status_messages:
        with st.expander("Details", expanded=False):
            for m in status_messages:
                st.write(m)

    # Display results
    results_ready = ('last_urls' in st.session_state) and st.session_state.get('last_urls')
    if results_ready:
        urls = st.session_state['last_urls']
        all_results = st.session_state.get('last_results', [])
        predictions = st.session_state.get('last_predictions')
        label_map = {0: "benign", 1: "defacement", 2: "phishing", 3: "malware"}

        for idx, url in enumerate(urls):
            st.markdown("<hr/>", unsafe_allow_html=True)

            # Pre-compute all signals
            gsb = SecurityAnalyzer.check_google_safe_browsing(url)
            is_safe, gsb_msg = gsb if isinstance(gsb, tuple) else (None, "Unavailable")

            ip = SecurityAnalyzer.get_ip_from_url(url)
            ip_rep = SecurityAnalyzer.check_ip_with_abuseipdb(ip) if ip else None

            rule = SecurityAnalyzer.rule_based_check(url)

            # ML label
            label_map = {0: "benign", 1: "defacement", 2: "phishing", 3: "malware"}
            pred_label_text = None
            if predictions is not None:
                try:
                    pred_label_text = label_map.get(int(predictions[idx]), str(predictions[idx]))
                except Exception:
                    pred_label_text = None

            # Overall level
            overall = "Safe"
            signals = []
            if is_safe is False:
                signals.append("Google: Dangerous")
                overall = "Unsafe"
            internal = (rule.get('verdict') or '').lower()
            if internal == 'malicious':
                signals.append("Rules: Risky")
                overall = "Unsafe"
            elif internal == 'suspicious' and overall != "Unsafe":
                signals.append("Rules: Some risk")
                overall = "Be cautious"
            abuse_score = (ip_rep or {}).get('abuse_score', 0) or 0
            if abuse_score >= 50:
                signals.append("Reputation: Many abuse reports")
                overall = "Unsafe"
            elif abuse_score >= 10 and overall != "Unsafe":
                signals.append("Reputation: Some abuse reports")
                overall = "Be cautious"
            if pred_label_text in ["phishing", "malware", "defacement"]:
                signals.append("AI: Could be harmful")
                overall = "Unsafe"

            # Header card with URL and overall pill
            display_url = url if len(url) <= 100 else (url[:97] + "…")
            st.markdown(f"""
            <div class='card' style='display:flex;align-items:center;justify-content:space-between'>
              <div>
                <div class='section-title' style='margin:0'>Result for</div>
                <div style='font-weight:600'><a href='{url}' target='_blank'>{display_url}</a></div>
              </div>
              <div><span class='pill' style='background:{color_for_level(overall)}'>{overall}</span></div>
            </div>
            """, unsafe_allow_html=True)

            # Three source cards
            cols = st.columns([1, 1, 1])
            with cols[0]:
                level = "Safe" if is_safe is True else ("Unsafe" if is_safe is False else "Unknown")
                st.markdown(f"<div class='card'>", unsafe_allow_html=True)
                st.markdown("<div class='section-title'>🛡️ Google safety check</div>", unsafe_allow_html=True)
                st.markdown(f"<span class='pill' style='background:{color_for_level(level)}'>{level}</span>", unsafe_allow_html=True)
                if is_safe is True:
                    st.write("Google has not flagged this link.")
                elif is_safe is False:
                    st.write("Google flags this link as dangerous. Avoid opening it.")
                else:
                    st.write("Google check not available right now.")
                st.markdown("</div>", unsafe_allow_html=True)

            with cols[1]:
                rep_level = "Unknown"
                rep_msg = "Reputation data not available."
                if ip_rep and isinstance(ip_rep, dict):
                    abuse_score = ip_rep.get('abuse_score', 0) or 0
                    if abuse_score >= 50:
                        rep_level = "Unsafe"
                        rep_msg = "This server has many recent abuse reports."
                    elif abuse_score >= 10:
                        rep_level = "Be cautious"
                        rep_msg = "Some abuse reports exist. Proceed carefully."
                    else:
                        rep_level = "Safe"
                        rep_msg = "No recent abuse reports found for this server."
                st.markdown(f"<div class='card'>", unsafe_allow_html=True)
                st.markdown("<div class='section-title'>🌐 Network reputation</div>", unsafe_allow_html=True)
                st.markdown(f"<span class='pill' style='background:{color_for_level(rep_level)}'>{rep_level}</span>", unsafe_allow_html=True)
                st.write(rep_msg)
                st.markdown("</div>", unsafe_allow_html=True)

            with cols[2]:
                level = 'Safe' if internal == 'clean' else ('Be cautious' if internal == 'suspicious' else 'Unsafe')
                st.markdown(f"<div class='card'>", unsafe_allow_html=True)
                st.markdown("<div class='section-title'>🧠 Smart rules</div>", unsafe_allow_html=True)
                st.markdown(f"<span class='pill' style='background:{color_for_level(level)}'>{level}</span>", unsafe_allow_html=True)
                if rule.get('reasons'):
                    st.write("Why:")
                    for r in rule['reasons']:
                        st.write(f"- {r}")
                else:
                    st.write("No risky patterns detected.")
                st.markdown("</div>", unsafe_allow_html=True)

            # AI model card
            st.markdown("<div class='card'>", unsafe_allow_html=True)
            st.markdown("<div class='section-title'>🤖 AI model</div>", unsafe_allow_html=True)
            if 'predictions' in locals() and predictions is not None:
                try:
                    level = 'Unsafe' if pred_label_text in ['phishing','malware','defacement'] else 'Safe'
                    st.markdown(f"<span class='pill' style='background:{color_for_level(level)}'>{level}</span>", unsafe_allow_html=True)
                    if level == 'Unsafe':
                        st.write("Our AI thinks this link could be harmful (e.g., phishing or malware).")
                    else:
                        st.write("Our AI sees no strong signs of danger.")
                except Exception:
                    st.write("AI result not available.")
            else:
                if st.session_state.get('model') is None:
                    st.write("AI model not found.")
                else:
                    st.write("AI prediction not available for this link.")
            st.markdown("</div>", unsafe_allow_html=True)

            # Summary card
            st.markdown(f"<div class='card'>", unsafe_allow_html=True)
            st.markdown("<div class='section-title'>What this means</div>", unsafe_allow_html=True)
            st.markdown(f"<span class='pill' style='background:{color_for_level(overall)}'>{overall}</span>", unsafe_allow_html=True)
            if signals:
                for s in signals:
                    st.write(f"- {s}")
            else:
                st.write("No strong risk signals detected.")
            st.markdown("</div>", unsafe_allow_html=True)

    # Footer omitted for a cleaner, user-focused UI


if __name__ == "__main__":
    main()


