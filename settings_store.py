"""
Arayuz tercihlerini (su an icin grafik gorunurluk ayarlari) diske kaydeder.
Streamlit'in st.session_state'i TARAYICI OTURUMUNA baglidir - sayfa yenilendiginde
(F5) yeni bir oturum baslar ve session_state sifirlanir. Bu modul, kullanicinin
sectigi tercihleri kucuk bir JSON dosyasina yazarak (data/ui_settings.json) sayfa
yenilense de tarayici kapatilip acilsa da kalici olmasini saglar.
"""

import json
from pathlib import Path

SETTINGS_FILE = Path(__file__).parent / "data" / "ui_settings.json"

DEFAULT_SETTINGS = {
    "show_anomaly_alert": True,
    "show_chart_trend": True,
    "show_chart_assets": True,
    "show_chart_mitre": True,
    "show_chart_severity": True,
    "show_chart_risky_ips": True,
    "show_chart_geo": True,
}


def load_settings() -> dict:
    """Kaydedilmis tercihleri okur; dosya yoksa ya da bozuksa varsayilanlari dondurur."""
    if SETTINGS_FILE.exists():
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            return {**DEFAULT_SETTINGS, **saved}
        except Exception:
            return dict(DEFAULT_SETTINGS)
    return dict(DEFAULT_SETTINGS)


def save_settings(settings: dict):
    SETTINGS_FILE.parent.mkdir(exist_ok=True)
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(settings, f, ensure_ascii=False, indent=2)
