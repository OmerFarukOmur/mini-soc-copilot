"""
Mini-SOC Copilot Dashboard
Calistirma: streamlit run dashboard.py

Not: LLM analizi icin Ollama'nin kullanicinin makinesinde calisir durumda
olmasi gerekir. Ollama yoksa dashboard yine calisir (skorlama/grafikler/
playbook/olay grubu korelasyonu gorunur), sadece LLM ozet karti hata mesaji
gosterir.
"""

import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timedelta

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from anomaly_scorer import score_event
from llm_analyzer import analyze_event, generate_weekly_summary
from mitre_mapping import match_mitre
from feedback_store import save_feedback, get_feedback_summary, get_feedback_for_event, init_db
from incident_correlator import correlate_incidents
from playbook import get_playbook
from threat_intel import lookup_ip, COUNTRY_NAME_TR, COUNTRY_LATLON
from ioc_store import add_ioc, remove_ioc, list_iocs, get_ioc
from executive_report import build_executive_docx_bytes
from excel_report import build_excel_report_bytes
from auth import require_login, render_account_badge, is_auth_configured
from qradar_client import QRadarClient, QRadarConnectionError
from syslog_listener import SyslogListener
from settings_store import load_settings as load_ui_settings, save_settings as save_ui_settings

DATA_DIR = Path(__file__).parent / "data"
LOG_FILE = DATA_DIR / "logs.jsonl"

st.set_page_config(page_title="Mini-SOC Copilot", layout="wide", page_icon="🛡️")
init_db()

# ---------------------------------------------------------------------------
# Tasarim Tokenlari (SOC izleme merkezi estetigi: koyu zemin, teal/amber vurgu)
# ONEMLI: Bu tokenlar ve asagidaki CSS enjeksiyonu require_login()'den ONCE
# yapilir - aksi halde giris ekrani (henuz oturum acilmamisken) varsayilan
# beyaz Streamlit temasinda gorunur, koyu tema sadece giristen SONRA uygulanirdi.
# ---------------------------------------------------------------------------
BG = "#0B0F14"
PANEL = "#121821"
PANEL_ALT = "#161E29"
BORDER = "#1E2A38"
TEXT = "#E6EDF3"
MUTED = "#9FB0C0"
ACCENT = "#2DD4BF"

SEVERITY_ORDER = ["Dusuk", "Orta", "Yuksek", "Kritik"]
SEVERITY_COLORS = {
    "Kritik": "#FF3B5C",
    "Yuksek": "#FF8A3D",
    "Orta": "#FFD23F",
    "Dusuk": "#34D399",
}
SEVERITY_LABEL_TR = {"Kritik": "Kritik", "Yuksek": "Yüksek", "Orta": "Orta", "Dusuk": "Düşük"}
FEEDBACK_LABEL_TR = {"dogru_tespit": "Doğru Tespit", "yanlis_alarm": "Yanlış Alarm"}
REPUTATION_COLORS = {"Kötü Amaçlı": "#FF3B5C", "Şüpheli": "#FFD23F", "Bilinmiyor / Dahili": "#7C8B9A"}

st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600&display=swap');

html, body, [class*="css"] {{ font-family: 'Inter', sans-serif; }}
.stApp {{ background: {BG}; color: {TEXT}; }}
#MainMenu, footer, header {{visibility: hidden;}}

.block-container {{ padding-top: 1.2rem; padding-bottom: 1.5rem; max-width: 1400px; }}

/* Genel metin okunabilirligi - varsayilan Streamlit gri tonlari yerine yuksek kontrast */
.stMarkdown p, .stMarkdown li, .stMarkdown span, .stMarkdown strong {{ color: {TEXT} !important; }}
[data-testid="stCaptionContainer"] p, [data-testid="stCaptionContainer"] {{ color: {MUTED} !important; opacity: 1 !important; }}
label, .stSelectbox label, .stMultiSelect label, .stCheckbox label p, .stSlider label {{ color: {TEXT} !important; }}
div[data-baseweb="select"] * {{ color: {TEXT} !important; }}
div[data-baseweb="select"] > div {{ background: {PANEL_ALT} !important; border-color: {BORDER} !important; }}
div[data-baseweb="tag"] {{ background: {ACCENT} !important; color: {BG} !important; }}
div[data-baseweb="tag"] span {{ color: {BG} !important; }}
div[data-testid="stAlert"] {{ background: {PANEL_ALT} !important; border: 1px solid {BORDER} !important; }}
div[data-testid="stAlert"] p {{ color: {TEXT} !important; }}
div[data-testid="stMarkdownContainer"] p {{ color: {TEXT}; }}

.soc-header {{
    display: flex; align-items: center; justify-content: space-between;
    padding: 16px 22px;
    background: linear-gradient(135deg, {PANEL} 0%, {PANEL_ALT} 100%);
    border: 1px solid {BORDER}; border-radius: 10px; margin-bottom: 16px;
}}
.soc-header h1 {{
    font-family: 'Space Grotesk', sans-serif; font-size: 24px; font-weight: 700;
    letter-spacing: 0.5px; margin: 0; color: {TEXT};
}}
.soc-header .subtitle {{ font-size: 12.5px; color: {MUTED}; margin-top: 3px; font-family: 'JetBrains Mono', monospace; }}
.live-badge {{
    display: flex; align-items: center; gap: 8px; font-family: 'JetBrains Mono', monospace;
    font-size: 12px; color: {ACCENT}; background: rgba(45, 212, 191, 0.08);
    border: 1px solid rgba(45, 212, 191, 0.35); padding: 6px 12px; border-radius: 20px;
}}
.pulse-dot {{
    width: 8px; height: 8px; border-radius: 50%; background: {ACCENT};
    box-shadow: 0 0 0 0 rgba(45, 212, 191, 0.7); animation: pulse 2s infinite;
}}
@keyframes pulse {{
    0% {{ box-shadow: 0 0 0 0 rgba(45, 212, 191, 0.5); }}
    70% {{ box-shadow: 0 0 0 8px rgba(45, 212, 191, 0); }}
    100% {{ box-shadow: 0 0 0 0 rgba(45, 212, 191, 0); }}
}}

.kpi-row {{ display: flex; gap: 12px; margin-bottom: 6px; }}
.kpi-card {{
    flex: 1; background: {PANEL}; border: 1px solid {BORDER};
    border-top: 3px solid var(--kpi-color, {ACCENT}); border-radius: 10px; padding: 13px 16px;
}}
.kpi-label {{
    font-family: 'JetBrains Mono', monospace; font-size: 10.5px; text-transform: uppercase;
    letter-spacing: 1px; color: {MUTED}; margin-bottom: 5px;
}}
.kpi-value {{ font-family: 'Space Grotesk', sans-serif; font-size: 26px; font-weight: 700; color: {TEXT}; }}
.kpi-sub {{ font-size: 11.5px; color: {MUTED}; margin-top: 2px; }}

.section-title {{
    font-family: 'Space Grotesk', sans-serif; font-size: 14px; font-weight: 600; color: {TEXT};
    text-transform: uppercase; letter-spacing: 0.6px; margin: 2px 0 8px 0;
    padding-bottom: 6px; border-bottom: 1px solid {BORDER};
}}

.event-card {{
    background: {PANEL}; border: 1px solid {BORDER}; border-left: 4px solid var(--sev-color, {ACCENT});
    border-radius: 8px; padding: 10px 14px; margin-bottom: -2px;
}}
.event-top {{ display: flex; justify-content: space-between; align-items: center; }}
.event-title {{ font-weight: 600; font-size: 14px; color: {TEXT}; }}
.event-meta {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; color: {MUTED}; margin-top: 3px; }}
.severity-pill {{
    font-family: 'JetBrains Mono', monospace; font-size: 10.5px; font-weight: 700;
    padding: 3px 10px; border-radius: 20px; color: {BG}; background: var(--sev-color, {ACCENT});
    white-space: nowrap;
}}
.playbook-box {{
    background: {PANEL_ALT}; border: 1px solid {BORDER}; border-radius: 8px;
    padding: 10px 14px; margin-top: 8px;
}}
.playbook-box .ptitle {{
    font-family: 'JetBrains Mono', monospace; font-size: 11px; text-transform: uppercase;
    letter-spacing: 0.8px; color: {ACCENT}; margin-bottom: 6px;
}}
.intel-box {{
    background: {PANEL_ALT}; border: 1px solid {BORDER}; border-radius: 8px;
    padding: 10px 14px; margin-top: 8px;
}}
.intel-box .ititle {{
    font-family: 'JetBrains Mono', monospace; font-size: 11px; text-transform: uppercase;
    letter-spacing: 0.8px; margin-bottom: 6px;
}}
.intel-row {{ display: flex; justify-content: space-between; font-size: 12.5px; padding: 2px 0; color: {TEXT}; }}
.intel-row span:first-child {{ color: {MUTED}; }}
.rep-badge {{
    font-family: 'JetBrains Mono', monospace; font-size: 10.5px; font-weight: 700;
    padding: 2px 9px; border-radius: 12px; color: {BG};
}}

/* Sekme gorunumundeki radio grubu (st.tabs yerine kullanilan kalici cozum) */
div[role="radiogroup"] {{
    gap: 2px; border-bottom: 1px solid {BORDER}; padding-bottom: 0;
}}
div[role="radiogroup"] label {{
    padding: 8px 16px 10px 16px; margin: 0 !important; border-radius: 6px 6px 0 0;
    cursor: pointer; border-bottom: 2px solid transparent;
}}
div[role="radiogroup"] label div[data-testid="stMarkdownContainer"] p {{
    font-family: 'Space Grotesk', sans-serif; font-size: 13.5px; color: {MUTED} !important;
    margin: 0; transition: color 0.15s;
}}
div[role="radiogroup"] label:hover div[data-testid="stMarkdownContainer"] p {{ color: {TEXT} !important; }}
div[role="radiogroup"] label:has(input:checked) {{ border-bottom: 2px solid {ACCENT}; }}
div[role="radiogroup"] label:has(input:checked) div[data-testid="stMarkdownContainer"] p {{
    color: {ACCENT} !important; font-weight: 600;
}}
/* Radio dairesini gizle - sadece metin sekme gibi gorunsun */
div[role="radiogroup"] label > div:first-child:not([data-testid="stMarkdownContainer"]) {{
    display: none;
}}

div[data-testid="stExpander"] {{ background: {PANEL_ALT}; border: 1px solid {BORDER}; border-radius: 8px; margin-top: 0; overflow: hidden; }}
div[data-testid="stExpander"] summary {{ background: {PANEL_ALT} !important; color: {TEXT} !important; }}
div[data-testid="stExpander"] summary:hover {{ background: {PANEL} !important; color: {ACCENT} !important; }}
div[data-testid="stExpander"] summary p {{ color: inherit !important; font-weight: 500; }}
div[data-testid="stExpander"] summary svg {{ fill: {MUTED} !important; }}

div[data-testid="stMetricValue"] {{ color: {TEXT}; }}
section[data-testid="stSidebar"] {{
    background: {PANEL} !important; border-right: 1px solid {BORDER};
    z-index: 999; box-shadow: 2px 0 12px rgba(0,0,0,0.4);
}}
section[data-testid="stSidebar"] * {{ color: {TEXT}; }}
section[data-testid="stSidebar"] [data-testid="stCaptionContainer"] {{ color: {MUTED} !important; }}
.stCodeBlock, pre {{ font-family: 'JetBrains Mono', monospace !important; }}

.stButton button, .stDownloadButton button {{
    background: {PANEL_ALT}; color: {TEXT} !important; border: 1px solid {ACCENT};
    border-radius: 6px; font-weight: 500;
}}
.stButton button:hover, .stDownloadButton button:hover {{
    background: {ACCENT}; color: {BG} !important; border: 1px solid {ACCENT};
}}
.stButton button p, .stDownloadButton button p {{ color: inherit !important; }}

div[data-testid="stFullScreenFrame"] {{ background: {BG} !important; }}
div[data-testid="stElementToolbar"] {{ background: transparent !important; }}
.js-plotly-plot, .plot-container, .svg-container {{ background: transparent !important; }}
:fullscreen {{ background: {BG} !important; }}
</style>
""", unsafe_allow_html=True)

# CSS artik aktif oldugu icin giris ekrani de koyu temada gorunecek.
require_login()


# ---------------------------------------------------------------------------
# Veri Yukleme
# ---------------------------------------------------------------------------
@st.cache_data(ttl=5)
def load_events():
    if not LOG_FILE.exists():
        return []
    events = []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def enrich_events(events):
    enriched = []
    for e in events:
        sev = score_event(e)
        mitre = match_mitre(e.get("keywords", "") + " " + e.get("scenario_name", ""))
        enriched.append({**e, "severity_result": sev, "mitre": mitre})
    return enriched


@st.cache_resource
def get_syslog_listener(port: int) -> SyslogListener:
    """
    st.cache_resource ile TEK ORNEK olarak calisir - aksi halde Streamlit'in
    her script rerun'unda (widget etkilesiminde) yeni bir dinleyici baslatmaya
    calisip 'Address already in use' hatasi alinirdi. Farkli bir port secilirse
    yeni bir dinleyici (yeni cache key) olusturulur, eskisi durdurulmaz -
    Ayarlar sekmesinden portu degistirmeden once dinleyiciyi kapatmaniz onerilir.
    """
    listener = SyslogListener(host="0.0.0.0", port=port)
    listener.start()
    return listener


def send_test_syslog_packets(port: int, count: int, host: str = "127.0.0.1") -> int:
    """Test amacli sahte syslog UDP paketleri gonderir (send_test_syslog.py ile ayni ornekler)."""
    import socket as _socket
    from send_test_syslog import SAMPLE_MESSAGES
    import random as _random

    sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
    sent = 0
    for _ in range(count):
        msg = _random.choice(SAMPLE_MESSAGES)
        sock.sendto(msg.encode("utf-8"), (host, port))
        sent += 1
    sock.close()
    return sent


events_raw = load_events()

now_str = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
st.markdown(
    '<div class="soc-header">'
    '<div><h1>🛡️ MINI-SOC COPILOT</h1>'
    '<div class="subtitle">Yapay zeka destekli güvenlik olayı analiz ve önceliklendirme paneli</div></div>'
    f'<div class="live-badge"><span class="pulse-dot"></span> CANLI &nbsp;·&nbsp; son güncelleme {now_str}</div>'
    '</div>',
    unsafe_allow_html=True,
)

if not events_raw:
    st.warning(
        "Henüz veri bulunamadı. Önce `python mock_data_generator.py --count 25` "
        "komutunu çalıştırarak sahte log verisi üretin."
    )
    st.stop()

events_all = enrich_events(events_raw)

# ---------------------------------------------------------------------------
# Yan Panel: Filtreler ve Kontroller
# ---------------------------------------------------------------------------
with st.sidebar:
    render_account_badge()
    st.divider()
    st.markdown(
        f'<div style="font-family:\'Space Grotesk\',sans-serif; font-size:16px; font-weight:700; color:{TEXT}; margin-bottom:2px;">⚙ Kontrol Paneli</div>'
        f'<div style="font-family:\'JetBrains Mono\',monospace; font-size:11px; color:{MUTED}; margin-bottom:16px;">Mini-SOC Copilot v1.3</div>',
        unsafe_allow_html=True,
    )

    st.markdown("**Zaman Aralığı**")
    time_range = st.selectbox(
        "Zaman Aralığı",
        ["Son 24 Saat", "Son 7 Gün", "Son 14 Gün", "Son 30 Gün", "Son 90 Gün", "Tümü"],
        index=5, label_visibility="collapsed",
    )

    st.markdown("**Kritiklik Filtresi**")
    severity_filter = st.multiselect(
        "Kritiklik filtrele", options=["Kritik", "Yuksek", "Orta", "Dusuk"],
        default=["Kritik", "Yuksek", "Orta", "Dusuk"], label_visibility="collapsed",
        format_func=lambda x: SEVERITY_LABEL_TR.get(x, x),
    )
    st.markdown("**Ollama Modeli**")
    model_choice = st.selectbox("Ollama Modeli", ["llama3", "mistral", "phi3"], index=0, label_visibility="collapsed")
    show_only_new = st.checkbox("Sadece son 20 olayı göster", value=False)

    st.divider()
    st.markdown("**Korelasyon Ayarı**")
    correlation_window = st.slider(
        "Aynı kaynaktan gelen olayları kaç dakika içinde aynı olay grubunda say?",
        min_value=15, max_value=1440, value=180, step=15,
    )

    st.divider()
    st.markdown("**Sistem Durumu**")
    st.markdown(
        f'<div style="font-family:\'JetBrains Mono\',monospace; font-size:12px; color:{MUTED}; line-height:1.9;">'
        f'Toplam Olay (filtre öncesi): <span style="color:{TEXT}">{len(events_all)}</span><br>'
        f'Veri Kaynağı: <span style="color:{TEXT}">logs.jsonl</span></div>',
        unsafe_allow_html=True,
    )

# ---------------------------------------------------------------------------
# Zaman araligi filtresini uygula
# ---------------------------------------------------------------------------
_now = datetime.now()
_cutoff = {
    "Son 24 Saat": _now - timedelta(hours=24),
    "Son 7 Gün": _now - timedelta(days=7),
    "Son 14 Gün": _now - timedelta(days=14),
    "Son 30 Gün": _now - timedelta(days=30),
    "Son 90 Gün": _now - timedelta(days=90),
    "Tümü": None,
}[time_range]

if _cutoff:
    events = [e for e in events_all if datetime.fromisoformat(e["timestamp"]) >= _cutoff]
else:
    events = events_all

if not events:
    st.info(f"'{time_range}' aralığında olay bulunamadı. Zaman aralığını genişletmeyi deneyin.")
    st.stop()

df = pd.DataFrame([
    {
        "id": e["id"], "timestamp": e["timestamp"], "scenario": e["scenario_name"],
        "src_ip": e["src_ip"], "dst_ip": e["dst_ip"], "asset_name": e["asset_match"]["name"],
        "severity": e["severity_result"]["severity"], "score": e["severity_result"]["numeric_score"],
    }
    for e in events
])
df["timestamp"] = pd.to_datetime(df["timestamp"])
df = df.sort_values("timestamp")

feedback_summary = get_feedback_summary()
severity_counts = Counter(df["severity"])

# ---------------------------------------------------------------------------
# Olay Grubu Korelasyonu (once hesapla, KPI ve sekmelerde kullanilacak)
# ---------------------------------------------------------------------------
incidents = correlate_incidents(events, time_window_minutes=correlation_window)
multi_incidents = [i for i in incidents if i["event_count"] > 1]

# ---------------------------------------------------------------------------
# Ust Ozet Kartlari (KPI)
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Tehdit Istihbarati (mock) goruntuleme yardimcisi
# ---------------------------------------------------------------------------
def render_threat_intel_html(ip: str) -> str:
    manual_ioc = get_ioc(ip)
    intel = lookup_ip(ip)

    if manual_ioc:
        rep = "Kötü Amaçlı (Manuel)"
        rep_color = REPUTATION_COLORS["Kötü Amaçlı"]
        extra_row = (
            f'<div class="intel-row"><span>Manuel Not</span><span>{manual_ioc["reason"]}</span></div>'
            f'<div class="intel-row"><span>İşaretlenme Tarihi</span><span>{manual_ioc["created_at"][:16].replace("T", " ")}</span></div>'
        )
    else:
        rep = intel["reputation"]
        rep_color = REPUTATION_COLORS.get(rep, ACCENT)
        extra_row = ""

    first_seen = intel["first_seen"] or "—"
    return (
        f'<div class="intel-box">'
        f'<div class="ititle" style="color:{rep_color};">🌐 Tehdit İstihbaratı (Mock)</div>'
        f'<div class="intel-row"><span>IP Adresi</span><span>{ip}</span></div>'
        f'<div class="intel-row"><span>İtibar</span>'
        f'<span class="rep-badge" style="background:{rep_color};">{rep.upper()}</span></div>'
        f'{extra_row}'
        f'<div class="intel-row"><span>Kötüye Kullanım Skoru</span><span>{intel["abuse_score"]}/100</span></div>'
        f'<div class="intel-row"><span>Kategori</span><span>{intel["category"]}</span></div>'
        f'<div class="intel-row"><span>İlk Görülme</span><span>{first_seen}</span></div>'
        f'<div class="intel-row"><span>Rapor Sayısı</span><span>{intel["report_count"]}</span></div>'
        f'<div class="intel-row"><span>Ülke</span><span>{intel["country"]}</span></div>'
        f'</div>'
    )


def kpi_card(label, value, color, sub=""):
    return (
        f'<div class="kpi-card" style="--kpi-color:{color};">'
        f'<div class="kpi-label">{label}</div>'
        f'<div class="kpi-value">{value}</div>'
        f'<div class="kpi-sub">{sub}</div>'
        f'</div>'
    )

kpi_html = '<div class="kpi-row">'
kpi_html += kpi_card("Toplam Olay", len(df), ACCENT, "son 7 gün")
kpi_html += kpi_card(
    "Kritik + Yüksek", severity_counts.get("Kritik", 0) + severity_counts.get("Yuksek", 0),
    SEVERITY_COLORS["Kritik"], "acil inceleme gerektirir",
)
kpi_html += kpi_card("Aktif Olay Grubu", len(multi_incidents), "#8B7CF6", "birden fazla olaydan oluşan vaka")
kpi_html += kpi_card("Düşük", severity_counts.get("Dusuk", 0), SEVERITY_COLORS["Dusuk"], "rutin trafik")
kpi_html += kpi_card(
    "Doğru / Yanlış Alarm", f"{feedback_summary.get('dogru_tespit', 0)} / {feedback_summary.get('yanlis_alarm', 0)}",
    ACCENT, "analist geri bildirimi",
)
kpi_html += '</div>'
st.markdown(kpi_html, unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Ortak Plotly Tema Ayarlari
# ---------------------------------------------------------------------------
PLOTLY_CONFIG = {
    "displaylogo": False,
    "modeBarButtonsToRemove": [
        "select2d", "lasso2d", "autoScale2d",
        "hoverClosestCartesian", "hoverCompareCartesian", "toggleSpikelines",
    ],
}

def theme_fig(fig):
    fig.update_layout(
        paper_bgcolor=PANEL, plot_bgcolor=PANEL,
        font=dict(color=TEXT, family="Inter, sans-serif", size=12),
        margin=dict(l=10, r=10, t=36, b=10),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            font=dict(color=TEXT, family="Inter, sans-serif", size=12),
            title=dict(font=dict(color=TEXT, family="Inter, sans-serif", size=12)),
        ),
        height=300,
        modebar=dict(bgcolor=PANEL_ALT, color=MUTED, activecolor=ACCENT),
        hoverlabel=dict(
            bgcolor=PANEL_ALT, bordercolor=ACCENT,
            font=dict(family="JetBrains Mono, monospace", size=12, color=TEXT),
        ),
    )
    try:
        fig.update_xaxes(gridcolor=BORDER, zerolinecolor=BORDER, color=TEXT)
        fig.update_yaxes(gridcolor=BORDER, zerolinecolor=BORDER, color=TEXT)
    except Exception:
        pass  # choropleth gibi kartezyen ekseni olmayan grafiklerde bu adim atlanir
    return fig

# ---------------------------------------------------------------------------
# Grafik gorunurluk tercihleri - Ayarlar sekmesinden degistirilebilir, varsayilan
# olarak hepsi acik. Genel Gorunum sekmesi her zaman render olmadan once bu
# session_state degerlerinin var oldugundan emin oluyoruz (aksi halde kullanici
# hic Ayarlar sekmesine girmeden Genel Gorunum'e giderse KeyError alinir).
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Grafik gorunurluk tercihleri - Ayarlar sekmesinden degistirilebilir.
# Baslangic degerleri data/ui_settings.json'dan okunur, boylece sayfa
# yenilense (F5) bile secimler kalici kalir - session_state tek basina
# sadece tarayici oturumu boyunca hatirlar, sayfa yenilenince sifirlanir.
# ---------------------------------------------------------------------------
CHART_VISIBILITY_LABELS = {
    "show_anomaly_alert": "⚠️ Anomali Uyarı Banner'ı",
    "show_chart_trend": "Günlük Olay Hacmi ve Kritiklik Dağılımı",
    "show_chart_assets": "En Çok Saldırı Alan Varlıklar",
    "show_chart_mitre": "MITRE ATT&CK Teknik Dağılımı",
    "show_chart_severity": "Kritiklik Seviyesi Dağılımı",
    "show_chart_risky_ips": "En Riskli Kaynak IP'ler",
    "show_chart_geo": "Saldırı Kaynaklarının Coğrafi Dağılımı",
}
_saved_ui_settings = load_ui_settings()
for _k in CHART_VISIBILITY_LABELS:
    if _k not in st.session_state:
        st.session_state[_k] = _saved_ui_settings.get(_k, True)


def _persist_chart_visibility():
    """Checkbox degisince TUM grafik gorunurluk durumunu diske yazar (on_change callback)."""
    current = {k: st.session_state[k] for k in CHART_VISIBILITY_LABELS}
    save_ui_settings(current)

# ---------------------------------------------------------------------------
# Sekmeler
# Not: st.tabs() secili sekmeyi, sekme icindeki herhangi bir widget'a
# (buton, expander, filtre) tiklandiginda ilk sekmeye sifirlayan bilinen
# bir Streamlit kisitina sahiptir. Bunun yerine secimi session_state'te
# tutan, tab gorunumunde stilize edilmis bir radio-buton grubu kullaniyoruz
# - boylece hangi butona/panele tiklanirsa tiklansin secili sekme kalici olur.
# ---------------------------------------------------------------------------
TAB_OPTIONS = [
    "📈 Genel Görünüm", "🔍 Olay Detayları", "🧩 Olay Grupları",
    "🚫 IOC Yönetimi", "📤 Rapor / Export", "⚙️ Ayarlar",
]
if "active_tab" not in st.session_state:
    st.session_state["active_tab"] = TAB_OPTIONS[0]

active_tab = st.radio(
    "Sekme", TAB_OPTIONS, horizontal=True, label_visibility="collapsed", key="active_tab",
)
st.markdown('<div style="margin-top:-6px; margin-bottom:14px; border-bottom:1px solid ' + BORDER + ';"></div>', unsafe_allow_html=True)

if active_tab == TAB_OPTIONS[0]:
    # -------------------------------------------------------------------
    # Grafik Görünürlüğü - katlanabilir panel, varsayilan olarak kapali
    # (grafikler zaten hepsi acik geliyor, panel sadece kapatmak isteyenler icin)
    # -------------------------------------------------------------------
    with st.expander("📊 Grafik Görünürlüğü — göstermek istemediğiniz grafikleri kapatın"):
        vis_cols = st.columns(3)
        for _i, (_key, _label) in enumerate(CHART_VISIBILITY_LABELS.items()):
            with vis_cols[_i % 3]:
                st.checkbox(_label, key=_key, on_change=_persist_chart_visibility)

    # -----------------------------------------------------------------------
    # Istatistiksel anomali tespiti: son gunun olay sayisi, onceki gunlerin
    # ortalamasindan anlamli sekilde sapiyorsa uyari banner'i goster.
    # (AI-NIDS/anomali tespiti mantiginin basitlestirilmis bir versiyonu.)
    # -----------------------------------------------------------------------
    if st.session_state["show_anomaly_alert"]:
        _daily_df = df.copy()
        _daily_df["date"] = _daily_df["timestamp"].dt.normalize()
        _daily_totals = _daily_df.groupby("date").size().sort_index()
        if len(_daily_totals) >= 4:
            _last_count = _daily_totals.iloc[-1]
            _baseline = _daily_totals.iloc[:-1]
            _mean_baseline = _baseline.mean()
            _std_baseline = _baseline.std() if len(_baseline) > 1 else 0
            if _mean_baseline > 0:
                _threshold = _mean_baseline + 2 * _std_baseline if _std_baseline > 0 else _mean_baseline * 1.5
                if _last_count > _threshold and _last_count >= _mean_baseline + 1:
                    _pct = (_last_count - _mean_baseline) / _mean_baseline * 100
                    st.warning(
                        f"⚠️ **Anomali Tespit Edildi**: {_daily_totals.index[-1].strftime('%d %b')} tarihinde "
                        f"**{_last_count} olay** görüldü — önceki günlerin ortalamasının "
                        f"(**{_mean_baseline:.1f} olay/gün**) **%{_pct:.0f} üzerinde**. İncelenmesi önerilir."
                    )

    g1, g2 = st.columns(2)

    with g1:
        if st.session_state["show_chart_trend"]:
            st.markdown("**Günlük Olay Hacmi ve Kritiklik Dağılımı**")
            timeline_df = df.copy()
            # Onemli: .dt.date (python date objesi) yerine .dt.normalize() (datetime64) kullanilir.
            # Aksi halde Plotly x eksenini "kategori" sanip gun etiketlerini otomatik atlayarak
            # gosteriyordu; datetime64 + acik dtick ile HER gun etiketi garanti gorunur.
            timeline_df["date"] = timeline_df["timestamp"].dt.normalize()
            all_dates = pd.date_range(timeline_df["date"].min(), timeline_df["date"].max(), freq="D")
            trend = timeline_df.groupby(["date", "severity"]).size().reset_index(name="count")
            full_index = pd.MultiIndex.from_product([all_dates, SEVERITY_ORDER], names=["date", "severity"])
            trend = trend.set_index(["date", "severity"]).reindex(full_index, fill_value=0).reset_index()
            trend["severity_tr"] = trend["severity"].map(SEVERITY_LABEL_TR)
            fig_trend = px.bar(
                trend, x="date", y="count", color="severity_tr",
                color_discrete_map={SEVERITY_LABEL_TR[k]: v for k, v in SEVERITY_COLORS.items()},
                category_orders={"severity_tr": [SEVERITY_LABEL_TR[k] for k in SEVERITY_ORDER]},
            )
            fig_trend.update_layout(barmode="stack", legend_title_text="Kritiklik")
            fig_trend.update_traces(marker_line_width=0, hovertemplate="%{y} olay<br>%{x|%d %b}<extra>%{fullData.name}</extra>")

            # Gosterilen gun sayisina gore etiket siklaigini otomatik ayarla - aksi halde
            # 30+ gunluk veri de her gun ayri etiket gostermeye calisilinca etiketler
            # ust uste biner ("dip dibe") ve okunmaz hale gelir.
            day_span = len(all_dates)
            if day_span <= 10:
                tick_step_days = 1
            elif day_span <= 20:
                tick_step_days = 2
            elif day_span <= 45:
                tick_step_days = 4
            else:
                tick_step_days = 7
            fig_trend.update_xaxes(
                dtick=86400000 * tick_step_days, tickformat="%d %b", tickangle=-45,
                tickfont=dict(size=10.5),
            )
            st.plotly_chart(theme_fig(fig_trend), use_container_width=True, config=PLOTLY_CONFIG)
            st.caption("Her çubuk bir günü, renkler o gün görülen olayların kritiklik dağılımını gösterir.")

    with g2:
        if st.session_state["show_chart_assets"]:
            st.markdown("**En Çok Saldırı Alan Varlıklar**")
            asset_counts = df["asset_name"].value_counts().reset_index()
            asset_counts.columns = ["asset_name", "count"]
            fig_assets = px.bar(asset_counts, x="count", y="asset_name", orientation="h",
                                 color_discrete_sequence=[ACCENT])
            fig_assets.update_layout(yaxis={"categoryorder": "total ascending"})
            fig_assets.update_traces(hovertemplate="%{y}<br>%{x} olay<extra></extra>")
            st.plotly_chart(theme_fig(fig_assets), use_container_width=True, config=PLOTLY_CONFIG)

    g3, g4 = st.columns(2)

    with g3:
        if st.session_state["show_chart_mitre"]:
            st.markdown("**MITRE ATT&CK Teknik Dağılımı**")
            mitre_flat = [m["technique_name"] for e in events for m in e["mitre"]]
            mitre_counts = Counter(mitre_flat)
            mitre_df = pd.DataFrame(mitre_counts.items(), columns=["technique", "count"]).sort_values("count", ascending=True)
            fig_mitre = px.bar(mitre_df, x="count", y="technique", orientation="h", color_discrete_sequence=["#8B7CF6"])
            fig_mitre.update_traces(hovertemplate="%{y}<br>%{x} olay<extra></extra>")
            st.plotly_chart(theme_fig(fig_mitre), use_container_width=True, config=PLOTLY_CONFIG)

    with g4:
        if st.session_state["show_chart_severity"]:
            st.markdown("**Kritiklik Seviyesi Dağılımı**")
            sev_df = pd.DataFrame(severity_counts.items(), columns=["severity", "count"])
            sev_df["severity_tr"] = sev_df["severity"].map(SEVERITY_LABEL_TR)
            fig_sev = px.pie(
                sev_df, names="severity_tr", values="count", hole=0.55, color="severity_tr",
                color_discrete_map={SEVERITY_LABEL_TR[k]: v for k, v in SEVERITY_COLORS.items()},
            )
            fig_sev.update_traces(textfont=dict(color=TEXT), hovertemplate="%{label}<br>%{value} olay (%{percent})<extra></extra>")
            st.plotly_chart(theme_fig(fig_sev), use_container_width=True, config=PLOTLY_CONFIG)

    if st.session_state["show_chart_risky_ips"]:
        st.markdown("**En Riskli Kaynak IP'ler (Tehdit İstihbaratı Skoru)**")
        unique_src_ips = df["src_ip"].unique().tolist()
        intel_rows = []
        for ip in unique_src_ips:
            intel = lookup_ip(ip)
            if intel["abuse_score"] > 0:
                intel_rows.append({"ip": ip, "abuse_score": intel["abuse_score"], "category": intel["category"]})
        if intel_rows:
            intel_df = pd.DataFrame(intel_rows).sort_values("abuse_score", ascending=True)
            fig_intel = px.bar(
                intel_df, x="abuse_score", y="ip", orientation="h", color="abuse_score",
                color_continuous_scale=["#FFD23F", "#FF3B5C"], range_color=[0, 100],
                hover_data={"category": True, "abuse_score": True},
            )
            fig_intel.update_layout(coloraxis_showscale=False)
            fig_intel.update_traces(hovertemplate="%{y}<br>Skor: %{x}/100<br>%{customdata[0]}<extra></extra>")
            st.plotly_chart(theme_fig(fig_intel), use_container_width=True, config=PLOTLY_CONFIG)
            st.caption("Skor, mock tehdit istihbaratı veritabanındaki kötüye kullanım (abuse) puanını gösterir — gerçek bir sistemde AbuseIPDB/VirusTotal gibi servislerden gelir.")
        else:
            st.info("Bu veri setinde bilinen (dış) kaynak IP'si bulunamadı.")

    if st.session_state["show_chart_geo"]:
        st.markdown("**Saldırı Kaynaklarının Coğrafi Dağılımı**")
        country_counts = Counter()
        internal_count = 0
        for ip in df["src_ip"]:
            c = lookup_ip(ip).get("country")
            if c and c != "-":
                country_counts[c] += 1
            else:
                internal_count += 1
        if country_counts:
            geo_df = pd.DataFrame([
                {
                    "country": c, "name": COUNTRY_NAME_TR.get(c, c), "count": n,
                    "lat": COUNTRY_LATLON.get(c, (0, 0))[0], "lon": COUNTRY_LATLON.get(c, (0, 0))[1],
                }
                for c, n in country_counts.items()
            ]).sort_values("count")

            max_count = geo_df["count"].max()
            # Buyukluk: sayiya oranli ama okunakli kalmasi icin taban+olcek seklinde
            glow_sizes = geo_df["count"] / max_count * 55 + 22
            core_sizes = geo_df["count"] / max_count * 30 + 16

            fig_geo = go.Figure()
            # Dis "glow" katmani - SOC izleme duvari estetigi icin
            fig_geo.add_trace(go.Scattergeo(
                lat=geo_df["lat"], lon=geo_df["lon"], mode="markers",
                marker=dict(size=glow_sizes, color=SEVERITY_COLORS["Kritik"], opacity=0.16, line=dict(width=0)),
                hoverinfo="skip", showlegend=False,
            ))
            # Ana nokta katmani - uzerinde olay sayisi yazili
            fig_geo.add_trace(go.Scattergeo(
                lat=geo_df["lat"], lon=geo_df["lon"], mode="markers+text",
                text=geo_df["count"].astype(str),
                textfont=dict(color=BG, size=12, family="JetBrains Mono, monospace"),
                textposition="middle center",
                marker=dict(size=core_sizes, color=ACCENT, opacity=0.95, line=dict(width=1.5, color=BG)),
                customdata=geo_df["name"],
                hovertemplate="<b>%{customdata}</b><br>%{text} olay<extra></extra>",
                showlegend=False,
            ))
            fig_geo.update_geos(
                bgcolor=PANEL, landcolor=PANEL_ALT, oceancolor=BG, showocean=True,
                showcountries=True, countrycolor=BORDER, showcoastlines=False, showframe=False,
                showland=True, showlakes=False, projection_type="natural earth",
            )
            fig_geo.update_layout(margin=dict(l=0, r=0, t=10, b=0))
            st.plotly_chart(theme_fig(fig_geo).update_layout(height=420), use_container_width=True, config=PLOTLY_CONFIG)
            caption = "Kaynak IP'lerin mock tehdit istihbaratı veritabanındaki ülke bilgisine göre dağılımı — nokta büyüklüğü olay sayısını gösterir."
            if internal_count:
                caption += f" ({internal_count} olay iç ağ kaynaklı olduğu için haritada gösterilmiyor.)"
            st.caption(caption)
        else:
            st.info("Coğrafi veri için bilinen kaynak IP bulunamadı.")

elif active_tab == TAB_OPTIONS[1]:
    search_query = st.text_input(
        "🔎 Ara", placeholder="Senaryo, IP adresi veya varlık adına göre ara (ör. '192.168.1.50' veya 'phishing')",
    )

    _min_date = df["timestamp"].min().date()
    _max_date = df["timestamp"].max().date()
    dcol1, dcol2, dcol3 = st.columns([1, 1, 2])
    with dcol1:
        date_from = st.date_input(
            "Başlangıç Tarihi", value=_min_date, min_value=_min_date, max_value=_max_date,
            key="events_date_from",
        )
    with dcol2:
        date_to = st.date_input(
            "Bitiş Tarihi", value=_max_date, min_value=_min_date, max_value=_max_date,
            key="events_date_to",
        )

    if date_from > date_to:
        st.warning("Başlangıç tarihi, bitiş tarihinden sonra olamaz. Lütfen tarih aralığını düzeltin.")

    filtered_events = [e for e in events if e["severity_result"]["severity"] in severity_filter]
    filtered_events = [
        e for e in filtered_events
        if date_from <= datetime.fromisoformat(e["timestamp"]).date() <= date_to
    ]

    if search_query.strip():
        q = search_query.strip().lower()
        filtered_events = [
            e for e in filtered_events
            if q in e["scenario_name"].lower()
            or q in e["src_ip"].lower()
            or q in e["dst_ip"].lower()
            or q in e["asset_match"]["name"].lower()
        ]

    scol1, scol2 = st.columns([1, 3])
    with scol1:
        sort_option = st.selectbox(
            "Sırala", ["En Yeni Önce", "En Eski Önce", "Kritiklik (Yüksek→Düşük)", "Kritiklik (Düşük→Yüksek)"],
            key="events_sort_option",
        )

    if sort_option == "En Yeni Önce":
        filtered_events.sort(key=lambda e: e["timestamp"], reverse=True)
    elif sort_option == "En Eski Önce":
        filtered_events.sort(key=lambda e: e["timestamp"])
    elif sort_option == "Kritiklik (Yüksek→Düşük)":
        filtered_events.sort(
            key=lambda e: (SEVERITY_ORDER.index(e["severity_result"]["severity"]), e["timestamp"]), reverse=True,
        )
    else:  # Kritiklik (Düşük→Yüksek)
        filtered_events.sort(
            key=lambda e: (SEVERITY_ORDER.index(e["severity_result"]["severity"]), e["timestamp"]),
        )

    _total_after_filters = len(filtered_events)
    if show_only_new and not search_query.strip():
        filtered_events = filtered_events[:20]

    if _total_after_filters == 0:
        st.info("Seçilen filtrelere / arama sorgusuna / tarih aralığına uyan olay yok.")
    elif len(filtered_events) < _total_after_filters:
        st.caption(f"📋 {_total_after_filters} olaydan {len(filtered_events)} tanesi gösteriliyor — hepsini görmek için sol panelden \"Sadece son 20 olayı göster\" kutucuğunu kapatın.")
    else:
        st.caption(f"📋 Toplam {_total_after_filters} olay gösteriliyor.")

    for event in filtered_events:
        sev = event["severity_result"]["severity"]
        sev_color = SEVERITY_COLORS.get(sev, ACCENT)

        st.markdown(
            f'<div class="event-card" style="--sev-color:{sev_color};">'
            f'<div class="event-top">'
            f'<div class="event-title">{event["scenario_name"]} — {event["asset_match"]["name"]}</div>'
            f'<div class="severity-pill" style="--sev-color:{sev_color};">{SEVERITY_LABEL_TR.get(sev, sev).upper()}</div>'
            f'</div>'
            f'<div class="event-meta">{event["timestamp"]} &nbsp;·&nbsp; kaynak {event["src_ip"]} → hedef {event["dst_ip"]} &nbsp;·&nbsp; skor {event["severity_result"]["numeric_score"]}/100</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

        with st.expander("Detayları incele ↓"):
            c1, c2 = st.columns([3, 2])
            with c1:
                st.code(event["raw_log"], language="text")
                st.markdown("**Gerekçe Faktörleri:**")
                for f in event["severity_result"]["reasoning_factors"]:
                    st.markdown(f"- {f}")
                st.markdown("**Olası MITRE ATT&CK Eşleşmesi:**")
                for m in event["mitre"]:
                    st.markdown(f"- `{m['technique_id']}` {m['technique_name']} ({m['tactic']})")

                st.markdown(render_threat_intel_html(event["src_ip"]), unsafe_allow_html=True)

                playbook_actions = get_playbook(event["mitre"])
                playbook_items = "".join(f"<li>{a}</li>" for a in playbook_actions)
                st.markdown(
                    f'<div class="playbook-box"><div class="ptitle">📋 Önerilen Aksiyon (Playbook)</div>'
                    f'<ul style="margin:0; padding-left:18px;">{playbook_items}</ul></div>',
                    unsafe_allow_html=True,
                )

            with c2:
                analyze_key = f"analyze_{event['id']}"
                if st.button("🤖 LLM ile Analiz Et / Özetle", key=analyze_key):
                    with st.spinner("LLM analiz ediyor... (ilk istekte model belleğe yükleniyor olabilir, biraz sürebilir)"):
                        result = analyze_event(event, event["severity_result"], events_raw, model=model_choice)
                        st.session_state[f"result_{event['id']}"] = result

                result = st.session_state.get(f"result_{event['id']}")
                if result:
                    st.markdown("**🧠 LLM Analizi:**")
                    if result["llm_response"].startswith("[HATA]"):
                        st.error(result["llm_response"])
                    else:
                        st.info(result["llm_response"])
                    if result["similar_events"]:
                        st.markdown("**Benzer Geçmiş Olaylar:**")
                        for s in result["similar_events"]:
                            st.markdown(f"- {s['timestamp']} — {s['scenario_name']} (src: {s['src_ip']})")

                st.markdown("**Analist Geri Bildirimi:**")
                fb_col1, fb_col2 = st.columns(2)
                existing_fb = get_feedback_for_event(event["id"])
                if existing_fb:
                    label_tr = FEEDBACK_LABEL_TR.get(existing_fb[0], existing_fb[0])
                    st.caption(f"Kayıtlı geri bildirim: {label_tr} ({existing_fb[1]})")
                with fb_col1:
                    if st.button("✅ Doğru Tespit", key=f"fb_true_{event['id']}"):
                        save_feedback(event["id"], "dogru_tespit")
                        st.success("Kaydedildi.")
                        st.rerun()
                with fb_col2:
                    if st.button("❌ Yanlış Alarm", key=f"fb_false_{event['id']}"):
                        save_feedback(event["id"], "yanlis_alarm")
                        st.success("Kaydedildi.")
                        st.rerun()

elif active_tab == TAB_OPTIONS[2]:
    st.markdown(
        f'<div style="font-size:12.5px; color:{MUTED}; margin-bottom:10px;">'
        f'Aynı kaynak IP\'den, seçtiğiniz zaman penceresi ({correlation_window} dk) içinde gelen olaylar '
        f'tek bir olay grubu altında birleştirilir — gerçek SIEM sistemlerindeki "offense/case" kavramına benzer şekilde.</div>',
        unsafe_allow_html=True,
    )

    inc_scol1, inc_scol2 = st.columns([1, 3])
    with inc_scol1:
        inc_sort_option = st.selectbox(
            "Sırala",
            ["Kritiklik (Varsayılan)", "Olay Sayısı (Çoktan Aza)", "En Yeni Önce", "En Eski Önce"],
            key="incidents_sort_option",
        )

    incidents_sorted = list(incidents)  # correlate_incidents() zaten kritiklik+olay sayisina gore sirali dondurur
    if inc_sort_option == "Olay Sayısı (Çoktan Aza)":
        incidents_sorted.sort(key=lambda i: i["event_count"], reverse=True)
    elif inc_sort_option == "En Yeni Önce":
        incidents_sorted.sort(key=lambda i: i["last_seen"], reverse=True)
    elif inc_sort_option == "En Eski Önce":
        incidents_sorted.sort(key=lambda i: i["first_seen"])
    # "Kritiklik (Varsayılan)" secilirse hicbir sey yapmadan orijinal sirayi koru

    hide_singletons = st.checkbox(
        "Sadece birden fazla olaydan oluşan olay gruplarını göster (tekil olayları gizle)",
        value=False, key="hide_singleton_incidents",
    )
    if hide_singletons:
        incidents_sorted = [i for i in incidents_sorted if i["event_count"] > 1]

    _total_incidents = len(incidents_sorted)
    incidents_shown = incidents_sorted[:100]

    if _total_incidents == 0:
        st.info("Henüz olay grubu oluşmadı.")
    elif _total_incidents > len(incidents_shown):
        st.caption(f"📋 {_total_incidents} olay grubundan ilk {len(incidents_shown)} tanesi gösteriliyor.")
    else:
        st.caption(f"📋 Toplam {_total_incidents} olay grubu gösteriliyor.")

    for inc in incidents_shown:
        sev = inc["max_severity"]
        sev_color = SEVERITY_COLORS.get(sev, ACCENT)
        is_multi = inc["event_count"] > 1
        badge = "🧩 KORELE OLAY GRUBU" if is_multi else "TEKİL OLAY"

        st.markdown(
            f'<div class="event-card" style="--sev-color:{sev_color};">'
            f'<div class="event-top">'
            f'<div class="event-title">{inc["incident_id"]} — kaynak {inc["src_ip"]} ({inc["event_count"]} olay)</div>'
            f'<div class="severity-pill" style="--sev-color:{sev_color};">{SEVERITY_LABEL_TR.get(sev, sev).upper()}</div>'
            f'</div>'
            f'<div class="event-meta">{badge} &nbsp;·&nbsp; {inc["first_seen"]} → {inc["last_seen"]} &nbsp;·&nbsp; hedeflenen varlıklar: {", ".join(inc["targeted_assets"])}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )
        with st.expander(f"Olay grubu detayını incele ↓ ({inc['event_count']} olay)"):
            for ev in inc["events"]:
                ev_sev = ev["severity_result"]["severity"]
                st.markdown(
                    f"- `{ev['timestamp']}` **{ev['scenario_name']}** → {ev['asset_match']['name']} "
                    f"({SEVERITY_LABEL_TR.get(ev_sev, ev_sev)})"
                )
            all_mitre = {m["technique_id"]: m for e in inc["events"] for m in e["mitre"]}
            st.markdown(render_threat_intel_html(inc["src_ip"]), unsafe_allow_html=True)
            playbook_actions = get_playbook(list(all_mitre.values()))
            playbook_items = "".join(f"<li>{a}</li>" for a in playbook_actions)
            st.markdown(
                f'<div class="playbook-box"><div class="ptitle">📋 Olay Grubu için Önerilen Aksiyon</div>'
                f'<ul style="margin:0; padding-left:18px;">{playbook_items}</ul></div>',
                unsafe_allow_html=True,
            )

elif active_tab == TAB_OPTIONS[3]:
    st.markdown(
        f'<div style="font-size:12.5px; color:{MUTED}; margin-bottom:10px;">'
        f'Statik tehdit istihbaratı veritabanında (threat_intel.py) olmayan bir IP\'yi burada '
        f'manuel olarak kötü niyetli işaretleyebilirsiniz. İşaretlenen IP\'ler, olay ve olay '
        f'grubu detaylarındaki "Tehdit İstihbaratı" kutusunda otomatik olarak gösterilir.</div>',
        unsafe_allow_html=True,
    )

    with st.form("add_ioc_form", clear_on_submit=True):
        fc1, fc2 = st.columns([1, 2])
        with fc1:
            new_ioc_ip = st.text_input("IP Adresi", placeholder="ör. 203.0.113.5")
        with fc2:
            new_ioc_reason = st.text_input("Gerekçe", placeholder="ör. Müşteri raporunda kötüye kullanım tespit edildi")
        submitted = st.form_submit_button("➕ IOC Olarak Ekle")
        if submitted:
            if new_ioc_ip.strip():
                add_ioc(new_ioc_ip.strip(), new_ioc_reason.strip() or "Belirtilmedi")
                st.success(f"{new_ioc_ip} manuel IOC listesine eklendi.")
                st.rerun()
            else:
                st.warning("Lütfen bir IP adresi girin.")

    st.markdown("---")
    st.markdown(f"**Manuel IOC Listesi**")
    current_iocs = list_iocs()
    if not current_iocs:
        st.info("Henüz manuel olarak eklenmiş bir IOC yok.")
    else:
        for ioc in current_iocs:
            ic1, ic2, ic3, ic4 = st.columns([2, 3, 2, 1])
            ic1.markdown(f"`{ioc['ip']}`")
            ic2.markdown(ioc["reason"])
            ic3.caption(ioc["created_at"][:16].replace("T", " "))
            with ic4:
                if st.button("🗑️", key=f"del_ioc_{ioc['ip']}"):
                    remove_ioc(ioc["ip"])
                    st.rerun()

elif active_tab == TAB_OPTIONS[4]:
    st.markdown("**Tüm olayları CSV olarak indir**")
    csv_bytes = df.to_csv(index=False).encode("utf-8-sig")
    st.download_button(
        "⬇ CSV olarak indir (tüm olaylar)", data=csv_bytes,
        file_name="mini_soc_olaylar.csv", mime="text/csv",
    )

    st.markdown("**Olay Gruplarını CSV olarak indir**")
    inc_rows = [
        {
            "incident_id": i["incident_id"], "src_ip": i["src_ip"], "event_count": i["event_count"],
            "max_severity": SEVERITY_LABEL_TR.get(i["max_severity"], i["max_severity"]),
            "first_seen": i["first_seen"], "last_seen": i["last_seen"],
            "targeted_assets": ", ".join(i["targeted_assets"]),
        }
        for i in incidents
    ]
    inc_csv_bytes = pd.DataFrame(inc_rows).to_csv(index=False).encode("utf-8-sig")
    st.download_button(
        "⬇ CSV olarak indir (olay grupları)", data=inc_csv_bytes,
        file_name="mini_soc_olay_gruplari.csv", mime="text/csv",
    )

    st.markdown("---")

    top_assets_counts = df["asset_name"].value_counts().head(5)
    top_mitre_flat = [m["technique_name"] for e in events for m in e["mitre"]]
    top_mitre_counts = Counter(top_mitre_flat).most_common(5)

    exec_stats = {
        "total_events": len(df),
        "sev_kritik": severity_counts.get("Kritik", 0),
        "sev_yuksek": severity_counts.get("Yuksek", 0),
        "sev_orta": severity_counts.get("Orta", 0),
        "sev_dusuk": severity_counts.get("Dusuk", 0),
        "active_incidents": len(multi_incidents),
        "feedback_true": feedback_summary.get("dogru_tespit", 0),
        "feedback_false": feedback_summary.get("yanlis_alarm", 0),
        "top_assets": ", ".join(f"{a} ({c})" for a, c in top_assets_counts.items()),
        "top_assets_rows": list(top_assets_counts.items()),
        "top_mitre": ", ".join(f"{t} ({c})" for t, c in top_mitre_counts),
        "top_mitre_rows": top_mitre_counts,
    }

    st.markdown("**📊 Çok Sekmeli Excel Raporu**")
    st.caption(
        "Özet, Olaylar, Olay Grupları ve (varsa) IOC Listesi'ni tek bir biçimlendirilmiş "
        ".xlsx dosyasında birleştirir — kritiklik seviyesine göre renklendirilmiş satırlar içerir."
    )
    excel_events_rows = [
        {
            "id": e["id"], "timestamp": e["timestamp"], "scenario": e["scenario_name"],
            "src_ip": e["src_ip"], "dst_ip": e["dst_ip"], "asset_name": e["asset_match"]["name"],
            "severity_tr": SEVERITY_LABEL_TR.get(e["severity_result"]["severity"], e["severity_result"]["severity"]),
            "severity_raw": e["severity_result"]["severity"],
            "score": e["severity_result"]["numeric_score"],
        }
        for e in sorted(events, key=lambda e: e["timestamp"], reverse=True)
    ]
    excel_bytes = build_excel_report_bytes(exec_stats, excel_events_rows, incidents, list_iocs())
    st.download_button(
        "⬇ Excel Raporu Olarak İndir (.xlsx)", data=excel_bytes,
        file_name="mini_soc_raporu.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )

    st.markdown("---")
    st.markdown("**📋 Yönetici Özet Raporu (Word)**")
    st.caption(
        "LLM, aşağıdaki dönem istatistiklerini yorumlayarak üst yönetime sunulabilecek "
        "kısa bir durum özeti yazar; sayıların kendisi sistem tarafından hesaplanır, LLM sayı uydurmaz."
    )

    if st.button("🤖 Yönetici Özeti Oluştur (LLM)"):
        with st.spinner("LLM yönetici özeti hazırlıyor... (ilk istekte biraz sürebilir)"):
            summary_text = generate_weekly_summary(exec_stats, model=model_choice)
            st.session_state["exec_summary_text"] = summary_text

    exec_summary_text = st.session_state.get("exec_summary_text")
    if exec_summary_text:
        if exec_summary_text.startswith("[HATA]"):
            st.error(exec_summary_text)
        else:
            st.info(exec_summary_text)

        docx_bytes = build_executive_docx_bytes(exec_stats, incidents, exec_summary_text)
        st.download_button(
            "⬇ Word Raporu Olarak İndir (.docx)", data=docx_bytes,
            file_name="mini_soc_yonetici_ozeti.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
    else:
        st.caption("Rapor oluşturmak için yukarıdaki butona basın. LLM olmadan da sayısal verilerle bir Word raporu indirebilirsiniz:")
        docx_bytes_no_llm = build_executive_docx_bytes(exec_stats, incidents, "")
        st.download_button(
            "⬇ Word Raporu İndir (yalnızca istatistikler, LLM'siz)", data=docx_bytes_no_llm,
            file_name="mini_soc_yonetici_ozeti.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )


    st.markdown(
        f'<div style="font-family:\'JetBrains Mono\',monospace; font-size:11px; color:{MUTED}; margin-top:18px;">'
        f'Mini-SOC Copilot — Mock veri + kural tabanlı skorlama + olay grubu korelasyonu + statik playbook + Ollama LLM analizi.</div>',
        unsafe_allow_html=True,
    )

elif active_tab == TAB_OPTIONS[5]:
    # -------------------------------------------------------------------
    # Hesap
    # -------------------------------------------------------------------
    st.markdown('<div class="section-title">👤 Hesap</div>', unsafe_allow_html=True)
    if is_auth_configured() and st.user.is_logged_in:
        acc_col1, acc_col2 = st.columns([3, 1])
        with acc_col1:
            st.markdown(f"**{st.user.get('name') or st.user.get('email')}**")
            if st.user.get("email"):
                st.caption(st.user.get("email"))
        with acc_col2:
            if st.button("🚪 Çıkış Yap", key="settings_logout_btn"):
                st.logout()
    else:
        st.info("Giriş sistemi yapılandırılmamış (bkz. `auth.py`).")

    st.markdown("---")

    # -------------------------------------------------------------------
    # Veri Kaynağı (Mock / QRadar)
    # -------------------------------------------------------------------
    st.markdown('<div class="section-title">🗄️ Veri Kaynağı</div>', unsafe_allow_html=True)
    st.caption(
        "Bu sürümde dashboard HER ZAMAN mock veriyi (data/logs.jsonl) kullanır. "
        "QRadar entegrasyonu mimari olarak hazırdır (`qradar_client.py`) ancak "
        "geçerli bir QRadar lisansı/instance'ı olmadığı için aktif değildir — "
        "aşağıdan sadece bağlantı testi yapabilirsiniz."
    )
    data_source = st.radio(
        "Aktif veri kaynağı", ["Mock Veri (Varsayılan)", "QRadar (Deneysel — Bağlı Değil)"],
        index=0, horizontal=True,
    )
    if data_source.startswith("QRadar"):
        st.warning(
            "⚠️ QRadar veri kaynağı seçili olsa bile, geçerli bir lisans/instance "
            "bulunmadığı için dashboard mock veriyi göstermeye devam ediyor."
        )
        qr_col1, qr_col2 = st.columns(2)
        with qr_col1:
            qradar_host = st.text_input(
                "QRadar Host", placeholder="https://qradar.ornek-sirket.com",
                key="qradar_host",
            )
        with qr_col2:
            qradar_token = st.text_input(
                "SEC Token", type="password", placeholder="QRadar Authorized Service Token",
                key="qradar_token",
            )
        if st.button("🔌 Bağlantıyı Test Et"):
            if not qradar_host or not qradar_token:
                st.error("Host ve token alanlarının ikisi de doldurulmalı.")
            else:
                with st.spinner("QRadar'a bağlanılıyor..."):
                    try:
                        client = QRadarClient(host=qradar_host, token=qradar_token)
                        result = client.test_connection()
                        st.success(f"Bağlantı başarılı: {result['data']}")
                    except QRadarConnectionError as e:
                        st.error(f"Bağlantı başarısız: {e}")

    st.markdown("---")

    # -------------------------------------------------------------------
    # Gercek Zamanli Syslog Alimi
    # -------------------------------------------------------------------
    st.markdown('<div class="section-title">🎧 Gerçek Zamanlı Syslog Alımı</div>', unsafe_allow_html=True)
    st.caption(
        "Diğer veri kaynaklarından farklı olarak bu özellik gerçekten çalışır: bir ağ "
        "cihazı (router, firewall, Linux sunucu) bu makinenin IP'sine syslog gönderecek "
        "şekilde ayarlanırsa, gelen mesajlar otomatik olarak ayrıştırılıp analiz "
        "zincirinden geçirilir. Gerçek bir kaynağınız yoksa, aşağıdaki test butonuyla "
        "sahte syslog paketleri göndererek deneyebilirsiniz."
    )

    syslog_port = st.number_input(
        "Dinlenecek UDP portu", min_value=1024, max_value=65535, value=1514, step=1,
        help="514 varsayılan syslog portudur ama <1024 olduğu için yönetici/root yetkisi "
             "ister. Kolay test için 1514 önerilir.",
        key="syslog_port",
    )

    syslog_enabled = st.checkbox("Syslog dinleyicisini başlat", value=False, key="syslog_enabled")

    if syslog_enabled:
        listener = get_syslog_listener(syslog_port)
        if listener.is_healthy:
            st.success(f"🟢 Dinleyici aktif — 0.0.0.0:{syslog_port} — şu ana kadar {listener.received_count} mesaj alındı.")
        elif listener.last_error:
            st.error(f"🔴 Dinleyici başlatılamadı: {listener.last_error}")
            if "Permission" in (listener.last_error or "") or "Access" in (listener.last_error or ""):
                st.caption("Bu genelde 1024'ten küçük bir port seçildiğinde olur — 1514 gibi bir port deneyin.")
        else:
            st.warning("Dinleyici başlatılıyor...")

        st.markdown("**Test için sahte syslog paketi gönder**")
        test_count = st.slider("Kaç test mesajı gönderilsin?", 1, 20, 5, key="syslog_test_count")
        if st.button("📨 Test Syslog Paketleri Gönder"):
            sent = send_test_syslog_packets(port=syslog_port, count=test_count)
            st.success(f"{sent} test mesajı 127.0.0.1:{syslog_port} adresine gönderildi. Birkaç saniye sonra sayfayı yenileyin.")
    else:
        st.info("Syslog dinleyicisi kapalı. Başlatmak için yukarıdaki kutucuğu işaretleyin.")

    st.markdown("---")
    st.caption(
        "Not: Grafik görünürlük ayarları artık \"📈 Genel Görünüm\" sekmesinin en üstünde "
        "yer alıyor (\"📊 Grafik Görünürlüğü\" paneli)."
    )
    st.caption("Mini-SOC Copilot — Ayarlar sekmesi. Değişiklikler anında uygulanır, kaydetmeye gerek yoktur.")
