"""
Gercek zamanli Syslog dinleyicisi (RFC 3164 tarzi, best-effort ayrıştırma).

Bu modul, Mini-SOC Copilot'u GERCEK bir syslog hedefi haline getirir: bir
router, firewall veya Linux sunucusu bu makinenin IP'sine ve belirlenen
porta syslog gonderecek sekilde ayarlanirsa, gelen mesajlar otomatik olarak
ayristirilip data/logs.jsonl'e eklenir ve dashboard'daki tum analiz
zincirinden (kritiklik skorlama, MITRE eslesmesi, playbook, korelasyon)
mock veriyle AYNI SEKILDE gecer.

Onemli notlar:
- Varsayilan syslog portu 514'tur ancak bu port <1024 oldugu icin Linux/Mac'te
  root, Windows'ta yonetici yetkisi ister. Kolay test icin varsayilan olarak
  1514 kullanilir; gercek bir cihazdan alacaksaniz o cihazin hedef portunu da
  buna gore ayarlamaniz (ya da bu programi yonetici olarak calistirip 514
  kullanmaniz) gerekir.
- UDP kullanilir (syslog'un en yaygin tasima seklidir). Guvenlik duvari/router
  ayarlarinda bu portun acik oldugundan emin olun.
- Ayristirma "best effort"tur: cihazlar RFC 3164/5424'e tam uymayabilir, bu
  yuzden PRI/timestamp/hostname alani bulunamazsa bile HAM mesaj yine de
  event olarak kaydedilir (kayip veri olmaz, sadece alanlar bos kalir).
"""

import json
import random
import re
import socket
import threading
from datetime import datetime
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"
LOG_FILE = DATA_DIR / "logs.jsonl"
ASSETS_FILE = DATA_DIR / "assets.json"

with open(ASSETS_FILE, "r", encoding="utf-8") as f:
    ASSETS = json.load(f)

# Gelen serbest metin syslog mesajini, anomaly_scorer.py'nin anladigi
# standart anahtar kelimelere cevirir - boylece syslog'dan gelen olaylar
# da mock veriyle AYNI kural motorundan (kritiklik skorlama) gecer.
KEYWORD_RULES = [
    ("ransomware", ["ransomware", "encrypted your files", "your files have been encrypted", "wanacry", "lockbit"]),
    ("data exfiltration", ["large outbound transfer", "data exfiltration", "unusual upload"]),
    ("privilege escalation", ["sudo:", "su:", "privilege escalation", "COMMAND=", "added to group sudo", "usermod"]),
    ("sql injection", ["union select", "sql injection", "' or '1'='1", "sqlmap"]),
    ("brute force", ["failed password", "authentication failure", "invalid user", "too many authentication failures"]),
    ("phishing", ["phishing", "credential harvest", "suspicious link"]),
    ("unauthorized login", ["accepted password", "session opened", "new login", "login from unusual location"]),
    ("dns tunneling", ["dns tunnel", "excessive txt query", "suspicious dns query"]),
    ("port scan", ["ufw block", "iptables: ", "port scan", "nmap"]),
    ("reconnaissance", ["reconnaissance", "banner grab"]),
]

SYSLOG_PRI_RE = re.compile(r"^<(\d+)>(.*)$")


def classify_message(message: str) -> str:
    """Serbest metin syslog mesajinda bilinen kaliplari arar, eslesen
    anahtar kelimeleri bosluklu tek bir string olarak dondurur (bos ise
    anomaly_scorer bunu 'rutin trafik' olarak degerlendirir)."""
    msg_lower = message.lower()
    matched = [label for label, patterns in KEYWORD_RULES if any(p in msg_lower for p in patterns)]
    return " ".join(matched)


def parse_syslog_datagram(raw_bytes: bytes, sender_addr: tuple) -> dict:
    """Ham UDP paketini, dashboard'un beklendigi event semasina cevirir."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()

    pri_match = SYSLOG_PRI_RE.match(text)
    message = pri_match.group(2).strip() if pri_match else text

    src_ip = sender_addr[0]
    asset = ASSETS.get(src_ip, {
        "name": "Bilinmeyen Cihaz (Syslog)", "criticality": "Bilinmiyor", "department": "Bilinmiyor",
    })

    return {
        "id": f"syslog-{int(datetime.now().timestamp() * 1000)}-{random.randint(100, 999)}",
        "timestamp": datetime.now().isoformat(),
        "scenario_name": "Syslog Girişi (Gerçek Zamanlı)",
        "raw_log": text,
        "keywords": classify_message(message),
        "src_ip": src_ip,
        "dst_ip": "-",
        "asset_match": asset,
        "matched_asset_ip": src_ip if src_ip in ASSETS else None,
    }


def append_event(event: dict):
    DATA_DIR.mkdir(exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


class SyslogListener(threading.Thread):
    """UDP syslog dinleyicisi. Arka planda (daemon thread) calisir; Streamlit
    tarafinda st.cache_resource ile TEK ORNEK olarak baslatilmasi onerilir
    (aksi halde her script rerun'unda yeni bir dinleyici acilmaya calisilir)."""

    def __init__(self, host: str = "0.0.0.0", port: int = 1514):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.received_count = 0
        self.last_error = None
        self._stop_event = threading.Event()
        self._sock = None

    def run(self):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.host, self.port))
            self._sock.settimeout(1.0)
        except OSError as e:
            self.last_error = str(e)
            return

        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                event = parse_syslog_datagram(data, addr)
                append_event(event)
                self.received_count += 1
            except Exception as e:
                self.last_error = str(e)

        self._sock.close()

    def stop(self):
        self._stop_event.set()

    @property
    def is_healthy(self) -> bool:
        return self.is_alive() and self.last_error is None
