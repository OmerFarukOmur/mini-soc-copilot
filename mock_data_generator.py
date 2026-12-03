"""
Mock veri ureticisi: CEF/LEEF formatinda log satirlari ve RUF/RUA (DMARC) tarzi XML
raporlari uretir. Gercek QRadar/mail sunucusu gerektirmez.

Kullanim:
    python mock_data_generator.py --count 20
"""

import json
import random
import argparse
from datetime import datetime, timedelta
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"
LOG_FILE = DATA_DIR / "logs.jsonl"
ASSETS_FILE = DATA_DIR / "assets.json"

with open(ASSETS_FILE, "r", encoding="utf-8") as f:
    ASSETS = json.load(f)

ASSET_IPS = list(ASSETS.keys())

ATTACK_SCENARIOS = [
    {
        "name": "SSH Kaba Kuvvet (Brute Force) Denemesi",
        "cef": "CEF:0|Fortinet|FortiGate|7.0|100201|SSH Brute Force Attempt|8|src={src} dst={dst} spt=22 dpt=22 proto=TCP msg=Multiple failed login attempts detected",
        "keywords": "brute force unauthorized login",
    },
    {
        "name": "Port Tarama Aktivitesi",
        "cef": "CEF:0|Cisco|ASA|9.1|106023|Port Scan Detected|5|src={src} dst={dst} spt=443 dpt=0-65535 proto=TCP msg=Sequential port scan detected from external host",
        "keywords": "port scan reconnaissance",
    },
    {
        "name": "SQL Enjeksiyonu Denemesi",
        "cef": "CEF:0|F5|BIG-IP ASM|16.1|200100|SQL Injection Attempt|9|src={src} dst={dst} spt=51422 dpt=443 proto=TCP msg=SQL injection pattern detected in HTTP request payload",
        "keywords": "sql injection",
    },
    {
        "name": "Oltalama (Phishing) E-postası Tespiti",
        "cef": "CEF:0|Proofpoint|EmailGateway|5.2|300110|Phishing Email Detected|7|src={src} dst={dst} msg=Email flagged for phishing indicators, suspicious link to credential harvesting page",
        "keywords": "phishing",
    },
    {
        "name": "Anormal Veri Transferi (Veri Sızıntısı Şüphesi)",
        "cef": "CEF:0|PaloAlto|PA-5220|10.2|400220|Large Outbound Data Transfer|8|src={src} dst={dst} spt=443 dpt=443 proto=TCP msg=Unusual large data transfer to external IP outside business hours",
        "keywords": "data exfiltration",
    },
    {
        "name": "Yetkisiz Yönetici Girişi",
        "cef": "CEF:0|Microsoft|WindowsServer|2022|500330|Admin Login Anomaly|9|src={src} dst={dst} msg=Administrator login detected from unusual geographic location outside VPN",
        "keywords": "privilege escalation unauthorized login",
    },
    {
        "name": "DNS Tünelleme Şüphesi",
        "cef": "CEF:0|Zscaler|ZIA|6.0|600410|Suspicious DNS Query Pattern|6|src={src} dst={dst} spt=53 dpt=53 proto=UDP msg=High volume of unusual DNS TXT record queries detected",
        "keywords": "dns tunneling c2",
    },
    {
        "name": "Fidye Yazılımı (Ransomware) Davranış Belirtisi",
        "cef": "CEF:0|CrowdStrike|Falcon|7.1|700500|Ransomware Behavior Detected|10|src={src} dst={dst} msg=Mass file encryption behavior detected, multiple file extension changes in short time window",
        "keywords": "ransomware",
    },
    {
        "name": "Normal Yazıcı Trafiği",
        "cef": "CEF:0|HP|JetDirect|3.0|100010|Print Job Completed|1|src={src} dst={dst} msg=Routine print job completed successfully",
        "keywords": "",
    },
    {
        "name": "Rutin VPN Bağlantısı",
        "cef": "CEF:0|Cisco|AnyConnect|4.10|100020|VPN Session Established|1|src={src} dst={dst} msg=Standard VPN session established for authenticated user",
        "keywords": "",
    },
]

from threat_intel import EXTERNAL_IPS


def random_timestamp(days_back=30):
    delta = timedelta(
        days=random.randint(0, days_back),
        hours=random.randint(0, 23),
        minutes=random.randint(0, 59),
    )
    return (datetime.now() - delta).isoformat()


def generate_log_event():
    scenario = random.choice(ATTACK_SCENARIOS)
    internal_ip = random.choice(ASSET_IPS)
    external_ip = random.choice(EXTERNAL_IPS)

    # Saldiri senaryolarinin buyuk cogunlugunda kaynak disaridandir (gercekci saldirgan
    # profili); sadece kucuk bir oranda kaynak ic agdan gorunur (ör. ele gecirilmis ic
    # hesap). Bu ayrica cografi haritada gorunen kapsamı da artirir.
    if random.random() > 0.15:
        src, dst = external_ip, internal_ip
    else:
        src, dst = internal_ip, external_ip

    raw_log = scenario["cef"].format(src=src, dst=dst)

    event = {
        "id": f"evt-{random.randint(10000,99999)}",
        "timestamp": random_timestamp(),
        "scenario_name": scenario["name"],
        "raw_log": raw_log,
        "keywords": scenario["keywords"],
        "src_ip": src,
        "dst_ip": dst,
        "asset_match": ASSETS.get(internal_ip, {"name": "Bilinmeyen Cihaz", "criticality": "Bilinmiyor", "department": "Bilinmiyor"}),
        "matched_asset_ip": internal_ip,
    }
    return event


def generate_ruf_report(event_id: str):
    """DMARC RUF (Failure Report) tarzinda basitlestirilmis XML uretir."""
    src = random.choice(EXTERNAL_IPS)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>MockMailProvider</org_name>
    <report_id>{event_id}</report_id>
    <date_range>
      <begin>{int(datetime.now().timestamp()) - 3600}</begin>
      <end>{int(datetime.now().timestamp())}</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>sirket.com.tr</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>reject</p>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>{src}</source_ip>
      <count>1</count>
      <policy_evaluated>
        <disposition>reject</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>sirket.com.tr</header_from>
    </identifiers>
  </record>
</feedback>"""


def append_events(count: int = 3, recent: bool = True) -> list:
    """
    Mevcut logs.jsonl dosyasini SIFIRDAN uretmek yerine, uzerine yeni olaylar
    EKLER. `recent=True` ise yeni olaylarin zaman damgasi "simdi"ye yakin
    (son birkac dakika icinde) olur - dashboard'daki canli simulasyon modu
    tam olarak bunu kullanir: her otomatik yenileme dongusunde birkac yeni
    "az once gelmis" olay eklenir.
    """
    DATA_DIR.mkdir(exist_ok=True)
    new_events = []
    for _ in range(count):
        e = generate_log_event()
        if recent:
            e["timestamp"] = (datetime.now() - timedelta(seconds=random.randint(0, 90))).isoformat()
        new_events.append(e)

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        for e in new_events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")

    return new_events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=60, help="Üretilecek log/olay sayısı")
    parser.add_argument(
        "--append", action="store_true",
        help="Mevcut logs.jsonl dosyasinin uzerine yazmak yerine, uzerine yeni olaylar ekler.",
    )
    args = parser.parse_args()

    DATA_DIR.mkdir(exist_ok=True)

    if args.append:
        new_events = append_events(count=args.count, recent=True)
        print(f"{len(new_events)} yeni log olayı MEVCUT veriye EKLENDİ -> {LOG_FILE}")
        return

    events = [generate_log_event() for _ in range(args.count)]
    events.sort(key=lambda e: e["timestamp"])

    with open(LOG_FILE, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")

    # Birkac tane de RUF XML raporu uret (ayri dosyalar olarak)
    ruf_dir = DATA_DIR / "ruf_reports"
    ruf_dir.mkdir(exist_ok=True)
    ruf_count = max(3, args.count // 10)
    for i in range(ruf_count):
        report_id = f"ruf-{random.randint(1000,9999)}"
        xml_content = generate_ruf_report(report_id)
        with open(ruf_dir / f"{report_id}.xml", "w", encoding="utf-8") as f:
            f.write(xml_content)

    print(f"{len(events)} log olayı üretildi -> {LOG_FILE}")
    print(f"{ruf_count} RUF XML raporu üretildi -> {ruf_dir}")


if __name__ == "__main__":
    main()
