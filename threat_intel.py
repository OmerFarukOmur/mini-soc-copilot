"""
Mock Tehdit İstihbaratı (Threat Intelligence) modülü.
Gerçek SOC panellerinde analistler şüpheli bir IP gördüğünde AbuseIPDB,
VirusTotal, Shodan gibi servislere sorup "bu IP daha önce kaç kez kötüye
kullanılmış, hangi kategoride" bilgisini alır. Burada gerçek bir API'ye
bağlanmak yerine, sabit ve tutarlı bir mock veritabanı kullanıyoruz —
böylece internet bağlantısı/API anahtarı gerekmeden aynı deneyim simüle
edilir.

mock_data_generator.py da saldırgan IP havuzunu buradan alır, böylece
üretilen loglar ile tehdit istihbaratı verisi hep tutarlı kalır.
"""

THREAT_INTEL_DB = {
    "45.153.160.2": {
        "reputation": "Kötü Amaçlı", "abuse_score": 92,
        "category": "Kaba Kuvvet (Brute Force) / Kimlik Bilgisi Hırsızlığı",
        "first_seen": "2025-11-02", "report_count": 134, "country": "NL",
    },
    "185.220.101.5": {
        "reputation": "Kötü Amaçlı", "abuse_score": 97,
        "category": "Tor Çıkış Düğümü / Anonimleştirme Ağı",
        "first_seen": "2025-09-14", "report_count": 311, "country": "DE",
    },
    "103.75.201.4": {
        "reputation": "Şüpheli", "abuse_score": 61,
        "category": "Port Tarama / Keşif Aktivitesi",
        "first_seen": "2026-01-20", "report_count": 47, "country": "SG",
    },
    "192.42.116.16": {
        "reputation": "Kötü Amaçlı", "abuse_score": 88,
        "category": "Fidye Yazılımı C2 Altyapısı",
        "first_seen": "2025-12-05", "report_count": 203, "country": "US",
    },
    "141.98.10.55": {
        "reputation": "Şüpheli", "abuse_score": 54,
        "category": "Oltalama (Phishing) Altyapısı",
        "first_seen": "2026-02-11", "report_count": 29, "country": "RU",
    },
    "94.102.61.7": {
        "reputation": "Kötü Amaçlı", "abuse_score": 79,
        "category": "Botnet Üyesi / DDoS Kaynağı",
        "first_seen": "2025-10-30", "report_count": 96, "country": "NL",
    },
    "5.188.206.18": {
        "reputation": "Şüpheli", "abuse_score": 43,
        "category": "Otomatikleştirilmiş Tarayıcı (Scanner)",
        "first_seen": "2026-03-01", "report_count": 18, "country": "RU",
    },
    "89.248.165.74": {
        "reputation": "Kötü Amaçlı", "abuse_score": 85,
        "category": "SQL Enjeksiyonu Denemeleri / Web Saldırganı",
        "first_seen": "2025-11-22", "report_count": 158, "country": "NL",
    },
}

EXTERNAL_IPS = list(THREAT_INTEL_DB.keys())

# Cografi harita gorselinde kullanilmak uzere ISO alpha-2 -> alpha-3 esleme
COUNTRY_ISO3 = {
    "NL": "NLD", "DE": "DEU", "SG": "SGP", "US": "USA", "RU": "RUS",
}
COUNTRY_NAME_TR = {
    "NL": "Hollanda", "DE": "Almanya", "SG": "Singapur", "US": "ABD", "RU": "Rusya",
}
# Bubble/scatter harita icin ulke merkez koordinatlari (lat, lon).
# Kucuk ulkeler (ör. Singapur) choropleth'te neredeyse gorunmez oldugu icin
# renk-dolgulu harita yerine buyuklugu sayiya gore degisen "bubble" isaretci kullanilir.
COUNTRY_LATLON = {
    "NL": (52.1, 5.3), "DE": (51.2, 10.4), "SG": (1.35, 103.8),
    "US": (39.8, -98.6), "RU": (61.5, 105.3),
}


def lookup_ip(ip: str) -> dict:
    """Verilen IP icin mock tehdit istihbarati kaydini dondurur.
    Bilinmeyen/dahili IP'ler icin notr bir sonuc doner."""
    return THREAT_INTEL_DB.get(ip, {
        "reputation": "Bilinmiyor / Dahili",
        "abuse_score": 0,
        "category": "Kayıt yok (muhtemelen iç ağ kaynağı)",
        "first_seen": None,
        "report_count": 0,
        "country": "-",
    })
