"""
QRadar REST API istemcisi.

ONEMLI: Bu modul mimari olarak HAZIRDIR ancak dashboard tarafindan VARSAYILAN
OLARAK KULLANILMAZ. Gecerli bir QRadar lisansi/instance'i olmadigi icin
dashboard her zaman mock veriyi (data/logs.jsonl) kullanmaya devam eder.

Bu dosyanin amaci: "gercek bir QRadar'a nasil baglanilirdi" sorusuna somut,
calisan bir cevap vermek ve gelecekte gercek bir lisans temin edildiginde
entegrasyonun ekstra bir tasarim gerektirmeden devreye alinabilmesini
saglamaktir (Settings sekmesinden "Bağlantıyı Test Et" ile denenebilir).

Gercek kullanim (gecerli bir QRadar instance'i olsaydi):
    client = QRadarClient(host="https://qradar.ornek-sirket.com", token="SEC-TOKEN-BURAYA")
    client.test_connection()                          # baglanti dogrulama
    offenses = client.fetch_offenses(limit=50)         # korelasyonlu vakalar
    events = client.fetch_events_aql(                  # ham event sorgusu (AQL)
        "SELECT * FROM events LAST 1 HOURS"
    )

QRadar REST API dokumantasyonu: https://www.ibm.com/docs/en/qradar-common
"""

import time
import requests


class QRadarConnectionError(Exception):
    """QRadar'a baglanirken veya sorgu yaparken olusan hatalari sarmalar."""
    pass


class QRadarClient:
    def __init__(self, host: str, token: str, verify_ssl: bool = True, api_version: str = "20.0"):
        """
        host: QRadar konsolunun taban URL'si, ör. "https://qradar.ornek-sirket.com"
        token: QRadar'da olusturulmus bir "Authorized Service Token" (SEC token)
        verify_ssl: Kendinden imzali sertifika kullanan test ortamlarinda False yapilabilir
        api_version: QRadar REST API surumu (ör. "20.0")
        """
        self.host = host.rstrip("/")
        self.token = token
        self.verify_ssl = verify_ssl
        self.headers = {
            "SEC": token,
            "Version": api_version,
            "Accept": "application/json",
        }

    def test_connection(self) -> dict:
        """
        QRadar'a basit bir istek atarak baglantiyi ve kimlik dogrulamayi
        dogrular. Basarili olursa QRadar surum/sistem bilgisini dondurur.
        """
        url = f"{self.host}/api/system/about"
        try:
            resp = requests.get(url, headers=self.headers, verify=self.verify_ssl, timeout=10)
            resp.raise_for_status()
            return {"success": True, "data": resp.json()}
        except requests.exceptions.ConnectionError:
            raise QRadarConnectionError(
                "QRadar sunucusuna bağlanılamadı. Host adresini ve ağ erişimini "
                "(VPN, firewall, DNS) kontrol edin."
            )
        except requests.exceptions.Timeout:
            raise QRadarConnectionError("QRadar bağlantısı zaman aşımına uğradı (10 sn).")
        except requests.exceptions.HTTPError as e:
            status = getattr(e.response, "status_code", "?")
            if status == 401:
                raise QRadarConnectionError("Kimlik doğrulama başarısız — SEC token geçersiz veya süresi dolmuş.")
            raise QRadarConnectionError(f"QRadar HTTP hatası ({status}): {e}")
        except Exception as e:
            raise QRadarConnectionError(f"Beklenmeyen hata: {e}")

    def fetch_offenses(self, limit: int = 50) -> list:
        """
        QRadar'daki "Offense" (korelasyon motorunun urettigi vaka) listesini
        ceker. Bizim incident_correlator.py'deki "olay grubu" kavraminin
        QRadar'daki gercek karsiligi budur.
        """
        url = f"{self.host}/api/siem/offenses"
        params = {"Range": f"items=0-{max(limit - 1, 0)}"}
        resp = requests.get(url, headers=self.headers, params=params, verify=self.verify_ssl, timeout=30)
        resp.raise_for_status()
        return resp.json()

    def fetch_events_aql(self, aql_query: str, poll_interval: float = 1.5, timeout: int = 60) -> list:
        """
        QRadar'in Ariel arama motoruyla bir AQL (Ariel Query Language) sorgusu
        calistirir. QRadar'da event sorgulari ASENKRON calisir: once arama
        baslatilir (search_id alinir), sonra sonuc hazir olana kadar durum
        sorgulanir, en son sonuclar cekilir.

        ornek aql_query: "SELECT sourceip, destinationip, eventname FROM events "
                          "LAST 1 HOURS"
        """
        start_url = f"{self.host}/api/ariel/searches"
        resp = requests.post(
            start_url, headers=self.headers, data={"query_expression": aql_query},
            verify=self.verify_ssl, timeout=15,
        )
        resp.raise_for_status()
        search_id = resp.json()["search_id"]

        status_url = f"{self.host}/api/ariel/searches/{search_id}"
        waited = 0.0
        while waited < timeout:
            status_resp = requests.get(status_url, headers=self.headers, verify=self.verify_ssl, timeout=15)
            status_resp.raise_for_status()
            if status_resp.json().get("status") == "COMPLETED":
                break
            time.sleep(poll_interval)
            waited += poll_interval
        else:
            raise QRadarConnectionError("Ariel araması zaman aşımına uğradı.")

        results_url = f"{self.host}/api/ariel/searches/{search_id}/results"
        results_resp = requests.get(results_url, headers=self.headers, verify=self.verify_ssl, timeout=30)
        results_resp.raise_for_status()
        return results_resp.json().get("events", [])
