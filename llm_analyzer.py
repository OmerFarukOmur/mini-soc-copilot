"""
LLM entegrasyon katmani. Varsayilan olarak lokal Ollama (http://localhost:11434) kullanir.
Kurulum (kullanicinin kendi makinesinde):
    1) https://ollama.com adresinden Ollama'yi kur
    2) Terminalde: ollama pull llama3        (veya: ollama pull mistral)
    3) Ollama arka planda calisir durumda olmali (varsayilan port 11434)

Not: Bu script bu sandbox ortaminda CALISTIRILAMAZ (localhost:11434'e erisim yok).
Kod, kullanicinin kendi bilgisayarinda calismak uzere yazilmistir.
"""

import json
import requests
from mitre_mapping import match_mitre

OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "llama3"
DEFAULT_TIMEOUT = 180  # ilk istekte model bellege yuklenirken uzun surebilir

# Bircok model (ozellikle llama3) Turkce istense bile ara sira Ingilizceye kayabiliyor.
# Ollama'nin ayri "system" alanini kullanmak, prompt icine gomulu tek satirlik
# bir talimattan cok daha guvenilir sekilde dil/persona zorluyor.
TURKISH_SYSTEM_PROMPT = (
    "Sen SADECE VE HER ZAMAN TÜRKÇE cevap veren bir SOC (Security Operations Center) "
    "analisti ve danışmanısın. Prompt İngilizce terimler (CEF, MITRE, IP, SOC gibi) "
    "içerse bile, senin ürettiğin TÜM cümleler akıcı ve doğru Türkçe olmalıdır. "
    "Cevabında tek bir İngilizce cümle bile kurma; teknik terimlerin İngilizce "
    "kısaltmalarını (IP, SOC, MITRE, CEF gibi) kullanabilirsin ama açıklama "
    "cümlelerinin tamamı Türkçe olmalıdır."
)


def call_ollama(prompt: str, model: str = DEFAULT_MODEL, timeout: int = DEFAULT_TIMEOUT) -> str:
    """Ollama'nin /api/generate endpoint'ine istek atar, tam metni dondurur."""
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": model, "prompt": prompt, "system": TURKISH_SYSTEM_PROMPT,
                "stream": False,
            },
            timeout=timeout,
        )
        response.raise_for_status()
        data = response.json()
        return data.get("response", "").strip()
    except requests.exceptions.ConnectionError:
        return (
            "[HATA] Ollama'ya bağlanılamadı. Ollama'nın çalıştığından emin olun "
            "(terminalde 'ollama serve' ya da Ollama uygulaması açık olmalı)."
        )
    except requests.exceptions.ReadTimeout:
        return (
            f"[HATA] LLM {timeout} saniye içinde yanıt vermedi (zaman aşımı). "
            "Model ilk çalıştırmada belleğe yükleniyor olabilir; birkaç saniye "
            "bekleyip tekrar deneyin. Daha küçük bir model (ör. phi3) daha hızlı "
            "yanıt verebilir."
        )
    except Exception as e:
        return f"[HATA] LLM çağrısı başarısız: {e}"


def find_similar_events(event: dict, history: list, top_k: int = 3) -> list:
    """
    Hafif RAG: vektor db yerine basit kelime/asset/kaynak-IP ortusmesiyle
    gecmis olaylar arasinda benzerlik skoru hesaplar.
    (Ileride Chroma/FAISS ile gercek embedding tabanli aramaya yukseltilebilir.)
    """
    current_keywords = set((event.get("keywords") or "").split())
    current_src = event.get("src_ip")
    current_asset = event.get("matched_asset_ip")

    scored = []
    for past in history:
        if past.get("id") == event.get("id"):
            continue
        past_keywords = set((past.get("keywords") or "").split())
        overlap = len(current_keywords & past_keywords)
        score = overlap * 2
        if past.get("src_ip") == current_src:
            score += 3
        if past.get("matched_asset_ip") == current_asset:
            score += 1
        if score > 0:
            scored.append((score, past))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [item[1] for item in scored[:top_k]]


def build_prompt(event: dict, severity_result: dict, mitre_matches: list, similar_events: list) -> str:
    similar_text = "Yok"
    if similar_events:
        lines = []
        for s in similar_events:
            lines.append(f"- {s.get('timestamp')} | {s.get('scenario_name')} | src={s.get('src_ip')}")
        similar_text = "\n".join(lines)

    mitre_text = ", ".join(
        f"{m['technique_id']} ({m['technique_name']} - {m['tactic']})" for m in mitre_matches
    )

    prompt = f"""Sen deneyimli bir SOC (Security Operations Center) analistisin.
Aşağıda bir güvenlik log/olay kaydı ve bu olaya ilişkin sistem tarafından önceden
hesaplanmış kritiklik skoru bulunuyor. Senin görevin bu KARARI DEĞİŞTİRMEK DEĞİL,
bu kararı analistin anlayacağı şekilde açıklamak ve özetlemektir.

--- OLAY BİLGİSİ ---
Senaryo: {event.get('scenario_name')}
Zaman: {event.get('timestamp')}
Ham Log: {event.get('raw_log')}
Kaynak IP: {event.get('src_ip')}
Hedef IP: {event.get('dst_ip')}
Hedef Varlık: {event.get('asset_match', {}).get('name')} (Kritiklik: {event.get('asset_match', {}).get('criticality')})

--- SİSTEM TARAFINDAN HESAPLANAN KARAR (değiştirme, sadece açıkla) ---
Kritiklik Seviyesi: {severity_result['severity']}
Sayısal Skor: {severity_result['numeric_score']}/100
Gerekçe Faktörleri: {'; '.join(severity_result['reasoning_factors'])}

--- OLASI MITRE ATT&CK EŞLEŞMESİ ---
{mitre_text}

--- BENZER GEÇMİŞ OLAYLAR ---
{similar_text}

GÖREV: Aşağıdaki formatta, TÜRKÇE ve NET bir şekilde cevap ver:
1) ÖZET: (2 cümleyi geçmeyen, olayın ne olduğunu açıklayan özet)
2) NEDEN BU KRİTİKLİK: (sistemin verdiği kararın neden mantıklı olduğunu 1-2 cümleyle açıklayan gerekçe)
3) ÖNERİLEN AKSİYON: (analistin yapması gereken 1-2 somut adım)
Cevabının tamamını akıcı TÜRKÇE yaz, İngilizce cümle kullanma.
"""
    return prompt


def analyze_event(event: dict, severity_result: dict, history: list, model: str = DEFAULT_MODEL) -> dict:
    mitre_matches = match_mitre(event.get("keywords", "") + " " + event.get("scenario_name", ""))
    similar_events = find_similar_events(event, history)
    prompt = build_prompt(event, severity_result, mitre_matches, similar_events)
    llm_response = call_ollama(prompt, model=model)

    return {
        "event_id": event.get("id"),
        "llm_response": llm_response,
        "mitre_matches": mitre_matches,
        "similar_events": similar_events,
        "prompt_used": prompt,
    }


def build_executive_summary_prompt(stats: dict) -> str:
    """
    stats: dashboard'da hesaplanan ozet istatistikler (toplam olay, kritiklik
    dagilimi, en cok hedeflenen varliklar, en cok gorulen MITRE teknikleri,
    aktif olay gruplari) - LLM'in yorumlayacagi ham sayilar burada, LLM
    sadece bunlari yonetici diline cevirir, yeni sayi uretmez.
    """
    return f"""Sen bir SOC (Security Operations Center) yöneticisisin ve üst yönetime
sunulacak haftalık bir güvenlik durum özeti yazıyorsun. Aşağıda sistem tarafından
hesaplanmış GERÇEK istatistikler var. Bu sayıları DEĞİŞTİRME, sadece yönetimin
anlayacağı, teknik jargondan arındırılmış, öz ve net bir dille yorumla.

--- DÖNEM İSTATİSTİKLERİ ---
Toplam Olay Sayısı: {stats['total_events']}
Kritiklik Dağılımı: Kritik={stats['sev_kritik']}, Yüksek={stats['sev_yuksek']}, Orta={stats['sev_orta']}, Düşük={stats['sev_dusuk']}
Aktif (Birden Fazla Olaydan Oluşan) Olay Grubu Sayısı: {stats['active_incidents']}
En Çok Hedeflenen Varlıklar: {stats['top_assets']}
En Sık Görülen MITRE ATT&CK Teknikleri: {stats['top_mitre']}
Analist Geri Bildirimi: {stats['feedback_true']} Doğru Tespit, {stats['feedback_false']} Yanlış Alarm

GÖREV: Aşağıdaki başlıklarla, TÜRKÇE, kısa ve yönetici diline uygun bir rapor yaz:
1) GENEL DURUM: (bu dönemin güvenlik açısından genel görünümü, 2-3 cümle)
2) DİKKAT ÇEKEN NOKTALAR: (en önemli 2-3 bulgu, madde madde)
3) ÖNERİLER: (yönetimin karar vermesi için 2-3 somut öneri)
Sayıları uydurma, sadece yukarıda verilenleri kullan.
ÖNEMLİ: Cevabının tamamını akıcı TÜRKÇE yaz. Tek bir İngilizce cümle bile kullanma.
"""


def generate_weekly_summary(stats: dict, model: str = DEFAULT_MODEL) -> str:
    prompt = build_executive_summary_prompt(stats)
    return call_ollama(prompt, model=model)


if __name__ == "__main__":
    # Basit test (Ollama'nin calistigi bir makinede calistirilmali)
    test_event = {
        "id": "evt-test",
        "timestamp": "2026-07-12T10:00:00",
        "scenario_name": "Brute Force SSH Denemesi",
        "raw_log": "CEF:0|Fortinet|FortiGate|7.0|100201|SSH Brute Force Attempt|8|src=45.153.160.2 dst=192.168.1.50",
        "keywords": "brute force unauthorized login",
        "src_ip": "45.153.160.2",
        "dst_ip": "192.168.1.50",
        "asset_match": {"name": "İK Veritabanı Sunucusu", "criticality": "Kritik", "department": "İnsan Kaynakları"},
        "matched_asset_ip": "192.168.1.50",
    }
    from anomaly_scorer import score_event
    sev = score_event(test_event)
    result = analyze_event(test_event, sev, history=[])
    print(json.dumps(result, ensure_ascii=False, indent=2))
