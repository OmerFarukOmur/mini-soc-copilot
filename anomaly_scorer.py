"""
Kural tabanli anomali skorlama motoru.
ONEMLI: Kritiklik karari burada, sayisal ve deterministik kurallarla verilir.
LLM bu karari degil, SADECE bu kararin gerekcesini insan diline cevirir.
Bu ayrim sunumda "kara kutu degil, aciklanabilir sistem" argumanini destekler.
"""

SEVERITY_KEYWORDS = {
    "Yuksek": ["ransomware", "data exfiltration", "privilege escalation", "sql injection"],
    "Orta": ["brute force", "phishing", "unauthorized login", "dns tunneling"],
    "Dusuk": ["port scan", "reconnaissance"],
}

# Kritik asset'lere yonelik saldirilar otomatik bir seviye yukseltilir
CRITICALITY_BOOST = {"Kritik": 2, "Yuksek": 1, "Orta": 0, "Dusuk": 0, "Bilinmiyor": 0}

SEVERITY_ORDER = ["Dusuk", "Orta", "Yuksek", "Kritik"]
SEVERITY_DISPLAY = {"Dusuk": "Düşük", "Orta": "Orta", "Yuksek": "Yüksek", "Kritik": "Kritik"}


def base_severity_from_keywords(keywords: str) -> str:
    kw = (keywords or "").lower()
    if not kw.strip():
        return "Dusuk"
    for level in ["Yuksek", "Orta", "Dusuk"]:
        for word in SEVERITY_KEYWORDS[level]:
            if word in kw:
                return level
    return "Dusuk"


def score_event(event: dict) -> dict:
    """
    Bir log olayini skorlar.
    Donen deger: {severity, numeric_score, reasoning_factors}
    """
    raw_keywords = (event.get("keywords") or "").strip()
    base = base_severity_from_keywords(raw_keywords)
    asset_info = event.get("asset_match", {})
    asset_criticality = asset_info.get("criticality", "Bilinmiyor")

    base_index = SEVERITY_ORDER.index(base)
    boost = CRITICALITY_BOOST.get(asset_criticality, 0)

    # ONEMLI: Asset kritikligi sadece GERCEK bir suphe/saldiri gostergesi
    # (anahtar kelime) varsa seviye yukseltir. Rutin/zararsiz trafik (bos
    # anahtar kelime), sirf kritik bir asset'e dokundu diye yukseltilmez.
    if raw_keywords:
        escalate = 1 if boost >= 1 else (1 if boost >= 2 else 0)
    else:
        escalate = 0
    final_index = min(base_index + escalate, 3)
    final_severity = SEVERITY_ORDER[final_index]

    reasoning_factors = []
    reasoning_factors.append(f"Anahtar kelimeye dayalı temel şiddet düzeyi: {SEVERITY_DISPLAY.get(base, base)}")
    reasoning_factors.append(f"Hedef varlığın kritikliği: {asset_criticality} ({asset_info.get('name', 'Bilinmiyor')})")
    if final_index > base_index:
        reasoning_factors.append("Kritik/Yüksek önemli bir varlık hedef alındığı için seviye yükseltildi")
    elif not raw_keywords:
        reasoning_factors.append("Belirgin bir saldırı göstergesi yok, rutin trafik olarak değerlendirildi")

    numeric_score = round((final_index + 1) / 4 * 100, 1)  # 25 / 50 / 75 / 100

    return {
        "severity": final_severity,
        "numeric_score": numeric_score,
        "reasoning_factors": reasoning_factors,
    }
