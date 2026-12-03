"""
Statik playbook oneri motoru.
LLM calismasa/yavas olsa bile analistin HER ZAMAN somut bir sonraki adim
gorebilmesi icin, MITRE ATT&CK taktigine gore onceden tanimlanmis aksiyon
onerileri sunar. Gercek SOC ortamlarinda buna "runbook" ya da "playbook" denir.
"""

PLAYBOOK_BY_TACTIC = {
    "Initial Access": [
        "Kaynak IP'yi güvenlik duvarında geçici olarak engelleyin",
        "İlgili kullanıcı hesabının oturumunu sonlandırın",
        "Şüpheli e-posta ekleri/bağlantıları varsa karantinaya alın",
    ],
    "Credential Access": [
        "Etkilenen hesabın şifresini sıfırlayın",
        "Çok faktörlü kimlik doğrulamayı (MFA) zorunlu hale getirin",
        "Başarısız giriş denemelerini SIEM üzerinden inceleyin",
    ],
    "Reconnaissance": [
        "Kaynak IP'yi izleme listesine ekleyin",
        "İlgili güvenlik duvarı kurallarını gözden geçirin",
    ],
    "Command and Control": [
        "DNS/proxy loglarında ilgili alan adını arayın",
        "Etkilenen sistemi ağdan izole edin",
    ],
    "Exfiltration": [
        "Devam eden veri transferini derhal durdurun",
        "Etkilenen sistemi ağdan izole edin",
        "Hukuk/uyum ekibini bilgilendirin",
    ],
    "Impact": [
        "Etkilenen sistemi ağdan izole edin",
        "Yedekten geri yükleme sürecini başlatın",
        "Olay müdahale (Incident Response) ekibini devreye alın",
    ],
    "Privilege Escalation": [
        "Yetki yükseltmesi yapan hesabı kilitleyin",
        "Ayrıcalıklı hesap (admin) loglarını inceleyin",
    ],
    "Defense Evasion": [
        "Uç nokta (endpoint) üzerinde EDR taraması çalıştırın",
        "Çalışan süreç/servis listesini inceleyin",
    ],
    "Lateral Movement": [
        "Ağ segmentasyonunu kontrol edin",
        "Etkilenen sistemleri ağdan izole edin",
    ],
}

DEFAULT_PLAYBOOK = [
    "Olayı belgeleyin ve izlemeye devam edin",
    "İlgili varlık sahibini bilgilendirin",
]


def get_playbook(mitre_matches: list, limit: int = 4) -> list:
    """Eslesen MITRE taktiklerine gore benzersiz aksiyon onerileri dondurur."""
    actions = []
    seen = set()
    for m in mitre_matches:
        tactic = m.get("tactic")
        for action in PLAYBOOK_BY_TACTIC.get(tactic, []):
            if action not in seen:
                actions.append(action)
                seen.add(action)
    if not actions:
        actions = DEFAULT_PLAYBOOK
    return actions[:limit]
