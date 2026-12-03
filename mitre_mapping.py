"""
MITRE ATT&CK teknik eslestirme tablosu (basitlestirilmis, statik).
Anahtar kelime -> (Teknik ID, Teknik Adi, Taktik)
LLM analiz sirasinda bu tablo referans olarak prompt'a gomulur.
"""

MITRE_MAPPING = {
    "brute force": ("T1110", "Brute Force", "Credential Access"),
    "phishing": ("T1566", "Phishing", "Initial Access"),
    "sql injection": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "port scan": ("T1595", "Active Scanning", "Reconnaissance"),
    "malware": ("T1204", "User Execution", "Execution"),
    "lateral movement": ("T1021", "Remote Services", "Lateral Movement"),
    "data exfiltration": ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    "privilege escalation": ("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation"),
    "dns tunneling": ("T1071.004", "Application Layer Protocol: DNS", "Command and Control"),
    "spoofing": ("T1036", "Masquerading", "Defense Evasion"),
    "unauthorized login": ("T1078", "Valid Accounts", "Initial Access"),
    "ransomware": ("T1486", "Data Encrypted for Impact", "Impact"),
    "reconnaissance": ("T1592", "Gather Victim Host Information", "Reconnaissance"),
    "c2": ("T1071", "Application Layer Protocol", "Command and Control"),
}


def match_mitre(text: str):
    """Log/rapor metninde gecen anahtar kelimelere gore MITRE teknigi tahmini yapar."""
    text_lower = text.lower()
    matches = []
    for keyword, (tech_id, tech_name, tactic) in MITRE_MAPPING.items():
        if keyword in text_lower:
            matches.append({
                "technique_id": tech_id,
                "technique_name": tech_name,
                "tactic": tactic,
                "matched_keyword": keyword
            })
    if not matches:
        matches.append({
            "technique_id": "T1027",
            "technique_name": "Belirsiz / Genel Şüphe",
            "tactic": "Bilinmiyor",
            "matched_keyword": None
        })
    return matches
