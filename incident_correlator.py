"""
Olay korelasyon (Incident/Offense) motoru.
Gercek SIEM/SOAR sistemlerinde (QRadar, Splunk ES, Sentinel vb.) analistler
tekil loglar yerine "offense/incident" adi verilen, ilgili olaylarin
gruplandigi ust seviye vakalari inceler. Bu motor ayni sekilde:
aynı kaynak IP'den belirli bir zaman penceresi icinde gelen olaylari
tek bir insidentte birlestirir.

Boylece 25 dagitik log satiri yerine, analist "bu IP 3 saat icinde
4 farkli supheli aktivite gerceklestirdi" gibi anlamli bir hikaye gorur.
"""

from datetime import datetime
from collections import defaultdict

SEVERITY_RANK = {"Dusuk": 0, "Orta": 1, "Yuksek": 2, "Kritik": 3}


def correlate_incidents(events: list, time_window_minutes: int = 180) -> list:
    """
    events: enrich_events() sonrasi severity_result/mitre alanlari eklenmis olay listesi
    time_window_minutes: ayni kaynak IP'den gelen olaylarin ayni insidentte
                         sayilmasi icin izin verilen maksimum zaman farki
    """
    by_src = defaultdict(list)
    for e in events:
        by_src[e["src_ip"]].append(e)

    incidents = []
    counter = 1

    for src_ip, src_events in by_src.items():
        src_events = sorted(src_events, key=lambda e: e["timestamp"])
        cluster = []
        last_time = None

        def flush(cluster_events):
            nonlocal counter
            if not cluster_events:
                return
            severities = [e["severity_result"]["severity"] for e in cluster_events]
            max_sev = max(severities, key=lambda s: SEVERITY_RANK.get(s, 0))
            assets = sorted({e["asset_match"]["name"] for e in cluster_events})
            scenarios = [e["scenario_name"] for e in cluster_events]
            incidents.append({
                "incident_id": f"INC-{counter:04d}",
                "src_ip": src_ip,
                "event_count": len(cluster_events),
                "max_severity": max_sev,
                "first_seen": cluster_events[0]["timestamp"],
                "last_seen": cluster_events[-1]["timestamp"],
                "targeted_assets": assets,
                "scenarios": scenarios,
                "events": cluster_events,
            })
            counter += 1

        for e in src_events:
            ts = datetime.fromisoformat(e["timestamp"])
            if last_time is None or (ts - last_time).total_seconds() <= time_window_minutes * 60:
                cluster.append(e)
            else:
                flush(cluster)
                cluster = [e]
            last_time = ts
        flush(cluster)

    incidents.sort(
        key=lambda i: (SEVERITY_RANK.get(i["max_severity"], 0), i["event_count"]),
        reverse=True,
    )
    return incidents
