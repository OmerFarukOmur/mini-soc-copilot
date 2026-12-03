"""
Cok sekmeli, bicimlendirilmis Excel (.xlsx) raporu uretir.
Not: Bu bir "canli finansal model" degil, calisan Streamlit uygulamasindan
alinan bir ANLIK GORUNTU (snapshot) raporudur - deger her indirmede yeniden
hesaplanip taze yazilir. Bu yuzden hucrelere formul yerine dogrudan hesaplanmis
degerler yazilir (duzenlenebilir bir finansal model gibi kullanilmasi
beklenmez).
"""

import io
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

HEADER_FILL = PatternFill(start_color="0F766E", end_color="0F766E", fill_type="solid")
HEADER_FONT = Font(name="Arial", bold=True, color="FFFFFF", size=11)
BODY_FONT = Font(name="Arial", size=10)
TITLE_FONT = Font(name="Arial", bold=True, size=14, color="0F766E")
SEV_FILL = {
    "Kritik": PatternFill(start_color="FDE2E4", end_color="FDE2E4", fill_type="solid"),
    "Yuksek": PatternFill(start_color="FFE8D6", end_color="FFE8D6", fill_type="solid"),
    "Orta": PatternFill(start_color="FFF6D6", end_color="FFF6D6", fill_type="solid"),
    "Dusuk": PatternFill(start_color="E1F5EA", end_color="E1F5EA", fill_type="solid"),
}


def _style_header_row(ws, row_idx, ncols):
    for col in range(1, ncols + 1):
        cell = ws.cell(row=row_idx, column=col)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center")


def _autofit(ws, ncols, min_width=10, max_width=48):
    for col in range(1, ncols + 1):
        letter = get_column_letter(col)
        max_len = 0
        for cell in ws[letter]:
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws.column_dimensions[letter].width = min(max(max_len + 2, min_width), max_width)


def build_excel_report_bytes(stats: dict, events_rows: list, incidents: list, iocs: list) -> bytes:
    wb = Workbook()

    # --- Sekme 1: Özet ---
    ws1 = wb.active
    ws1.title = "Özet"
    ws1["A1"] = "Mini-SOC Copilot — Güvenlik Durum Özeti"
    ws1["A1"].font = TITLE_FONT
    ws1.merge_cells("A1:B1")
    ws1["A2"] = f"Oluşturulma Tarihi: {datetime.now().strftime('%d.%m.%Y %H:%M')}"
    ws1["A2"].font = Font(name="Arial", italic=True, size=9, color="666666")

    summary_rows = [
        ("Toplam Olay Sayısı", stats["total_events"]),
        ("Kritik", stats["sev_kritik"]),
        ("Yüksek", stats["sev_yuksek"]),
        ("Orta", stats["sev_orta"]),
        ("Düşük", stats["sev_dusuk"]),
        ("Aktif Olay Grubu (Birden Fazla Olaydan Oluşan)", stats["active_incidents"]),
        ("Analist Geri Bildirimi — Doğru Tespit", stats["feedback_true"]),
        ("Analist Geri Bildirimi — Yanlış Alarm", stats["feedback_false"]),
    ]
    start_row = 4
    ws1.cell(row=start_row, column=1, value="Metrik")
    ws1.cell(row=start_row, column=2, value="Değer")
    _style_header_row(ws1, start_row, 2)
    for i, (k, v) in enumerate(summary_rows, start=start_row + 1):
        ws1.cell(row=i, column=1, value=k).font = BODY_FONT
        ws1.cell(row=i, column=2, value=v).font = BODY_FONT
    _autofit(ws1, 2)
    ws1.freeze_panes = f"A{start_row + 1}"

    # En cok hedeflenen varliklar (ayni sekmenin devaminda)
    asset_start = start_row + len(summary_rows) + 3
    ws1.cell(row=asset_start, column=1, value="En Çok Hedeflenen Varlıklar").font = Font(name="Arial", bold=True, size=11)
    ws1.cell(row=asset_start + 1, column=1, value="Varlık")
    ws1.cell(row=asset_start + 1, column=2, value="Olay Sayısı")
    _style_header_row(ws1, asset_start + 1, 2)
    for i, (a, c) in enumerate(stats["top_assets_rows"], start=asset_start + 2):
        ws1.cell(row=i, column=1, value=a).font = BODY_FONT
        ws1.cell(row=i, column=2, value=c).font = BODY_FONT

    # --- Sekme 2: Olaylar ---
    ws2 = wb.create_sheet("Olaylar")
    headers2 = ["Olay ID", "Zaman", "Senaryo", "Kaynak IP", "Hedef IP", "Varlık", "Kritiklik", "Skor"]
    for j, h in enumerate(headers2, start=1):
        ws2.cell(row=1, column=j, value=h)
    _style_header_row(ws2, 1, len(headers2))
    for i, row in enumerate(events_rows, start=2):
        vals = [row["id"], row["timestamp"], row["scenario"], row["src_ip"], row["dst_ip"],
                row["asset_name"], row["severity_tr"], row["score"]]
        sev_key = row.get("severity_raw", "")
        for j, v in enumerate(vals, start=1):
            cell = ws2.cell(row=i, column=j, value=v)
            cell.font = BODY_FONT
            if sev_key in SEV_FILL:
                cell.fill = SEV_FILL[sev_key]
    _autofit(ws2, len(headers2))
    ws2.freeze_panes = "A2"
    ws2.auto_filter.ref = f"A1:{get_column_letter(len(headers2))}{len(events_rows) + 1}"

    # --- Sekme 3: Olay Grupları ---
    ws3 = wb.create_sheet("Olay Grupları")
    headers3 = ["ID", "Kaynak IP", "Olay Sayısı", "Azami Kritiklik", "İlk Görülme", "Son Görülme", "Hedeflenen Varlıklar"]
    for j, h in enumerate(headers3, start=1):
        ws3.cell(row=1, column=j, value=h)
    _style_header_row(ws3, 1, len(headers3))
    for i, inc in enumerate(incidents, start=2):
        vals = [inc["incident_id"], inc["src_ip"], inc["event_count"], inc["max_severity"],
                inc["first_seen"], inc["last_seen"], ", ".join(inc["targeted_assets"])]
        for j, v in enumerate(vals, start=1):
            ws3.cell(row=i, column=j, value=v).font = BODY_FONT
    _autofit(ws3, len(headers3))
    ws3.freeze_panes = "A2"
    if incidents:
        ws3.auto_filter.ref = f"A1:{get_column_letter(len(headers3))}{len(incidents) + 1}"

    # --- Sekme 4: IOC Listesi (varsa) ---
    if iocs:
        ws4 = wb.create_sheet("IOC Listesi")
        headers4 = ["IP", "Gerekçe", "Eklenme Tarihi"]
        for j, h in enumerate(headers4, start=1):
            ws4.cell(row=1, column=j, value=h)
        _style_header_row(ws4, 1, len(headers4))
        for i, ioc in enumerate(iocs, start=2):
            vals = [ioc["ip"], ioc["reason"], ioc["created_at"]]
            for j, v in enumerate(vals, start=1):
                ws4.cell(row=i, column=j, value=v).font = BODY_FONT
        _autofit(ws4, len(headers4))
        ws4.freeze_panes = "A2"

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
