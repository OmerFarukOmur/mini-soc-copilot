"""
Yönetici özet raporunu (.docx) oluşturur. python-docx kullanır — Node.js/LibreOffice
gerektirmez, tamamen kullanıcının kendi makinesinde Streamlit süreci içinde çalışır.
"""

import io
from datetime import datetime

from docx import Document
from docx.shared import Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

ACCENT_RGB = RGBColor(0x0F, 0x76, 0x6E)  # koyu teal - baski/ekran icin okunur


def _shade_cell(cell, hex_color):
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_color)
    cell._tc.get_or_add_tcPr().append(shd)


def _add_kv_table(doc, rows, header=None):
    table = doc.add_table(rows=0, cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    table.style = "Light Grid Accent 1"
    if header:
        hdr = table.add_row().cells
        hdr[0].text, hdr[1].text = header
        for c in hdr:
            for p in c.paragraphs:
                for r in p.runs:
                    r.bold = True
    for k, v in rows:
        row = table.add_row().cells
        row[0].text = str(k)
        row[1].text = str(v)
    return table


def build_executive_docx(stats: dict, incidents: list, llm_summary: str, output_path: str):
    doc = Document()

    # Baslik
    title = doc.add_heading("Mini-SOC Copilot — Haftalık Güvenlik Durum Raporu", level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT

    meta = doc.add_paragraph()
    meta.add_run(f"Oluşturulma Tarihi: {datetime.now().strftime('%d.%m.%Y %H:%M')}").italic = True

    doc.add_paragraph()

    # 1) Genel Ozet (LLM)
    doc.add_heading("1. Genel Durum Özeti (LLM Tarafından Oluşturuldu)", level=1)
    if llm_summary and not llm_summary.startswith("[HATA]"):
        for para in llm_summary.split("\n"):
            para = para.strip()
            if para:
                doc.add_paragraph(para)
    else:
        p = doc.add_paragraph()
        run = p.add_run(
            "LLM özeti bu raporda üretilemedi (Ollama'ya bağlanılamadı ya da zaman aşımına "
            "uğradı). Aşağıdaki bölümler yalnızca sistem tarafından hesaplanan sayısal "
            "verilere dayanmaktadır."
        )
        run.italic = True

    doc.add_paragraph()

    # 2) Sayisal Ozet
    doc.add_heading("2. Dönem İstatistikleri", level=1)
    _add_kv_table(doc, [
        ("Toplam Olay Sayısı", stats["total_events"]),
        ("Kritik", stats["sev_kritik"]),
        ("Yüksek", stats["sev_yuksek"]),
        ("Orta", stats["sev_orta"]),
        ("Düşük", stats["sev_dusuk"]),
        ("Aktif Olay Grubu (Birden Fazla Olaydan Oluşan)", stats["active_incidents"]),
        ("Analist Geri Bildirimi — Doğru Tespit", stats["feedback_true"]),
        ("Analist Geri Bildirimi — Yanlış Alarm", stats["feedback_false"]),
    ], header=("Metrik", "Değer"))

    doc.add_paragraph()

    # 3) En cok hedeflenen varliklar
    doc.add_heading("3. En Çok Hedeflenen Varlıklar", level=1)
    _add_kv_table(doc, stats["top_assets_rows"], header=("Varlık", "Olay Sayısı"))

    doc.add_paragraph()

    # 4) MITRE teknikleri
    doc.add_heading("4. En Sık Görülen MITRE ATT&CK Teknikleri", level=1)
    _add_kv_table(doc, stats["top_mitre_rows"], header=("Teknik", "Görülme Sayısı"))

    doc.add_paragraph()

    # 5) Onemli olay gruplari
    doc.add_heading("5. Öne Çıkan Olay Grupları (İnsidentler)", level=1)
    if incidents:
        table = doc.add_table(rows=1, cols=5)
        table.style = "Light Grid Accent 1"
        hdr = table.rows[0].cells
        for i, h in enumerate(["ID", "Kaynak IP", "Olay Sayısı", "Azami Kritiklik", "Hedeflenen Varlıklar"]):
            hdr[i].text = h
            for p in hdr[i].paragraphs:
                for r in p.runs:
                    r.bold = True
        for inc in incidents[:10]:
            row = table.add_row().cells
            row[0].text = inc["incident_id"]
            row[1].text = inc["src_ip"]
            row[2].text = str(inc["event_count"])
            row[3].text = inc["max_severity"]
            row[4].text = ", ".join(inc["targeted_assets"])
    else:
        doc.add_paragraph("Bu dönemde birden fazla olaydan oluşan bir olay grubu tespit edilmedi.")

    doc.add_paragraph()
    footer = doc.add_paragraph()
    footer.add_run(
        "Bu rapor Mini-SOC Copilot tarafından otomatik olarak oluşturulmuştur. "
        "Sayısal veriler kural tabanlı skorlama motorundan, yorum metni Ollama LLM'den gelir."
    ).italic = True

    doc.save(output_path)
    return output_path


def build_executive_docx_bytes(stats: dict, incidents: list, llm_summary: str) -> bytes:
    buf = io.BytesIO()
    doc_path = "/tmp/_mini_soc_exec_report.docx"
    build_executive_docx(stats, incidents, llm_summary, doc_path)
    with open(doc_path, "rb") as f:
        buf.write(f.read())
    return buf.getvalue()
