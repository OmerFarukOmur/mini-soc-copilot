# 🛡️ Mini-SOC Copilot

Yapay zeka destekli, aciklanabilir bir mini SOC (Security Operations Center) analiz paneli.
Sahte (mock) log/rapor verisi uretir, kural tabanli bir motorla kritiklik skoru hesaplar,
Ollama uzerinden lokal calisan bir LLM ile bu skoru analistin diline cevirir ve tum bunlari
Streamlit panelinde gorsellestirir.

## Mimari Ozet

```
mock_data_generator.py  -> Sahte CEF/LEEF loglari + RUF/RUA XML raporlari uretir
        |
        v
anomaly_scorer.py        -> Kural tabanli, DETERMINISTIK kritiklik skoru (Dusuk/Orta/Yuksek/Kritik)
        |
        v
mitre_mapping.py          -> Anahtar kelime -> MITRE ATT&CK teknik eslesmesi
        |
        v
llm_analyzer.py            -> Ollama LLM'e skor+gerekce+MITRE+geçmiş benzer olaylari gonderir,
                              insan diline cevrilmis ozet/aciklama/oneri alir
        |
        v
feedback_store.py          -> Analistin "Dogru Tespit / Yanlis Alarm" geri bildirimini SQLite'a kaydeder
        |
        v
dashboard.py (Streamlit)   -> Her seyi tek panelde birlestirir
```

**Onemli tasarim karari:** Kritiklik karari LLM tarafindan degil, `anomaly_scorer.py`
icindeki deterministik kurallar tarafindan verilir. LLM sadece bu karari acikliyor ve
insan diline ceviriyor. Bu, sistemi "kara kutu" olmaktan cikarip aciklanabilir hale getirir
(sunumda savunmasi kolay bir mimari karar).

## Kurulum (Kendi Bilgisayarinda)

### 1) Python bagimliliklari
```bash
pip install -r requirements.txt
```

### 2) Ollama kurulumu (lokal LLM)
```bash
# https://ollama.com adresinden isletim sistemine uygun kurulumu yap
ollama pull llama3        # veya: ollama pull mistral / ollama pull phi3
ollama serve               # arka planda calismiyorsa bunu calistir (varsayilan port: 11434)
```

### 3) Google Girişi (ZORUNLU — dashboard bu adım olmadan açılmaz)
Dashboard artık bir giriş ekranının arkasında. Kendi Google Cloud kimlik
bilgilerinizi tanımlamanız gerekiyor (adım adım talimatlar `auth.py` dosyasının
başında da var):

1. https://console.cloud.google.com/ → yeni proje oluşturun (veya mevcut birini kullanın).
2. "APIs & Services" → "OAuth consent screen" → gerekli alanları doldurup kaydedin.
3. "APIs & Services" → "Credentials" → "Create Credentials" → "OAuth client ID" →
   Application type: **Web application**. "Authorized redirect URIs" alanına
   tam olarak şunu girin: `http://localhost:8501/oauth2callback`
4. Oluşan **Client ID** ve **Client secret** değerlerini kopyalayın.
5. `.streamlit/secrets.toml.example` dosyasını `.streamlit/secrets.toml` olarak
   kopyalayıp içindeki `client_id`, `client_secret` ve `cookie_secret`
   değerlerini kendi bilgilerinizle doldurun.

`secrets.toml` gerçek şifreler içerir — asla paylaşmayın veya git'e commit'lemeyin
(`.gitignore`'a zaten eklendi).

### 4) Sahte veri uret
```bash
python mock_data_generator.py --count 60
```
Bu komut `data/logs.jsonl` (log olaylari) ve `data/ruf_reports/*.xml` (RUF raporlari) uretir.
Varsayılan olarak veriler son 30 güne yayılır ve olayların ~%85'i dış (saldırgan) IP'den
kaynaklanır — bu, zaman filtresinin ve coğrafi haritanın anlamlı görünmesini sağlar.

### 5) Dashboard'u calistir
```bash
streamlit run dashboard.py
```
Tarayicida otomatik acilir (varsayilan: http://localhost:8501). Once Google
hesabinizla giris yapmaniz istenecek.

## Kullanim

1. Dashboard acildiginda ust kisimda ozet metrikler ve grafikler gorunur
   (severity timeline, en cok saldiri alan asset'ler, MITRE dagilimi, kritiklik pastasi)
2. Alt kisimda her olay icin genisletilebilir kartlar var
3. Bir olayin karti icinde **"🤖 LLM ile Analiz Et"** butonuna basarak Ollama'dan
   Turkce ozet/gerekce/oneri al
4. **"✅ Dogru Tespit" / "❌ Yanlis Alarm"** butonlariyla geri bildirim ver — bu veri
   `data/feedback.db` icinde SQLite olarak saklanir
5. Alt kisimdaki **CSV export** butonuyla tum olaylari raporlama icin disari aktar

## Yeni Veri Ekleyerek Test Etme (4. Hafta Senaryosu)

Sistemin "canlı" olduğunu göstermek için, dashboard açıkken yeni bir terminalde:
```bash
python mock_data_generator.py --count 10 --append
```
çalıştırıp Streamlit sayfasını elle yenile (F5). `--append` mevcut `logs.jsonl`'in
üzerine yazmaz, üzerine yeni ("az önce gelmiş" zaman damgalı) olaylar ekler — böylece
yeni olayların grafiklere, listeye ve haritaya eklendiğini görürsün.

## Dosya Yapisi

```
mini-soc/
├── data/
│   ├── assets.json          # Sabit sirket varlik listesi (IP -> cihaz adi/kritiklik)
│   ├── logs.jsonl            # Uretilen mock log olaylari (JSON Lines)
│   ├── ruf_reports/*.xml     # Uretilen mock RUF/DMARC raporlari
│   └── feedback.db           # Analist geri bildirimleri (SQLite, otomatik olusur)
├── mock_data_generator.py    # 1. Hafta: Sahte veri üretimi
├── auth.py                    # Google girişi (Streamlit st.login/OIDC)
├── qradar_client.py            # QRadar REST API istemcisi (mimari hazır, kullanılmıyor)
├── syslog_listener.py           # GERÇEK ZAMANLI UDP syslog dinleyicisi (gerçekten çalışır)
├── send_test_syslog.py          # Syslog dinleyicisini test etmek için sahte paket gönderici
├── anomaly_scorer.py         # Kural tabanlı kritiklik skorlama motoru
├── mitre_mapping.py          # MITRE ATT&CK statik eşleştirme tablosu
├── playbook.py               # Statik, LLM'den bağımsız aksiyon önerisi (runbook)
├── incident_correlator.py    # Olay korelasyonu — ilgili olayları tek olay grubunda gruplar
├── threat_intel.py            # Mock tehdit istihbaratı (IP itibar sorgusu simülasyonu)
├── ioc_store.py                # Manuel IOC (kötü niyetli IP) yönetimi (SQLite)
├── settings_store.py            # Arayüz tercihlerini (grafik görünürlüğü vb.) kalıcı kılar (JSON)
├── executive_report.py         # LLM özetinden Word (.docx) yönetici raporu üretir
├── excel_report.py              # Çok sekmeli, biçimlendirilmiş Excel (.xlsx) raporu üretir
├── llm_analyzer.py           # 2. Hafta: Ollama LLM entegrasyonu + hafif RAG
├── feedback_store.py         # Analist geri bildirim deposu (SQLite)
├── dashboard.py               # 3. Hafta: Streamlit dashboard
├── .streamlit/
│   └── secrets.toml.example   # Google girişi için şablon (gerçek secrets.toml'u siz oluşturursunuz)
├── requirements.txt
└── README.md
```

## Olay Grubu Korelasyonu (Incident Correlation)

Gerçek SIEM sistemlerinde (QRadar, Sentinel, Splunk ES) analistler tekil log satırları
yerine "offense" ya da "case" adı verilen, ilgili olayların gruplandığı üst seviye
vakaları inceler. `incident_correlator.py`, aynı kaynak IP'den belirlenen zaman
penceresi içinde gelen olayları tek bir olay grubunda birleştirir. Dashboard'daki
**"🧩 Olay Grupları"** sekmesinde bu vakalar görülebilir; korelasyon zaman penceresi
yan panelden ayarlanabilir.

## Playbook (Statik Aksiyon Önerisi)

LLM çalışmasa ya da yavaş olsa bile analistin her zaman somut bir sonraki adım
görebilmesi için `playbook.py`, MITRE ATT&CK taktiğine göre önceden tanımlanmış
aksiyon önerileri sunar. Bu, LLM'in ürettiği "ÖNERİLEN AKSİYON" ile birlikte,
sistemin LLM olmadan da asgari düzeyde faydalı kalmasını sağlar.

## Bilinen Sınırlamalar / Gelecek Geliştirmeler (Sunumda Bahsedilebilir)

- **RAG şu an hafif (embedding'siz) bir benzerlik hesabi kullaniyor** (anahtar kelime + IP
  ortusmesi). Gercek embedding tabanli arama icin Chroma/FAISS'e yukseltilebilir.
- **Asset listesi statik JSON.** Gercek bir ortamda AD/CMDB entegrasyonuna baglanabilir.
- **Anomali skorlama şu an kural tabanli.** Yeterli veri toplandiginda Isolation Forest gibi
  istatistiksel bir modelle desteklenebilir (tez calismasindaki AI-NIDS altyapisiyla dogrudan
  uyumlu).
- **Ollama lokal calistigi icin** hassas kurumsal veri disari cikmiyor — savunma sanayi/kurumsal
  baglamda onemli bir avantaj.
- **Tehdit istihbaratı mock/statik.** Gerçek bir entegrasyon için AbuseIPDB/VirusTotal API'lerine
  bağlanacak şekilde `threat_intel.py`'deki `lookup_ip()` fonksiyonu genişletilebilir.

## Yönetici Özet Raporu

Rapor/Export sekmesinde, dönem istatistiklerini (toplam olay, kritiklik dağılımı, en çok
hedeflenen varlıklar, MITRE teknikleri, aktif olay grupları) LLM'e vererek yönetici diline
uygun bir durum özeti ürettirebilir, bunu profesyonel biçimlendirilmiş bir Word (.docx)
raporu olarak indirebilirsiniz (`executive_report.py`, python-docx ile). LLM çalışmasa bile,
yalnızca sayısal verilerle bir rapor indirmek mümkündür.

## Zaman Aralığı Filtresi

Sol panelden "Son 24 Saat / Son 7 Gün / Son 30 Gün / Tümü" seçeneğiyle tüm dashboard'u
(KPI'lar, grafikler, olay listesi, olay grupları) belirli bir zaman penceresine
daraltabilirsiniz.

## Coğrafi Saldırı Haritası

Genel Görünüm sekmesinde, kaynak IP'lerin mock tehdit istihbaratı veritabanındaki ülke
bilgisine göre bir dünya haritası üzerinde dağılımı gösterilir.

## IOC (Indicator of Compromise) Yönetimi

Statik tehdit istihbaratı veritabanında olmayan bir IP'yi "🚫 IOC Yönetimi" sekmesinden
manuel olarak kötü niyetli işaretleyebilirsiniz (`ioc_store.py`). İşaretlenen IP'ler, olay
ve olay grubu detaylarındaki tehdit istihbaratı kutusunda otomatik olarak öne çıkarılır.
SQLite'ta (`data/ioc.db`) saklanır.

## Serbest Metin Arama

"Olay Detayları" sekmesinde, senaryo adı, kaynak/hedef IP veya varlık adına göre olayları
filtreleyebileceğiniz bir arama kutusu bulunur.

## İstatistiksel Anomali Uyarısı

Genel Görünüm sekmesinde, en güncel günün olay sayısı önceki günlerin ortalamasından
istatistiksel olarak anlamlı şekilde saparsa (ortalama + 2 standart sapma) otomatik bir
uyarı banner'ı gösterilir. Bu, tez/staj çalışmasındaki AI-NIDS anomali tespiti mantığının
basitleştirilmiş bir versiyonudur.

## Çok Sekmeli Excel Raporu

Rapor/Export sekmesinde, Özet + Olaylar (kritiklik rengine göre satır renklendirmeli) +
Olay Grupları + (varsa) IOC Listesi'ni içeren, biçimlendirilmiş tek bir .xlsx dosyası
indirilebilir (`excel_report.py`, openpyxl ile).

## Google Girişi

Dashboard artık bir giriş ekranının arkasında (`auth.py`). Streamlit'in yerleşik
`st.login()` / `st.user` API'si (OpenID Connect) kullanılır. Kurulum için yukarıdaki
"Kurulum" bölümündeki 3. adıma bakın — kendi Google Cloud kimlik bilgilerinizi
oluşturmanız gerekir, bu adımı sizin adınıza kimse yapamaz. Giriş yapan kullanıcının
adı/e-postası sol panelde ve "⚙️ Ayarlar" sekmesinde görünür, oradan çıkış yapılabilir.

## QRadar Entegrasyonu (Mimari Hazır, Kullanılmıyor)

`qradar_client.py`, gerçek bir QRadar instance'ından offense/event çekebilecek şekilde
yazılmış tam bir REST API istemcisidir (bağlantı testi, offense listesi, AQL ile event
sorgusu). Geçerli bir QRadar lisansı olmadığı için dashboard **her zaman mock veriyi**
kullanır — "⚙️ Ayarlar" sekmesinden QRadar host/token girip yalnızca bağlantı testi
yapılabilir, gerçek veri çekme aktif değildir. Bu, "gerçek entegrasyon nasıl yapılırdı"
sorusuna somut bir cevap vermek ve mimarinin hazır olduğunu göstermek için eklenmiştir.

## Ayarlar Sekmesi

Yeni "⚙️ Ayarlar" sekmesinde üç bölüm bulunur: hesap bilgisi (giriş yapan Google hesabı +
çıkış), veri kaynağı seçimi (Mock/QRadar, yukarıya bakın) ve Genel Görünüm sekmesindeki
grafiklerin tek tek açılıp kapatılabildiği bir görünürlük paneli.

## Olay Detaylarında Tarih Aralığı Filtresi

"Olay Detayları" sekmesine, sidebar'daki genel zaman aralığı filtresinden bağımsız,
başlangıç/bitiş tarihi seçerek daha hassas filtreleme yapabileceğiniz iki tarih seçici
eklendi.

## Grafik Görünürlüğü

"📈 Genel Görünüm" sekmesinin en üstündeki katlanabilir "📊 Grafik Görünürlüğü" panelinden,
altı grafikten (günlük trend, en çok saldırı alan varlıklar, MITRE dağılımı, kritiklik
pastası, riskli IP'ler, coğrafi harita) istediğinizi kapatabilirsiniz — tercihler oturum
boyunca hatırlanır.

## Gerçek Zamanlı Syslog Alımı (Gerçekten Çalışır)

Projedeki diğer "veri kaynağı" özelliklerinden (QRadar) farklı olarak bu **gerçekten
çalışan** bir özellik: `syslog_listener.py`, "⚙️ Ayarlar" sekmesinden açılabilen bir UDP
syslog dinleyicisidir. Bir router, firewall veya Linux sunucusu bu makinenin IP'sine ve
seçtiğiniz porta (varsayılan 1514 — 514 kök/yönetici yetkisi ister) syslog gönderecek
şekilde ayarlanırsa, gelen mesajlar otomatik olarak ayrıştırılıp `data/logs.jsonl`'e
eklenir ve dashboard'daki TÜM analiz zincirinden (kritiklik skorlama, MITRE eşleşmesi,
playbook, korelasyon) mock veriyle aynı şekilde geçer.

Gerçek bir syslog kaynağınız yoksa, Ayarlar sekmesindeki "📨 Test Syslog Paketleri Gönder"
butonuyla ya da terminalden şu şekilde test edebilirsiniz:
```bash
python send_test_syslog.py --port 1514 --count 5
```

Ayrıştırma "best effort"tur (RFC 3164 tarzı `<PRI>mesaj` formatını dener, bulamazsa ham
mesajı yine de kaydeder), böylece standarda tam uymayan cihazlardan gelen loglar da
kaybolmaz.
