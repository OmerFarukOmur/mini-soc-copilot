"""
Google girisi (OIDC) icin yardimci fonksiyonlar.
Streamlit'in YERLESIK st.login() / st.logout() / st.user API'sini kullanir.
Gereksinim: streamlit >= 1.42.0 ve Authlib (ikisi de requirements.txt'de).

KURULUM (kullanicinin KENDI Google Cloud hesabinda yapmasi gerekir - bu
adimlari Claude/baska biri sizin yerinize yapamaz, cunku kendi Google Cloud
projenize ve kimlik bilgilerinize bagli):

1) https://console.cloud.google.com/ adresinde yeni bir proje olusturun
   (ya da mevcut bir projeyi kullanin).
2) Sol menüden "APIs & Services" -> "OAuth consent screen" -> gerekli
   bilgileri doldurup kaydedin (uygulama adi, destek e-postasi vb.).
3) "APIs & Services" -> "Credentials" -> "Create Credentials" ->
   "OAuth client ID" -> Application type: "Web application".
   "Authorized redirect URIs" alanina EKSIKSIZ su adresi girin:
       http://localhost:8501/oauth2callback
4) Olusturulan "Client ID" ve "Client secret" degerlerini kopyalayin.
5) Proje kökünde `.streamlit/secrets.toml.example` dosyasini
   `.streamlit/secrets.toml` olarak kopyalayin ve icindeki client_id /
   client_secret / cookie_secret degerlerini kendi bilgilerinizle doldurun.
6) `pip install -r requirements.txt` (Authlib bu adimda kurulur).
7) `streamlit run dashboard.py` ile calistirin.

secrets.toml dosyasi GERCEK SIFRELER icerir - asla paylasmayin / git'e
commit'lemeyin (.gitignore'a zaten eklendi).
"""

import streamlit as st


def is_auth_configured() -> bool:
    """secrets.toml'da [auth] bolumu tanimlanmis mi kontrol eder."""
    try:
        return "auth" in st.secrets
    except Exception:
        return False


def require_login():
    """
    Giris yapilmamissa sade bir giris ekrani gosterip st.stop() ile calismayi
    durdurur. Giris yapilmissa hicbir sey yapmaz, dashboard normal akisina devam eder.

    Not: st.set_page_config() bu fonksiyondan ONCE, dashboard.py'de zaten
    cagrildigi icin burada tekrar cagrilmaz (Streamlit kuralina gore
    set_page_config bir calismada yalnizca bir kez cagrilabilir).
    """
    if not is_auth_configured():
        st.error(
            "⚠️ Giriş sistemi henüz yapılandırılmamış. "
            "`.streamlit/secrets.toml.example` dosyasını `.streamlit/secrets.toml` "
            "olarak kopyalayıp kendi Google Cloud bilgilerinizle doldurun "
            "(bkz. `auth.py` içindeki kurulum talimatları)."
        )
        st.stop()

    if st.user.is_logged_in:
        return

    st.markdown(
        """
        <div style="text-align:center; margin-top:70px;">
            <div style="font-size:52px;">🛡️</div>
            <h1 style="font-family:'Space Grotesk',sans-serif; margin-bottom:4px;">Mini-SOC Copilot</h1>
            <p style="color:#7C8B9A; font-family:sans-serif;">Devam etmek için Google hesabınızla giriş yapın.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        if st.button("🔐 Google ile Giriş Yap", use_container_width=True):
            # secrets.toml.example dosyasi "isimsiz" (varsayilan) saglayici formatinda
            # yazildigi icin ([auth] altinda dogrudan client_id/client_secret, [auth.google]
            # DEGIL), st.login() parametresiz cagrilir. Eger ileride secrets.toml'da
            # [auth.google] gibi isimlendirilmis bir bolum kullanirsaniz, burayi
            # st.login("google") olarak degistirmeniz gerekir.
            st.login()
    st.stop()


def render_account_badge():
    """Sidebar'da giris yapan kullanicinin bilgisini ve cikis butonunu gosterir."""
    if not (is_auth_configured() and st.user.is_logged_in):
        return
    name = st.user.get("name") or st.user.get("email") or "Kullanıcı"
    email = st.user.get("email", "")
    st.markdown(f"**👤 {name}**")
    if email and email != name:
        st.caption(email)
    if st.button("🚪 Çıkış Yap", key="logout_btn"):
        st.logout()
