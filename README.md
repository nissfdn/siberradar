# 🛡 SiberRadar — Siber Güvenlik & AI Haber Takipçisi

Güncel **siber güvenlik** ve **yapay zekâ** haberlerini takip edip onlardan **öğrenmen** için bir
telefon uygulaması. Her haber, konusunu anlatan hazır bir Türkçe **derse** bağlanır: nedir,
saldırı senaryosu, nasıl önlenir ve 3 soruluk test. **Tamamen ücretsiz**: API anahtarı ya da
ödeme gerekmez, bilgisayarının açık olması da gerekmez.

## Nasıl çalışır?

```
GitHub Actions (her saat)          Telefonun
┌────────────────────────┐        ┌──────────────────────────┐
│ news_bot.py            │──ntfy──▶ 🔔 Bildirim (ntfy app)   │
│  • 13 RSS kaynağı      │        │                          │
│  • CISA KEV listesi    │        │ 📱 SiberRadar uygulaması │
│  • kritik haber tespiti│──Pages─▶  (ana ekrana eklenmiş)   │
│  • haber → ders eşleşme│        │  📚 25 ders, test, XP     │
│    (docs/lessons.json) │        └──────────────────────────┘
└────────────────────────┘
```

### 📚 Haberden derse
`docs/lessons.json` içinde önceden yazılmış **25 ders** var (XSS, SQL injection, SSRF, prompt injection,
fidye yazılımı, oltalama, tedarik zinciri, zero-day, CVE okuma…). Bot her güvenlik haberini anahtar
kelimelerle uygun derse bağlar; haberin altında **“📚 Bu haberi anlamak için: XSS”** gibi bir kart çıkar:

| Sekme | İçerik |
|---|---|
| **Nedir?** | Konunun sade Türkçe anlatımı, neden önemli olduğu, gündemdeki ilgili haberler, kavramlar |
| **Senaryo** | Saldırının adım adım temsili hikâyesi; uygunsa **hatalı ve düzeltilmiş kod** karşılaştırması |
| **Önlem** | Nasıl önlenir + senin kendin için yapabileceklerin |
| **Test** | 3 soru, her cevaptan sonra açıklama; dersi bitirince **XP** kazanırsın |

**Öğren** ekranında 🔥 günlük serin, XP puanın, **gündemdeki dersler** (bu hafta en çok habere konu
olanlar) ve seviyeye göre (Başlangıç / Orta / İleri) tüm dersler durur. Her akşam 18:00'de (İstanbul)
**“🎓 Günün dersi”** bildirimi gelir: son 2 günün en çok konuşulan konusu seçilir, dokununca ders açılır.
Kritik haber bildirimlerinde de “📚 İlgili ders: …” satırı yer alır.

- **Kritik haberler** (zero-day, aktif sömürülen açık, RCE, CVSS 9-10, veri ihlali…) ve
  **CISA KEV**'e yeni eklenen açıklar → her biri **ayrı ve yüksek öncelikli** bildirim.
- Diğer yeni haberler → saatte en fazla **bir özet bildirim** (spam yok).
- Uygulamada: sekmeler (Kritik / Siber / AI / AI Güvenliği / Aktif Sömürü / Kaydedilenler),
  arama, haber kaydetme, okundu işareti ve kendini geliştirmen için **“Günün kavramı”** kartı.

**Kaynaklar:** The Hacker News, BleepingComputer, Krebs on Security, Dark Reading, SecurityWeek,
CISA Advisories, Schneier, CISA KEV · OpenAI, Google AI, Hugging Face, The Verge AI,
TechCrunch AI, MIT Technology Review. (`feeds.json`'dan ekleyip çıkarabilirsin.)

---

## Kurulum (≈15 dakika)

### 1. Telefona ntfy uygulamasını kur
- Android: Play Store → **ntfy** · iPhone: App Store → **ntfy**
- Uygulamada **+** → **Subscribe to topic** → sana özel konu adını yaz
  (ör. `siberradar-` + rastgele harfler). Bu ad bir **parola gibidir**: bilen herkes
  bildirimlerini görebilir, kimseyle paylaşma.

### 2. GitHub'da depo oluştur
1. [github.com](https://github.com) hesabın yoksa aç.
2. **New repository** → ad: `siberradar` → **Public** → *Create* (ücretsiz Pages için public olmalı;
   konu adın gizli “secret” olarak saklandığı için görünmez).

### 3. Dosyaları yükle
Bu klasörde PowerShell aç ve (`KULLANICI_ADIN` kısmını değiştirerek) çalıştır:

```powershell
git init -b main
git add .
git commit -m "SiberRadar ilk sürüm"
git remote add origin https://github.com/KULLANICI_ADIN/siberradar.git
git push -u origin main
```

### 4. Bildirim konusunu gizli olarak ekle
Depoda **Settings → Secrets and variables → Actions**:
- **Secrets** sekmesi → *New repository secret* → Ad: `NTFY_TOPIC`, Değer: 1. adımdaki konu adın.

### 5. Okuyucu uygulamayı yayına al
- **Settings → Pages** → *Source: Deploy from a branch* → Branch: `main`, klasör: `/docs` → *Save*.
- Birkaç dakika sonra adresin: `https://KULLANICI_ADIN.github.io/siberradar/`
- **Settings → Secrets and variables → Actions → Variables** sekmesi → `PAGES_URL` = bu adres
  (özet bildirimlerine tıklayınca uygulama açılsın diye).

### 6. İlk çalıştırma
- **Actions** sekmesi → (istenirse workflow'ları etkinleştir) → **Haberleri topla** → **Run workflow**.
- Telefonuna “✅ Haber botu kuruldu” bildirimi gelmeli. Bundan sonra her saat kendiliğinden çalışır.

### 7. Uygulamayı telefona ekle
Pages adresini telefonda aç:
- Android (Chrome): ⋮ menü → **Ana ekrana ekle / Uygulamayı yükle**
- iPhone (Safari): Paylaş → **Ana Ekrana Ekle**

---

## Özelleştirme

| Ne? | Nerede? |
|---|---|
| Kaynak ekle/çıkar | `feeds.json` (RSS veya Atom adresi) |
| Neyin “kritik” sayılacağı | `news_bot.py` → `CRITICAL_PATTERNS` |
| Çalışma sıklığı | `.github/workflows/news.yml` → `cron` (ör. `17 */2 * * *` = 2 saatte bir) |
| Tek seferde kaç kritik bildirim | `news_bot.py` → `MAX_CRITICAL_PUSH` |
| Gece sessizliği | ntfy uygulamasında konu ayarları → bildirim/rahatsız etme ayarları |
| Günün kavramları | `docs/index.html` → `TERMS` listesi |
| Günün dersi saati | Variables: `DAILY_HOUR` (varsayılan 18, İstanbul saati) |
| Dersleri düzenle / yeni ders ekle | `docs/lessons.json` (`anahtar` = habere eşleşme kalıbı; dosyadaki sıra önceliktir) |

Yerelde denemek için (bildirim göndermeden ekrana yazar):

```powershell
python news_bot.py --dry-run
```

## Kendini geliştirmek için öneriler
- **Pratik:** TryHackMe (başlangıç yolları), HackTheBox Academy, picoCTF, PortSwigger Web Security Academy (ücretsiz)
- **Temel kaynaklar:** OWASP Top 10, OWASP Top 10 for LLM Applications, MITRE ATT&CK
- **Alışkanlık:** Her gün “Kritik” sekmesinden 1 haberi seç, ilgili CVE'yi NVD'de aç ve
  “Ne tür açık? Kim etkileniyor? Nasıl korunulur?” sorularına 3 cümleyle cevap yaz.
  Uygulamadaki ★ ile kaydedip haftalık tekrar et.
