# 🛡 SiberRadar — Siber Güvenlik & AI Haber Takipçisi

Güncel **siber güvenlik** ve **yapay zekâ** haberlerini takip edip onlardan **öğrenmen** için bir
telefon uygulaması. Her haber, konusunu anlatan hazır bir Türkçe **derse** bağlanır: nedir,
saldırı senaryosu, nasıl önlenir ve 3 soruluk test. **Tamamen ücretsiz**: API anahtarı ya da
ödeme gerekmez, bilgisayarının açık olması da gerekmez.

## Nasıl çalışır?

```
GitHub Actions (her saat)              Telefonun (SiberRadar APK)
┌──────────────────────────┐          ┌───────────────────────────────┐
│ news_bot.py              │          │ 📱 Haberler, 25 ders, test, XP │
│  • 13 RSS + CISA KEV     │──Pages──▶│    (news.json'u açılışta çeker)│
│  • kritik haber tespiti  │          │                               │
│  • haber → ders eşleşme  │          │ 🔔 Arka plan kontrolü         │
│  • docs/alerts.json      │──Pages──▶│    (~30 dk'da bir, birkaç KB) │
└──────────────────────────┘          └───────────────────────────────┘
GitHub Actions (uygulama değişince) → APK derler, imzalar, Releases'e koyar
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

- **Bildirimleri uygulamanın kendisi gösterir** (ntfy gibi ayrı bir uygulama gerekmez). Android uygulamayı
  ~30 dakikada bir birkaç saniyeliğine uyandırır; uygulama küçük `alerts.json` dosyasına bakar:
  - Yeni **kritik haber** (zero-day, aktif sömürülen açık, RCE, CVSS 9-10, veri ihlali, CISA KEV) → ayrı bildirim
    (tek seferde en fazla 3, fazlası tek özet).
  - Her akşam **🎓 Günün dersi** (adınla: “Deniz, günün dersi: XSS”).
- İlk açılışta **adını sorar**; seni adınla karşılar (Günaydın / İyi akşamlar…).
- Uygulamada: Akış / Kritik / Öğren / Kayıtlı sekmeleri, arama, haber kaydetme, okundu işareti,
  **Günün kavramı** kartı ve kavram sözlüğü.

**Kaynaklar:** The Hacker News, BleepingComputer, Krebs on Security, Dark Reading, SecurityWeek,
CISA Advisories, Schneier, CISA KEV · OpenAI, Google AI, Hugging Face, The Verge AI,
TechCrunch AI, MIT Technology Review. (`feeds.json`'dan ekleyip çıkarabilirsin.)

---

## Telefona kurulum

1. Telefonda şu adresi aç: **https://github.com/nissfdn/siberradar/releases/latest**
2. **SiberRadar.apk** dosyasına dokun ve indir.
3. İndirilen dosyayı aç. Android “bilinmeyen uygulama” izni isterse, sadece o anki uygulamaya
   (Chrome veya Dosyalar) izin ver; kurulumdan sonra bu izni kapatabilirsin.
   Play Protect “tanınmayan uygulama” derse **Yine de yükle** de.
4. Uygulamayı aç, adını yaz, bildirim iznine **İzin ver** de.
5. (Önerilir) **Ayarlar → Uygulamalar → SiberRadar → Pil → Kısıtlama yok**. Bazı markalar
   (Xiaomi, Huawei, Samsung) arka plan kontrollerini uyutabilir; bu ayar bildirimlerin gecikmesini önler.

### Güncelleme
- **Haberler** her saat kendiliğinden güncellenir; APK'yı yeniden kurmana gerek yok.
- **Uygulama** (ekranlar, dersler) değişince GitHub yeni bir APK derler ve Releases'e koyar
  (`APK derle` workflow'u). Yeni APK'yı eskisinin üzerine kurarsın; XP, seri ve kayıtların silinmez.
- Her APK aynı imza anahtarıyla imzalanır. Anahtar GitHub'da **Secrets** olarak
  (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`) ve bilgisayarında depo dışındaki
  yedek klasöründe durur. **Yedeği kaybetme ve kimseyle paylaşma.**

### Web sürümü
Uygulama aynı zamanda **https://nissfdn.github.io/siberradar/** adresinde de çalışır
(iPhone için Safari → Paylaş → Ana Ekrana Ekle). Web sürümünde arka plan bildirimi yoktur.

---

## Özelleştirme

| Ne? | Nerede? |
|---|---|
| Kaynak ekle/çıkar | `feeds.json` (RSS veya Atom adresi) |
| Neyin “kritik” sayılacağı | `news_bot.py` → `CRITICAL_PATTERNS` |
| Çalışma sıklığı | `.github/workflows/news.yml` → `cron` (ör. `17 */2 * * *` = 2 saatte bir) |
| Tek seferde kaç kritik bildirim | `docs/runner.js` → `MAX_SINGLE` |
| Kontrol sıklığı (dakika) | `app/capacitor.config.json` → `interval` (Android en az 15) |
| Gece sessizliği | Telefonun **Rahatsız etme** modu ya da Ayarlar → Bildirimler → SiberRadar |
| Günün kavramları | `docs/index.html` → `TERMS` listesi |
| Günün dersi saati | Variables: `DAILY_HOUR` (varsayılan 18, İstanbul saati) |
| Dersleri düzenle / yeni ders ekle | `docs/lessons.json` (`anahtar` = habere eşleşme kalıbı; dosyadaki sıra önceliktir) |

Yerelde denemek için (dosyalara yazmadan özet basar):

```powershell
python news_bot.py --dry-run
```

## Kendini geliştirmek için öneriler
- **Pratik:** TryHackMe (başlangıç yolları), HackTheBox Academy, picoCTF, PortSwigger Web Security Academy (ücretsiz)
- **Temel kaynaklar:** OWASP Top 10, OWASP Top 10 for LLM Applications, MITRE ATT&CK
- **Alışkanlık:** Her gün “Kritik” sekmesinden 1 haberi seç, ilgili CVE'yi NVD'de aç ve
  “Ne tür açık? Kim etkileniyor? Nasıl korunulur?” sorularına 3 cümleyle cevap yaz.
  Uygulamadaki ★ ile kaydedip haftalık tekrar et.
