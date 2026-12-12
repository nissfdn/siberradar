// SiberRadar — Android arka plan kontrolü (Capacitor Background Runner)
// Android bunu ~30 dakikada bir birkaç saniyeliğine çalıştırır; uygulama sürekli açık kalmaz.
// Küçük alerts.json dosyasını indirir, yeni kritik haber veya günün dersi varsa bildirim gösterir.
const ALERTS_URL = "https://nissfdn.github.io/siberradar/alerts.json";
const MAX_SINGLE = 3;   // tek kontrolde en fazla kaç kritik haber ayrı bildirim olsun

async function kvGet(key) {
  try {
    const r = await Promise.resolve(CapacitorKV.get(key));
    return r && typeof r === "object" ? r.value : r;
  } catch (e) { return null; }
}
async function kvSet(key, value) {
  try { await Promise.resolve(CapacitorKV.set(key, value)); } catch (e) {}
}

addEventListener("setName", async (resolve, reject, args) => {
  await kvSet("name", (args && args.name) || "");
  resolve();
});

addEventListener("checkNews", async (resolve, reject, args) => {
  try {
    const res = await fetch(ALERTS_URL + "?t=" + Date.now());
    if (!res.ok) throw new Error("HTTP " + res.status);
    const a = await res.json();
    const name = (await kvGet("name")) || "";
    const seenRaw = await kvGet("seenCrit");
    const firstRun = !seenRaw;                       // ilk kontrolde eski haberler için bildirim yağdırma
    const seen = firstRun ? [] : JSON.parse(seenRaw);
    const fresh = (a.critical || []).filter(c => !seen.includes(c.id));

    const notes = [];
    let nid = Math.floor(Date.now() / 1000) % 1000000;
    const soon = () => new Date(Date.now() + 1500);
    if (!firstRun) {
      for (const c of fresh.slice(0, MAX_SINGLE)) {
        notes.push({
          id: nid++, scheduleAt: soon(), smallIcon: "ic_stat_shield",
          title: (c.kev ? "🚨 Aktif sömürü · " : "🚨 ") + c.source,
          body: c.title + (c.konu ? "\n📚 İlgili ders: " + c.konu : ""),
        });
      }
      if (fresh.length > MAX_SINGLE) {
        notes.push({
          id: nid++, scheduleAt: soon(), smallIcon: "ic_stat_shield",
          title: "🚨 " + (fresh.length - MAX_SINGLE) + " kritik haber daha",
          body: "Kritik sekmesinden hepsine bakabilirsin.",
        });
      }
    }
    await kvSet("seenCrit", JSON.stringify((a.critical || []).map(c => c.id).concat(seen).slice(0, 300)));

    if (a.daily && a.daily.date) {
      const last = await kvGet("dailyDate");
      if (last !== a.daily.date) {
        notes.push({
          id: nid++, scheduleAt: soon(), smallIcon: "ic_stat_shield",
          title: "🎓 " + (name ? name + ", günün dersi: " : "Günün dersi: ") + a.daily.konu,
          body: a.daily.text + "\n📝 3 soruluk test seni bekliyor.",
        });
        await kvSet("dailyDate", a.daily.date);
      }
    }

    if (notes.length) await Promise.resolve(CapacitorNotifications.schedule(notes));
    resolve();
  } catch (err) {
    reject(err);
  }
});
