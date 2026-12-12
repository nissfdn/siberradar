"""Siber guvenlik + AI haber botu.

RSS/Atom kaynaklarini ve CISA KEV listesini tarar, yeni haberleri
docs/news.json dosyasina yazar ve ntfy uzerinden telefona bildirim gonderir.
Sadece Python standart kutuphanesini kullanir.

Ortam degiskenleri:
  NTFY_TOPIC   ntfy konu adi (bos ise bildirim gonderilmez)
  NTFY_SERVER  varsayilan https://ntfy.sh
  NTFY_TOKEN   (istege bagli) ozel ntfy sunucusu icin erisim anahtari
  PAGES_URL    (istege bagli) bildirime tiklaninca acilacak okuyucu adresi

Kullanim:
  python news_bot.py            # normal calisma
  python news_bot.py --dry-run  # bildirim gondermeden ekrana yazar
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FEEDS_FILE = ROOT / "feeds.json"
SEEN_FILE = ROOT / "data" / "seen.json"
NEWS_FILE = ROOT / "docs" / "news.json"
LESSONS_FILE = ROOT / "docs" / "lessons.json"

MAX_NEWS = 400            # okuyucuda tutulacak haber sayisi
MAX_SEEN = 6000           # hatirlanan haber kimligi sayisi
MAX_CRITICAL_PUSH = 5     # tek calismada tek tek gonderilecek kritik haber
MAX_DIGEST_LINES = 8      # ozet bildirimindeki baslik sayisi
KEV_DAYS = 3              # CISA KEV icin kac gun geriye bakilsin
DAILY_HOUR = int(os.environ.get("DAILY_HOUR", "18") or 18)  # "Gunun dersi" saati (Istanbul)
USER_AGENT = "Mozilla/5.0 (compatible; CyberNewsBot/1.0)"

CRITICAL_PATTERNS = [
    r"zero[- ]?day", r"\b0[- ]?day\b", r"actively exploited", r"exploited in the wild",
    r"under active exploitation", r"emergency (patch|update)", r"critical (flaw|vulnerability|bug)",
    r"remote code execution", r"\bRCE\b", r"CVSS (score of )?(9|10)", r"supply[- ]chain attack",
    r"backdoor", r"mass exploitation", r"data breach",
]
AI_PATTERNS = [
    r"\bAI\b", r"\bLLMs?\b", r"artificial intelligence", r"machine learning", r"prompt injection",
    r"deepfake", r"\bGPT", r"chatbot", r"\bagentic\b", r"\bAI agents?\b", r"generative",
    r"\bClaude\b", r"\bGemini\b", r"\bCopilot\b",
]
SECURITY_PATTERNS = [
    r"security", r"vulnerab", r"exploit", r"malware", r"jailbreak", r"prompt injection",
    r"attack", r"breach", r"privacy", r"phishing", r"red[- ]team",
]

CRIT_RE = re.compile("|".join(CRITICAL_PATTERNS), re.I)
AI_RE = re.compile("|".join(AI_PATTERNS), re.I)
SEC_RE = re.compile("|".join(SECURITY_PATTERNS), re.I)
TAG_RE = re.compile(r"<[^>]+>")


# ---------------------------------------------------------------- yardimcilar

def fetch(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def clean_text(raw: str | None, limit: int = 280) -> str:
    if not raw:
        return ""
    text = html.unescape(TAG_RE.sub(" ", raw))
    text = re.sub(r"\s+", " ", text).strip()
    return text[: limit - 1] + "…" if len(text) > limit else text


def parse_date(raw: str | None) -> datetime | None:
    if not raw:
        return None
    raw = raw.strip()
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def make_id(link: str, title: str) -> str:
    return hashlib.sha1((link or title).strip().encode("utf-8")).hexdigest()[:16]


def local(tag: str) -> str:
    """'{namespace}name' -> 'name'"""
    return tag.rsplit("}", 1)[-1]


def child_text(el: ET.Element, *names: str) -> str | None:
    for c in el:
        if local(c.tag) in names and (c.text or "").strip():
            return c.text
    return None


# ---------------------------------------------------------------- ayristirma

def parse_feed(data: bytes) -> list[dict]:
    root = ET.fromstring(data)
    entries = []
    for el in root.iter():
        name = local(el.tag)
        if name == "item":  # RSS
            link = child_text(el, "link") or child_text(el, "guid") or ""
            entries.append({
                "title": child_text(el, "title"),
                "link": link.strip(),
                "summary": child_text(el, "description", "encoded"),
                "date": child_text(el, "pubDate", "date", "published", "updated"),
            })
        elif name == "entry":  # Atom
            link = ""
            for c in el:
                if local(c.tag) == "link" and c.get("rel", "alternate") == "alternate":
                    link = c.get("href", "")
                    break
            entries.append({
                "title": child_text(el, "title"),
                "link": link.strip(),
                "summary": child_text(el, "summary", "content"),
                "date": child_text(el, "published", "updated"),
            })
    return entries


def classify(title: str, summary: str, category: str) -> list[str]:
    text = f"{title} {summary}"
    tags = []
    if category == "security":
        if CRIT_RE.search(title) or CRIT_RE.search(summary[:200]):
            tags.append("kritik")
        if AI_RE.search(text):
            tags.append("ai-guvenlik")
    elif category == "ai" and SEC_RE.search(text):
        tags.append("ai-guvenlik")
    return tags


def load_source(source: dict, category: str) -> tuple[str, list[dict], str | None]:
    try:
        raw_entries = parse_feed(fetch(source["url"]))
    except Exception as exc:  # bir kaynak bozuksa digerleri calismaya devam eder
        return source["name"], [], f"{type(exc).__name__}: {exc}"
    items = []
    for e in raw_entries[:40]:
        title = clean_text(e["title"], 200)
        if not title:
            continue
        summary = clean_text(e["summary"])
        dt = parse_date(e["date"]) or datetime.now(timezone.utc)
        items.append({
            "id": make_id(e["link"], title),
            "title": title,
            "link": e["link"],
            "summary": summary,
            "source": source["name"],
            "category": category,
            "tags": classify(title, summary, category),
            "published": dt.isoformat(timespec="seconds"),
        })
    return source["name"], items, None


def load_kev(url: str) -> tuple[str, list[dict], str | None]:
    try:
        data = json.loads(fetch(url, timeout=30))
    except Exception as exc:
        return "CISA KEV", [], f"{type(exc).__name__}: {exc}"
    cutoff = (datetime.now(timezone.utc) - timedelta(days=KEV_DAYS)).date()
    items = []
    for v in data.get("vulnerabilities", []):
        try:
            added = datetime.fromisoformat(v["dateAdded"]).date()
        except (KeyError, ValueError):
            continue
        if added < cutoff:
            continue
        cve = v.get("cveID", "")
        title = f"{cve}: {v.get('vendorProject', '')} {v.get('product', '')} — aktif olarak sömürülüyor"
        ransomware = v.get("knownRansomwareCampaignUse") == "Known"
        summary = clean_text(
            f"{v.get('vulnerabilityName', '')}. {v.get('shortDescription', '')} "
            f"Önerilen eylem: {v.get('requiredAction', '')} Son tarih: {v.get('dueDate', '')}."
            + (" Fidye yazılımı kampanyalarında kullanıldığı biliniyor." if ransomware else ""),
            400,
        )
        items.append({
            "id": make_id(f"kev:{cve}", title),
            "title": title,
            "link": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "summary": summary,
            "source": "CISA KEV",
            "category": "security",
            "tags": ["kritik", "kev"] + (["fidye"] if ransomware else []),
            "published": datetime.combine(added, datetime.min.time(), timezone.utc).isoformat(timespec="seconds"),
        })
    return "CISA KEV", items, None


# ---------------------------------------------------------------- bildirim

def push(title: str, message: str, *, priority: int = 3, tags: list[str] | None = None,
         click: str | None = None, dry_run: bool = False) -> None:
    topic = os.environ.get("NTFY_TOPIC", "").strip()
    if dry_run or not topic:
        print(f"\n[BILDIRIM p{priority}] {title}\n{message}\n -> {click or '-'}")
        return
    server = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
    body = {"topic": topic, "title": title, "message": message, "priority": priority,
            "tags": tags or []}
    if click:
        body["click"] = click
    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    token = os.environ.get("NTFY_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(server, data=json.dumps(body).encode("utf-8"), headers=headers)
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as exc:
        print(f"Bildirim gonderilemedi: {exc}", file=sys.stderr)


# ---------------------------------------------------------------- dersler

def load_library() -> tuple[dict, list]:
    """docs/lessons.json -> ({id: ders}, [(id, regex, genel_mi), ...]) — dosyadaki sira oncelik sirasidir."""
    lessons = read_json(LESSONS_FILE, {}).get("lessons", [])
    patterns = [(l["id"], re.compile(l["anahtar"], re.I), bool(l.get("genel"))) for l in lessons]
    return {l["id"]: l for l in lessons}, patterns


def match_lesson(item: dict, patterns: list) -> str | None:
    """Once ozel dersler, sonra genel dersler; her grupta once baslik, sonra baslik+ozet denenir."""
    if item["category"] != "security" and "ai-guvenlik" not in item["tags"]:
        return None
    for genel in (False, True):
        for text in (item["title"], f"{item['title']} {item['summary']}"):
            for lid, rx, g in patterns:
                if g == genel and rx.search(text):
                    return lid
    return None


def lesson_link(lesson_id: str, item: dict | None = None) -> str | None:
    pages = os.environ.get("PAGES_URL", "").strip()
    if pages:
        return f"{pages.rstrip('/')}/#ders={lesson_id}"
    return item["link"] if item else None


def notify(new_items: list[dict], library: dict, dry_run: bool) -> None:
    pages = os.environ.get("PAGES_URL", "").strip() or None
    critical = [i for i in new_items if "kritik" in i["tags"]]
    others = [i for i in new_items if "kritik" not in i["tags"]]

    for item in critical[:MAX_CRITICAL_PUSH]:
        body, click = f"{item['title']}\n\n{item['summary'][:160]}", item["link"] or pages
        if item.get("ders") in library:
            body += f"\n\n📚 İlgili ders: {library[item['ders']]['konu']}"
        push(f"🚨 {item['source']}", body, priority=5 if "kev" in item["tags"] else 4,
             tags=["rotating_light"], click=click, dry_run=dry_run)
    others = critical[MAX_CRITICAL_PUSH:] + others  # kalan kritikler ozete girer

    if others:
        sec = sum(1 for i in others if i["category"] == "security")
        ai = len(others) - sec
        lines = []
        for i in others[:MAX_DIGEST_LINES]:
            icon = "🛡" if i["category"] == "security" else "🤖"
            lines.append(f"{icon} {i['title']}")
        if len(others) > MAX_DIGEST_LINES:
            lines.append(f"… ve {len(others) - MAX_DIGEST_LINES} haber daha")
        push(f"📰 {len(others)} yeni haber (🛡 {sec} · 🤖 {ai})", "\n".join(lines),
             priority=3, tags=["newspaper"], click=pages, dry_run=dry_run)


# ---------------------------------------------------------------- ana akis

def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def main() -> int:
    dry_run = "--dry-run" in sys.argv
    feeds = read_json(FEEDS_FILE, {})

    jobs = [(s, cat) for cat in ("security", "ai") for s in feeds.get(cat, [])]
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(load_source, s, cat) for s, cat in jobs]
        if feeds.get("cisa_kev"):
            futures.append(pool.submit(load_kev, feeds["cisa_kev"]))
        results = [f.result() for f in futures]

    fetched: dict[str, dict] = {}
    errors = {}
    for name, items, err in results:
        if err:
            errors[name] = err
            print(f"  ✗ {name}: {err}")
        else:
            print(f"  ✓ {name}: {len(items)} haber")
        for item in items:
            fetched.setdefault(item["id"], item)

    seen_state = read_json(SEEN_FILE, None)
    first_run = seen_state is None
    state = seen_state or {"ids": []}
    seen = set(state["ids"])

    # okuyucu verisi
    old_news = read_json(NEWS_FILE, {}).get("items", [])
    merged = {i["id"]: i for i in old_news}
    merged.update(fetched)
    news = sorted(merged.values(), key=lambda i: i["published"], reverse=True)[:MAX_NEWS]

    # her haberi kutuphanedeki bir dersle eslestir (kutuphane degisirse eskiler de guncellenir)
    library, patterns = load_library()
    for item in news:
        item.pop("ders", None)
        lid = match_lesson(item, patterns)
        if lid:
            item["ders"] = lid
    print(f"{sum(1 for i in news if i.get('ders'))} haber bir dersle eşleşti ({len(library)} ders).")
    by_id = {i["id"]: i for i in news}

    new_items = [by_id.get(i["id"], i) for i in fetched.values() if i["id"] not in seen]
    new_items.sort(key=lambda i: i["published"], reverse=True)
    print(f"\n{len(fetched)} haber tarandi, {len(new_items)} yeni.")

    write_json(NEWS_FILE, {
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "errors": errors,
        "items": news,
    })

    # bildirim
    if first_run:
        push("✅ Haber botu kuruldu",
             f"{len(fetched)} haber yüklendi. Bundan sonra yeni haberler ve dersler geldikçe bildirim, her akşam da günün dersini alacaksın.",
             tags=["white_check_mark"], click=os.environ.get("PAGES_URL") or None, dry_run=dry_run)
    elif new_items:
        notify(new_items, library, dry_run)
    daily_lesson(news, library, state, dry_run)

    if not dry_run:
        state["ids"] = ([i["id"] for i in new_items] + state["ids"])[:MAX_SEEN]
        write_json(SEEN_FILE, state)
    return 0


def daily_lesson(news: list[dict], library: dict, state: dict, dry_run: bool) -> None:
    """Her aksam (Istanbul saatiyle DAILY_HOUR sonrasi) bir 'Gunun dersi' bildirimi gonderir.

    Son 2 gunde en cok habere konu olan ve yakin zamanda gonderilmemis ders secilir;
    gundemde uygun ders yoksa kutuphanedeki siradaki ders gonderilir, boylece her gun bir ders gelir.
    """
    if not library:
        return
    now_tr = datetime.now(timezone.utc) + timedelta(hours=3)
    today = now_tr.date().isoformat()
    if now_tr.hour < DAILY_HOUR or state.get("daily_sent") == today:
        return
    recent = set(state.get("daily_ids", [])[:10])
    cutoff = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    counts: dict[str, int] = {}
    for i in news:
        if i.get("ders") in library and i["published"] >= cutoff:
            counts[i["ders"]] = counts.get(i["ders"], 0) + 1
    # genel dersler ozel konularin arkasinda kalsin
    trending = sorted((lid for lid in counts if lid not in recent),
                      key=lambda lid: (bool(library[lid].get("genel")), -counts[lid]))
    lid = trending[0] if trending else next((x for x in library if x not in recent), next(iter(library)))
    d = library[lid]
    gundem = f"\nBu konu son 2 günde {counts[lid]} haberde geçti." if counts.get(lid) else ""
    push(f"🎓 Günün dersi: {d['konu']}",
         f"{d['ozet'][:150]}…{gundem}\n\n📝 {len(d['quiz'])} soruluk test seni bekliyor.",
         priority=3, tags=["mortar_board"], click=lesson_link(lid), dry_run=dry_run)
    state["daily_sent"] = today
    state["daily_ids"] = ([lid] + state.get("daily_ids", []))[:30]


if __name__ == "__main__":
    sys.exit(main())
