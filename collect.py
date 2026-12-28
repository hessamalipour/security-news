#!/usr/bin/env python3
"""Collect security news feeds into small text files. Standard library only."""
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

OUT = Path("docs")
KEEP_DAYS = 14
PAGE_CHARS = 35000
MAX_BYTES = 8_000_000
USER_AGENT = "security-news-collector/1.0 (personal RSS reader)"

KEV_NAME = "CISA KEV"
KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/"
           "develop/known_exploited_vulnerabilities.json")

# (name, feed URL, warn if the newest item is older than this many days)
FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", 3),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", 3),
    ("SecurityWeek", "https://www.securityweek.com/feed/", 4),
    ("The Record", "https://therecord.media/feed", 4),
    ("Security Affairs", "https://securityaffairs.com/feed", 3),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/", 4),
    ("SANS ISC", "https://isc.sans.edu/rssfeed.xml", 4),
    ("Check Point Research", "https://research.checkpoint.com/feed/", 10),
    ("CERT Polska", "https://cert.pl/en/rss.xml", 7),
    ("Sekurak", "https://sekurak.pl/feed/", 5),
    ("Zaufana Trzecia Strona", "https://zaufanatrzeciastrona.pl/feed/", 7),
    ("Niebezpiecznik", "https://feeds.feedburner.com/niebezpiecznik", 14),
]

IMPORTANT = re.compile(
    r"actively exploited|under active|exploited in|being exploited|zero[- ]?day|0-day|"
    r"in the wild|critical|unauthenticated|pre-auth|without (a )?log|backdoor|"
    r"supply[- ]chain|aktywnie wykorzyst|krytyczn|cyberatak|wyciek",
    re.IGNORECASE)
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("response too large")
    return data


def clean(text):
    text = re.sub(r"<[^>]+>", " ", text or "")
    return " ".join(text.replace("|", "/").split())


def parse_date(text):
    text = (text or "").strip()
    if not text:
        return None
    try:
        value = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        try:
            value = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_feed(data):
    """Read RSS 2.0, RSS 1.0 or Atom."""
    root = ET.fromstring(data.strip())
    items = []
    for node in root.iter():
        if local(node.tag) not in ("item", "entry"):
            continue
        fields = {}
        for child in node:
            name = local(child.tag)
            if name == "link" and child.get("href"):
                if child.get("rel", "alternate") == "alternate":
                    fields["link"] = child.get("href")
            elif child.text:
                fields.setdefault(name, child.text.strip())
        title, link = clean(fields.get("title")), fields.get("link", "").strip()
        if not title or not link.startswith(("http://", "https://")):
            continue
        date = next((d for d in (parse_date(fields.get(k)) for k in
                    ("pubDate", "published", "date", "updated")) if d), None)
        summary = clean(fields.get("description") or fields.get("summary") or "")
        text = f"{title} {summary}"
        items.append({
            "title": title[:200], "link": link, "date": date,
            "cves": sorted({c.upper() for c in CVE.findall(text)})[:6],
            "important": bool(IMPORTANT.search(text)),
        })
    return items


def parse_kev(data):
    catalog = json.loads(data)
    items = []
    for v in catalog["vulnerabilities"]:
        items.append({
            "title": clean(f"EXPLOITED: {v['vendorProject']} {v['product']} - "
                           f"{v['vulnerabilityName']} (fix due {v.get('dueDate', '?')})"),
            "link": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            "date": parse_date(v["dateAdded"]),
            "cves": [v["cveID"]],
            "important": True,
        })
    return items, catalog.get("catalogVersion", "?")


def stamp(value):
    return value.strftime("%Y-%m-%d %H:%MZ") if value else "never"


def line(item):
    cves = " ".join(item["cves"]) or "-"
    return (f"{stamp(parse_date(item['date']))} | {item['source']} | "
            f"{item['title']} | {cves} | {item['link']}")


def write_pages(prefix, heading, items, now):
    """Split into files small enough to read in one go."""
    pages, current, size = [], [], 0
    for item in items:
        text = line(item)
        if current and size + len(text) > PAGE_CHARS:
            pages.append(current)
            current, size = [], 0
        current.append(text)
        size += len(text) + 1
    pages.append(current)
    for old in OUT.glob(f"{prefix}-*.txt"):
        old.unlink()
    for number, page in enumerate(pages, 1):
        head = (f"{heading}\nGenerated: {stamp(now)}\n"
                f"Page {number} of {len(pages)}, {len(items)} items total\n\n")
        (OUT / f"{prefix}-{number}.txt").write_text(
            head + "\n".join(page) + "\n", encoding="utf-8")
    return len(pages)


def run(now, getter=fetch):
    OUT.mkdir(exist_ok=True)
    store_file = OUT / "store.json"
    store = (json.loads(store_file.read_text(encoding="utf-8"))
             if store_file.exists() else {"items": {}, "sources": {}})
    cutoff = now - timedelta(days=KEEP_DAYS)
    status, working = [], 0

    for name, url, max_age in [(KEV_NAME, KEV_URL, None)] + FEEDS:
        info = store["sources"].get(name, {})
        note = ""
        try:
            data = getter(url)
            if name == KEV_NAME:
                items, version = parse_kev(data)
                note = f"catalog {version}"
            else:
                items = parse_feed(data)
            if not items:
                raise ValueError("no items found")
            dates = [i["date"] for i in items if i["date"]]
            newest = max(dates) if dates else None
            state = "OK"
            if max_age and (not newest or newest < now - timedelta(days=max_age)):
                state = "STALE"
            info.update(last_ok=now.isoformat(),
                        newest=newest.isoformat() if newest else None)
            working += 1
            for item in items:
                if item["date"] and item["date"] < cutoff:
                    continue
                key = f"{name}|{item['link']}"
                known = store["items"].get(key)
                first_seen = known["first_seen"] if known else now.isoformat()
                date = item["date"] or parse_date(first_seen)
                store["items"][key] = dict(item, source=name, date=date.isoformat(),
                                           first_seen=first_seen)
        except Exception as error:  # one bad source must not stop the others
            state = "FAIL"
            note = clean(f"{type(error).__name__}: {error}")[:120]
        store["sources"][name] = info
        status.append(f"{state:5} | {name} | last good read "
                      f"{stamp(parse_date(info.get('last_ok')))} | newest item "
                      f"{stamp(parse_date(info.get('newest')))} | {note}")

    store["items"] = {k: v for k, v in store["items"].items()
                      if parse_date(v["date"]) >= cutoff}
    ordered = sorted(store["items"].values(), key=lambda i: i["date"], reverse=True)
    day_ago = (now - timedelta(hours=24))
    new = [i for i in ordered if parse_date(i["date"]) >= day_ago
           or parse_date(i["first_seen"]) >= day_ago and i["source"] != KEV_NAME
           and parse_date(i["date"]) >= now - timedelta(days=3)]
    important = [i for i in ordered if i["important"]]

    new_pages = write_pages("new", "NEW (last 24 hours)", new, now)
    important_pages = write_pages(
        "important", f"STILL IMPORTANT (last {KEEP_DAYS} days)", important, now)
    (OUT / "status.txt").write_text(
        f"Generated: {stamp(now)}\n"
        f"Sources working: {working} of {len(FEEDS) + 1}\n"
        f"Files: new-1..{new_pages}.txt, important-1..{important_pages}.txt\n\n"
        + "\n".join(status) + "\n", encoding="utf-8")
    store_file.write_text(json.dumps(store, ensure_ascii=False, indent=0, sort_keys=True),
                          encoding="utf-8")
    return working


if __name__ == "__main__":
    sys.exit(0 if run(datetime.now(timezone.utc)) else 1)
