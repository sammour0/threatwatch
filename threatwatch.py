#!/usr/bin/env python3
"""
threatwatch.py - posts fresh threat intel to Discord via webhooks.

Sources
  * CISA KEV        - vulnerabilities confirmed exploited in the wild
  * NVD             - newly published CVEs (filtered by CVSS / your keywords)
  * ransomware.live - new victims posted on ransomware (dark web) leak sites
  * RSS news        - BleepingComputer, The Hacker News, The Record, SANS ISC

Usage
  python3 threatwatch.py               # run once (good for cron)
  python3 threatwatch.py --loop 900    # run forever, every 15 min
  python3 threatwatch.py --dry-run     # print alerts, post nothing, save nothing
  python3 threatwatch.py --only kev,ransom

Webhooks come from environment variables (see README.md).
The first run only records what already exists, so the channel isn't flooded.
"""
import argparse
import html
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import feedparser
import requests

# ============================== CONFIG ==============================
CONFIG = {
    # NVD: post any new CVE with a CVSS base score >= this ...
    "min_cvss": 7.0,
    # ... or any new CVE / KEV / victim / headline mentioning one of these
    # (case-insensitive). Matches also get the mention below.
    "watch_keywords": [
        "fortinet", "fortigate", "fortios", "palo alto", "pan-os", "cisco",
        "citrix", "ivanti", "vmware", "exchange", "sharepoint", "wazuh",
        "suricata", "openssh", "jordan",
    ],
    # ransomware.live: only post victims from these ISO country codes
    # (empty list = post every victim worldwide)
    "ransomware_countries": [],
    # Victims from these countries always get the mention
    "highlight_countries": ["JO"],
    # What to ping on a highlight: "@here", "@everyone", "<@&ROLE_ID>", or ""
    "mention": "@here",
    # RSS feeds: name -> URL
    "news_feeds": {
        "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
        "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
        "The Record": "https://therecord.media/feed",
        "SANS ISC": "https://isc.sans.edu/rssfeed_full.xml",
    },
    # News: only post headlines matching these words (empty = post all)
    "news_keywords": [],
    # Safety cap so a backlog never spams the channel
    "max_posts_per_source": 25,
}
# ====================================================================

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RANSOM_URL = "https://api.ransomware.live/v2/recentvictims"

COLORS = {"kev": 0xE74C3C, "cve": 0xE67E22, "ransom": 0x8E44AD, "news": 0x3498DB}
UA = {"User-Agent": "threatwatch/1.0 (+discord alerts)"}
STATE_CAP = 5000

log = logging.getLogger("threatwatch")


# ------------------------------ helpers ------------------------------
def webhook_for(kind):
    return os.environ.get(f"DISCORD_WEBHOOK_{kind.upper()}") or os.environ.get("DISCORD_WEBHOOK")


def get(url, **kw):
    headers = dict(UA)
    headers.update(kw.pop("headers", {}))
    r = requests.get(url, headers=headers, timeout=60, **kw)
    r.raise_for_status()
    return r


def clean(text, limit):
    text = html.unescape(re.sub(r"<[^>]+>", " ", text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def matches(text):
    t = (text or "").lower()
    return [k for k in CONFIG["watch_keywords"] if k.lower() in t]


def field(name, value, inline=True):
    return {"name": name, "value": clean(str(value), 1024) or "-", "inline": inline}


def now_utc():
    return datetime.now(timezone.utc)


# ------------------------------ discord ------------------------------
def post(kind, embeds, mention=False, dry=False):
    """Send embeds (10 per message). Returns True if everything went out."""
    if not embeds:
        return True
    if dry:
        for e in embeds:
            print(f"[{kind}]{' [PING]' if mention else ''} {e.get('title')}  {e.get('url', '')}")
        return True
    hook = webhook_for(kind)
    if not hook:
        log.error("No webhook set for %s (DISCORD_WEBHOOK or DISCORD_WEBHOOK_%s)", kind, kind.upper())
        return False
    for i in range(0, len(embeds), 10):
        payload = {"username": "ThreatWatch", "embeds": embeds[i : i + 10]}
        if mention and CONFIG["mention"]:
            payload["content"] = CONFIG["mention"]
            payload["allowed_mentions"] = {"parse": ["everyone", "roles"]}
        for _ in range(5):
            r = requests.post(hook, json=payload, timeout=30)
            if r.status_code == 429:
                time.sleep(float(r.json().get("retry_after", 2)) + 0.5)
                continue
            if r.status_code >= 400:
                log.error("Discord %s: %s", r.status_code, r.text[:300])
                return False
            break
        time.sleep(1)  # stay well under webhook rate limits
    return True


def send_items(kind, items, dry):
    """items: list of (id, embed, highlight). Returns ids that were delivered."""
    cap = CONFIG["max_posts_per_source"]
    if len(items) > cap:
        log.warning("%s: %d new items, posting newest %d", kind, len(items), cap)
        items = items[-cap:]
    sent = []
    normal = [it for it in items if not it[2]]
    pinged = [it for it in items if it[2]]
    for group, ping in ((pinged, True), (normal, False)):
        if group and post(kind, [e for _, e, _ in group], mention=ping, dry=dry):
            sent += [i for i, _, _ in group]
    return sent


# ------------------------------ sources ------------------------------
def check_kev(state, dry):
    vulns = get(KEV_URL).json().get("vulnerabilities", [])
    vulns.sort(key=lambda v: v.get("dateAdded", ""))
    if "kev" not in state:
        state["kev"] = [v["cveID"] for v in vulns]
        log.info("KEV: seeded %d entries", len(vulns))
        return
    seen = set(state["kev"])
    items = []
    for v in vulns:
        cve = v["cveID"]
        if cve in seen:
            continue
        text = " ".join(str(v.get(k, "")) for k in ("vendorProject", "product", "vulnerabilityName", "shortDescription"))
        embed = {
            "title": clean(f"🚨 KEV: {cve} - {v.get('vendorProject')} {v.get('product')}", 256),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "description": clean(v.get("shortDescription"), 1500),
            "color": COLORS["kev"],
            "fields": [
                field("Vulnerability", v.get("vulnerabilityName"), False),
                field("Added", v.get("dateAdded")),
                field("Fix due (US fed)", v.get("dueDate")),
                field("Ransomware use", v.get("knownRansomwareCampaignUse")),
                field("Action", v.get("requiredAction"), False),
            ],
            "footer": {"text": "CISA Known Exploited Vulnerabilities"},
        }
        items.append((cve, embed, bool(matches(text))))
    state["kev"] += send_items("kev", items, dry)


def cvss(cve):
    best = (None, None)
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []):
            d = m.get("cvssData", {})
            s = d.get("baseScore")
            if s is not None and (best[0] is None or s > best[0]):
                best = (s, d.get("baseSeverity") or m.get("baseSeverity"))
    return best


def check_nvd(state, dry):
    end = now_utc()
    if "nvd_last" not in state:
        state["nvd_last"] = end.isoformat()
        state.setdefault("cve", [])
        log.info("NVD: seeded start time")
        return
    # overlap one hour so late-indexed CVEs aren't missed; dedupe by id
    start = datetime.fromisoformat(state["nvd_last"]) - timedelta(hours=1)
    start = max(start, end - timedelta(days=7))
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    vulns, idx = [], 0
    while True:
        data = get(NVD_URL, headers=headers, params={
            "pubStartDate": start.strftime(fmt), "pubEndDate": end.strftime(fmt),
            "resultsPerPage": 2000, "startIndex": idx,
        }).json()
        vulns += data.get("vulnerabilities", [])
        idx += data.get("resultsPerPage", 0)
        if idx >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
            break
        time.sleep(6 if not headers else 1)  # NVD rate limit
    seen = set(state.get("cve", []))
    items = []
    for wrap in vulns:
        c = wrap.get("cve", {})
        cid = c.get("id")
        if not cid or cid in seen or c.get("vulnStatus") == "Rejected":
            continue
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        score, sev = cvss(c)
        hits = matches(desc)
        if not hits and (score is None or score < CONFIG["min_cvss"]):
            continue
        embed = {
            "title": f"🛡️ {cid} - CVSS {score if score is not None else 'n/a'} {sev or ''}".strip(),
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "description": clean(desc, 1500),
            "color": COLORS["cve"],
            "fields": [field("Published", c.get("published", "")[:10])],
            "footer": {"text": "NVD" + (f" | matched: {', '.join(hits)}" if hits else "")},
        }
        items.append((cid, embed, bool(hits)))
    state["cve"] = state.get("cve", []) + send_items("cve", items, dry)
    state["nvd_last"] = end.isoformat()


def check_ransom(state, dry):
    data = get(RANSOM_URL).json()
    victims = data if isinstance(data, list) else data.get("victims", data.get("data", []))

    def g(v, *keys):
        return next((v[k] for k in keys if v.get(k)), "")

    def vid(v):
        return f"{g(v, 'group', 'group_name')}|{g(v, 'victim', 'post_title')}".lower()

    if "ransom" not in state:
        state["ransom"] = [vid(v) for v in victims]
        log.info("ransomware.live: seeded %d victims", len(victims))
        return
    seen = set(state["ransom"])
    allowed = {c.upper() for c in CONFIG["ransomware_countries"]}
    hl = {c.upper() for c in CONFIG["highlight_countries"]}
    items = []
    for v in reversed(victims):  # oldest first
        key = vid(v)
        if key in seen:
            continue
        country = str(g(v, "country")).upper()
        if allowed and country not in allowed:
            seen.add(key)
            state["ransom"].append(key)  # remember it, just don't post
            continue
        victim, grp = g(v, "victim", "post_title"), g(v, "group", "group_name")
        desc = g(v, "description")
        link = g(v, "url", "permalink")
        if "ransomware.live" not in str(link):  # never link to .onion sites
            link = f"https://www.ransomware.live/group/{grp}"
        embed = {
            "title": clean(f"💀 {victim}", 256),
            "url": link,
            "description": clean(desc, 800),
            "color": COLORS["ransom"],
            "fields": [
                field("Group", grp),
                field("Country", country or "?"),
                field("Sector", g(v, "activity", "sector") or "?"),
                field("Website", g(v, "domain", "website") or "?"),
                field("Discovered", str(g(v, "discovered", "attackdate"))[:16]),
            ],
            "footer": {"text": "ransomware.live (leak-site monitoring)"},
        }
        items.append((key, embed, country in hl or bool(matches(f"{victim} {desc}"))))
    state["ransom"] += send_items("ransom", items, dry)


def check_news(state, dry):
    first = "news" not in state
    seen = set(state.get("news", []))
    state.setdefault("news", [])
    items, seeded = [], 0
    for name, url in CONFIG["news_feeds"].items():
        try:
            feed = feedparser.parse(get(url).content)
        except Exception as e:
            log.warning("news: %s failed: %s", name, e)
            continue
        for e in reversed(feed.entries[:30]):
            key = e.get("id") or e.get("link")
            if not key or key in seen:
                continue
            if first:
                state["news"].append(key)
                seeded += 1
                continue
            title, summary = e.get("title", ""), e.get("summary", "")
            nk = [k for k in CONFIG["news_keywords"] if k.lower() in f"{title} {summary}".lower()]
            if CONFIG["news_keywords"] and not nk:
                state["news"].append(key)
                continue
            embed = {
                "title": clean(f"📰 {title}", 256),
                "url": e.get("link"),
                "description": clean(summary, 350),
                "color": COLORS["news"],
                "footer": {"text": name},
            }
            items.append((key, embed, bool(matches(title))))
    if first:
        log.info("news: seeded %d headlines", seeded)
        return
    state["news"] += send_items("news", items, dry)



# ------------------------------ digest ------------------------------
def section(kind, title, lines, dry):
    body, used = [], 0
    for ln in lines:
        if used + len(ln) + 1 > 3900:
            body.append(f"…and {len(lines) - len(body)} more")
            break
        body.append(ln)
        used += len(ln) + 1
    embed = {"title": title, "color": COLORS[kind],
             "description": "\n".join(body) or "Nothing in this window.",
             "timestamp": now_utc().isoformat()}
    return post(kind, [embed], dry=dry)


def digest(dry):
    """Post a summary of the latest items from every source (ignores state)."""
    now = now_utc()
    ok = True
    try:  # KEV: added in the last 7 days
        cutoff = (now - timedelta(days=7)).date().isoformat()
        vulns = [v for v in get(KEV_URL).json().get("vulnerabilities", []) if v.get("dateAdded", "") >= cutoff]
        vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
        lines = [clean(f"`{v['dateAdded'][5:]}` [{v['cveID']}](https://nvd.nist.gov/vuln/detail/{v['cveID']}) "
                       f"{v.get('vendorProject')} {v.get('product')}"
                       f"{' 💰ransomware' if v.get('knownRansomwareCampaignUse') == 'Known' else ''}", 250) for v in vulns]
        ok &= section("kev", f"🚨 CISA KEV - added in last 7 days ({len(lines)})", lines, dry)
    except Exception as e:
        log.error("digest kev: %s", e); ok = False
    try:  # NVD: last 24h, >= min_cvss, highest first
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
        data = get(NVD_URL, headers=headers, params={
            "pubStartDate": (now - timedelta(days=1)).strftime(fmt), "pubEndDate": now.strftime(fmt),
            "resultsPerPage": 2000}).json()
        rows = []
        for w in data.get("vulnerabilities", []):
            c = w.get("cve", {})
            if c.get("vulnStatus") == "Rejected":
                continue
            score, sev = cvss(c)
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            if (score or 0) >= CONFIG["min_cvss"] or matches(desc):
                rows.append((score or 0, c["id"], desc))
        rows.sort(reverse=True)
        lines = [clean(f"**{sc}** [{cid}](https://nvd.nist.gov/vuln/detail/{cid}) {d}", 200) for sc, cid, d in rows[:25]]
        ok &= section("cve", f"🛡️ CVEs last 24h - CVSS ≥ {CONFIG['min_cvss']} ({len(rows)})", lines, dry)
    except Exception as e:
        log.error("digest cve: %s", e); ok = False
    try:  # ransomware.live: latest 20 victims
        data = get(RANSOM_URL).json()
        victims = data if isinstance(data, list) else data.get("victims", data.get("data", []))
        key = lambda v: str(v.get("discovered") or v.get("attackdate") or "")
        victims = sorted(victims, key=key, reverse=True)[:20]
        lines = []
        for v in victims:
            name = v.get("victim") or v.get("post_title") or "?"
            grp = v.get("group") or v.get("group_name") or "?"
            cc = (v.get("country") or "??").upper()
            flag = " 🔴" if cc in {c.upper() for c in CONFIG["highlight_countries"]} else ""
            lines.append(clean(f"`{key(v)[:10]}` **{name}** - {grp} ({cc}){flag}", 200))
        ok &= section("ransom", "💀 Latest ransomware leak-site victims", lines, dry)
    except Exception as e:
        log.error("digest ransom: %s", e); ok = False
    lines = []  # news: latest 4 per feed
    for name, url in CONFIG["news_feeds"].items():
        try:
            for e in feedparser.parse(get(url).content).entries[:4]:
                lines.append(clean(f"[{e.get('title', '')}]({e.get('link')}) - *{name}*", 300))
        except Exception as ex:
            log.warning("digest news %s: %s", name, ex)
    ok &= section("news", "📰 Latest security headlines", lines, dry)
    return ok


SOURCES = {"kev": check_kev, "cve": check_nvd, "ransom": check_ransom, "news": check_news}


# ------------------------------ main ------------------------------
def run_once(state_path, only, dry):
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    for name in only:
        try:
            SOURCES[name](state, dry)
        except Exception as e:
            log.error("%s failed: %s", name, e)
    for k in ("kev", "cve", "ransom", "news"):
        if k in state:
            state[k] = list(dict.fromkeys(state[k]))[-STATE_CAP:]
    if not dry:
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        tmp.replace(state_path)


def main():
    ap = argparse.ArgumentParser(description="Threat intel -> Discord")
    ap.add_argument("--loop", type=int, metavar="SECONDS", help="repeat every N seconds (min 300)")
    ap.add_argument("--dry-run", action="store_true", help="print instead of posting; don't save state")
    ap.add_argument("--only", default="kev,cve,ransom,news", help="comma list of: kev,cve,ransom,news")
    ap.add_argument("--digest", action="store_true", help="post a summary of the latest items and exit")
    ap.add_argument("--test", action="store_true", help="post a test message to each webhook and exit")
    ap.add_argument("--state", default=str(Path(__file__).with_name("threatwatch_state.json")))
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    only = [s.strip() for s in args.only.split(",") if s.strip()]
    bad = [s for s in only if s not in SOURCES]
    if bad:
        sys.exit(f"Unknown source(s): {', '.join(bad)}")

    if args.digest:
        sys.exit(0 if digest(args.dry_run) else 1)

    if args.test:
        ok = True
        for kind in SOURCES:
            embed = {"title": f"✅ ThreatWatch test ({kind})", "color": COLORS[kind],
                     "description": "Webhook works. Real alerts will appear here as new items come out."}
            ok &= post(kind, [embed])
        sys.exit(0 if ok else 1)

    state_path = Path(args.state)
    while True:
        run_once(state_path, only, args.dry_run)
        if not args.loop:
            break
        time.sleep(max(args.loop, 300))


if __name__ == "__main__":
    main()
