# ThreatWatch: threat intel alerts for Discord

Posts these to Discord:
- **CISA KEV**: newly confirmed exploited CVEs
- **NVD**: new CVEs with CVSS ≥ 9.0, or any CVE that mentions your watch keywords
- **ransomware.live**: new victims from ransomware (dark web) leak sites, with no Tor needed
- **Security news**: BleepingComputer, The Hacker News, The Record, SANS ISC

Anything that matches your keywords, or a victim in Jordan, pings `@here`.

## 1. Create webhooks
In Discord: **Server Settings → Integrations → Webhooks → New Webhook**. Pick a channel and **Copy Webhook URL**.

You can use one channel for everything, or make a separate channel for each source, e.g. `#kev`, `#cves`, `#ransomware`, `#news`.

## 2. Install
```bash
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
```

## 3. Configure
```bash
export DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."   # default for all
# optional, one channel per source (these override the default):
export DISCORD_WEBHOOK_KEV="..."
export DISCORD_WEBHOOK_CVE="..."
export DISCORD_WEBHOOK_RANSOM="..."
export DISCORD_WEBHOOK_NEWS="..."
# optional, faster NVD rate limits (free: https://nvd.nist.gov/developers/request-an-api-key)
export NVD_API_KEY="..."
```
To change keywords, countries, the CVSS threshold, the ping or the RSS feeds, edit the `CONFIG` block at the top of `threatwatch.py`.

## 4. Run
```bash
python3 threatwatch.py            # first run only records what already exists (no flood)
python3 threatwatch.py --dry-run  # preview in the terminal
python3 threatwatch.py --loop 900 # keep running, check every 15 min
```

### Cron (every 15 min)
```cron
*/15 * * * * cd /opt/threatwatch && . ./.env && ./venv/bin/python threatwatch.py >> threatwatch.log 2>&1
```
For this to work, `.env` must contain the `export ...` lines above. Run `chmod 600 .env`, because a webhook URL works like a password.

## Notes
- State is saved in `threatwatch_state.json`. Delete it to re-seed.
- At most 25 posts per source per run, to protect against spam.
- Leak-site links always point to ransomware.live, never to `.onion` sites.
