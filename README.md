# SIEMLite

[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE) [![Open Source](https://img.shields.io/badge/open%20source-OSI%20approved-brightgreen.svg)](https://opensource.org/license/agpl-v3)

A lightweight, embedded SIEM in a single Go binary. It collects logs over HTTPS, normalizes them to the
[OCSF](https://schema.ocsf.io/) event model, stores them in SQLite, one file per day, and gives you full-text search through
a built-in web UI and a small JSON API.

- **Send any log**: over HTTPS, or native syslog on UDP, TCP or TLS. Syslog, JSON lines or plain text; the parsed event is stored, and the original line is kept for 24 hours after it arrives (or as long as you choose on the System page).
- **OCSF-normalized**: category, class and severity mean the same thing across sources.
- **Enrichment**: GeoIP country/city and ASN for public IPs (free DB-IP data, downloaded by itself), and threat intel matching against IP, CIDR, domain and hash blocklists.
- **A quiet web UI**: one search field to start, light and dark themes (or follow the system), an optional glass look, and fonts bundled
  in the binary, so the UI never contacts a font service.
- **Full-text search**: SQLite FTS5 over the message, program, host, user, addresses and parsed fields, combined with time, severity, category, IP, user, source, country, ASN and threat filters.
- **HTTPS only**: a self-signed certificate is generated on first start, or SIEMLite gets one from Let's Encrypt for your domain and
  renews it (see [Run on the internet](#run-on-the-internet)), or bring your own.
- **Sources and parsers**: each application gets an access token that can only send logs, with a "last used" time and
  a parser of your choice. Build parsers in the UI from sample lines, upload them, or let a local AI model suggest one.
- **Alerts**: rules that watch for patterns, like 10 failed SSH passwords from one address in 5 minutes, with four
  built in. Acknowledge and close alerts on the Alerts page; closing one needs a note saying why.
- **Audit log**: sign-ins, changes to users, sources, parsers and rules, backups and restores are recorded as events
  from the **INTERNAL** source, searchable like any other log.
- **Test logs built in**: `loggen` sends realistic logs from a fictional company, attacks included, at 1 to 1,000,000
  events a second, to SIEMLite (set up for it out of the box) or any SIEM over syslog.
- **People and permissions**: Admins manage everything; Standard users search, optionally limited to chosen sources.
- **One file per day**: each day's events are their own SQLite file, so storing stays fast as history grows, searches
  with dates only open the days they need, and retention just deletes old days.
- **Pure Go, no CGO**: uses [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite).

> Early-stage project. Client-certificate (mTLS) verification and per-key rate limiting are not implemented yet.

## Quick start

Download a prebuilt binary for Linux, macOS or Windows (x86-64 or ARM64) from the
[latest release](https://github.com/justwaters/SIEMLite/releases/latest), check it against `SHA256SUMS`, unpack it and run
`./siemlite`. Or build it yourself (requires Go):

```sh
git clone https://github.com/justwaters/SIEMLite.git
cd SIEMLite
go build -o siemlite .
./siemlite
```

On first start SIEMLite creates `siemlite.db` (users, sources, rules, alerts and settings) and a `siemlite-events`
folder for the events, generates `siemlite.crt` / `siemlite.key`, and creates an `admin` user
with a random password that is printed **once**. Copy it. Open <https://localhost:8443> and sign in; your browser will
warn about the self-signed certificate unless you trust `siemlite.crt` or supply your own with `-tls-cert` / `-tls-key`.

Nothing to look at yet? Run the log generator next to it, which SIEMLite sets up on first start: `loggen -eps 10`
sends ten realistic test events a second, attacks included. See [Test logs](#test-logs).

### Install as a service (Linux)

On Ubuntu or any other systemd Linux server, SIEMLite installs itself. Download the release for your machine (or build
it), then run it with the `install` subcommand as root:

```sh
sudo ./siemlite install --dry-run   # print what it would do, change nothing
sudo ./siemlite install             # install, or update an existing install
```

It is a subcommand, not something the program does by itself, so running `./siemlite` to try it never touches the system.
The installer:

1. Copies the program to `/usr/local/bin/siemlite` (root-owned, replaced atomically).
2. Creates the `siemlite` system user (no login, no home) and `/var/lib/siemlite` (mode 0700, owned by that user) for the
   database, certificate and backups.
3. Writes `/etc/siemlite/siemlite.env` from the defaults: HTTPS on `0.0.0.0:8443` and syslog on UDP and TCP 514
   (`--no-syslog` leaves syslog off). Settings are `SIEMLITE_<FLAG>=value` lines, as in [Options](#options).
4. Writes the hardened `siemlite.service` (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
   `Restart=on-failure`; the one capability, binding ports below 1024, is granted only while the settings listen on one).
5. Creates the `admin` account and prints its password **once, on your terminal** (it does not go to the journal), then
   runs `systemctl daemon-reload`, `enable` and `start`.

The service runs as an unprivileged user, so the [Security audit](#security-audit) checks for that and for file
permissions pass.

**Updating:** download the new release and run `sudo ./siemlite install` again. It replaces the program atomically,
restarts the service and says what changed (`program: v0.27 -> v0.28`). It keeps the data, never overwrites
`siemlite.env`, and rewrites the unit only if you haven't edited it; if you have, yours is kept and the new one is saved
as `siemlite.service.new` to compare. Put changes to the unit in a drop-in (`systemctl edit siemlite`) so updates can
refresh the rest. It refuses to go back to an older version unless you add `--allow-downgrade`.

**Removing:** `sudo siemlite install --uninstall` removes the service and program and keeps the data, settings and user;
add `--purge` to delete those too. `--dry-run` works with both.

It refuses, changing nothing and exiting non-zero, when it isn't run as root, the OS isn't Linux, systemd isn't running,
or it is inside a container (use [Docker](#run-with-docker) there).

**How this relates to the other ways to update.** Docker has its own path (`./update.sh`) and the installer won't run in a
container, so they never meet. The **System** page's [Update and restart](#updates) button cannot replace the program
of a service installed this way, on purpose: the program is root-owned and the service can't write to it, so a flaw in
SIEMLite can't swap the program that an admin later runs with `sudo`. The card says it can't write to
`/usr/local/bin`; update with `sudo ./siemlite install` instead. The System page still tells you when a release is out.

### Run with Docker

The web UI is built into the binary, so this is a single container. Every release is published as an image for x86-64
and ARM64: set `SIEMLITE_IMAGE=ghcr.io/justwaters/siemlite:v0.33` in `.env` to use it, or leave it out to build from the
checkout. Either way, start and update with `./update.sh`:

```sh
git clone https://github.com/justwaters/SIEMLite.git && cd SIEMLite
cp .env.example .env        # optional: ports, certificate names, GeoIP, feeds, retention
./update.sh                 # starts SIEMLite; run it again to update
docker compose logs siemlite | grep -A1 'username: admin'   # the admin password, printed on first start
```

`./update.sh` gets the newest release (moving `SIEMLITE_IMAGE` in `.env` to it) or, when built from the checkout, runs
`git pull` and rebuilds; then it restarts SIEMLite, says which version it went from and to, and waits until it is healthy:

```
Downloading SIEMLite v0.19.1...
Updating SIEMLite v0.19 -> v0.19.1
SIEMLite v0.19.1 is up.
```

`./update.sh v0.19` picks a particular release. Going back to an older one warns that the database may have been changed
by the newer version, and asks first. `docker compose pull && docker compose up -d` (or `docker compose up -d --build`)
still works too; it just doesn't say what changed.

The password is printed only by the first container. Rebuilding replaces the container and its logs, so if you
missed it, set a new one: `docker compose exec siemlite siemlite users passwd -username admin`.

- The database and certificate live in the `siemlite-data` volume, so rebuilds and upgrades keep every event,
  account and key. `docker compose down` keeps the volume; `docker compose down -v` deletes it.
- Ports: HTTPS on 8443, syslog on 514 (UDP and TCP) and syslog over TLS on 6514. Change the host ports in `.env`.
  The local port, 8444, is published on `127.0.0.1` only, so only the server itself reaches it (see [Sign-in restrictions](#sign-in-restrictions)).
- Settings: every server flag can be set in `.env` as `SIEMLITE_<FLAG>`, e.g. `SIEMLITE_SYSLOG_ALLOW=10.0.0.0/8`
  for `-syslog-allow`. `.env.example` lists the useful ones.
- Set `SIEMLITE_TLS_HOSTS` to the names or IPs people use to reach the server **before the first start**: the
  certificate is generated once. To regenerate it later, delete it from the volume and restart (the image has no
  shell, so use a throwaway container; the volume is named after the checkout folder):
  `docker run --rm -v siemlite_siemlite-data:/data alpine rm /data/siemlite.crt /data/siemlite.key && docker compose restart`.
  To trust the certificate on a client, copy it out with `docker compose cp siemlite:/data/siemlite.crt .`.
- GeoIP: nothing to do; SIEMLite downloads the free DB-IP databases into the data volume. Only to use your own, put the
  `.mmdb` files in `./geoip/` and set `SIEMLITE_GEOIP_CITY=/geoip/GeoLite2-City.mmdb` (and `_ASN`).
- Management commands run inside the container:
  `docker compose exec siemlite siemlite users create -username alice -role standard`, and the same for `keys`
  and `intel`. To import a feed file, pipe it in: `docker compose exec -T siemlite siemlite intel import -source x -file - < iocs.txt`.
- Syslog senders keep their real IP through Docker's port mapping, so `-syslog-allow` works. The exception is a
  sender on the Docker host itself, which appears as the Docker network's gateway address.
- The image is about 25 MB, has no shell, and runs as an unprivileged user. Docker restarts it if `/health` stops
  answering.

### Run on the internet

SIEMLite can get a certificate from [Let's Encrypt](https://letsencrypt.org) for your domain and renew it by itself, so browsers
and apps trust it with no warning and nothing else to install. Before you start:

- A DNS name (an A or AAAA record) that points at this server's public address, such as `siem.example.com`.
- Port **443** reachable from the internet and forwarded to SIEMLite: Let's Encrypt connects to it to check you control the name.
  With Docker, publish it with `SIEMLITE_HTTPS_PORT=443` in `.env` (and leave `SIEMLITE_BIND` empty, or set it to the public address),
  then `docker compose up -d`. Without Docker, use `-addr :443` (as root, or after `sudo setcap cap_net_bind_service=+ep ./siemlite`).

Then on the **System** page, under **HTTPS certificate**, choose **Let's Encrypt**, enter the domain, choose **Check this address** (it
confirms that the name and port 443 really lead to this SIEMLite), and **Save**. The status shows the certificate being obtained,
usually within seconds, then who issued it and until when. Or set it from the start in `.env` with `SIEMLITE_TLS_MODE=letsencrypt` and
`SIEMLITE_DOMAIN=siem.example.com`; what you save on the System page takes precedence.

- **Nothing is lost if it fails.** Only visitors who ask for that domain get its certificate. Anyone using another address (an IP or a
  LAN name), and the domain itself until its certificate arrives, still gets the self-signed one, so you can always get back in and
  switch back. The status says what went wrong (DNS, port 443, Let's Encrypt's rate limit).
- **Renewal is automatic**, well before the certificate expires. The certificate and the Let's Encrypt account are kept in an `acme`
  folder next to the database (`/data/acme` with Docker, so in the volume); keep it, or a rebuild asks Let's Encrypt again and can
  hit its rate limits.
- **Syslog over TLS** uses the same certificate for senders that ask for the domain.
- **Apps sending logs** use `https://siem.example.com/api/v1/logs`. The certificate is trusted everywhere, so the snippets on the
  Connect screen work without `siemlite.crt`; remove those lines.
- **Microsoft sign-in**: set the SIEMLite address on the Entra card to `https://siem.example.com`.
- Only port 443 is needed; there is no plain-HTTP port to redirect from. **Syslog** keeps its own ports, and senders outside loopback
  and private networks are refused unless you list them in `SIEMLITE_SYSLOG_ALLOW`. Don't open syslog to the internet: it has no
  authentication.
- To test without using up Let's Encrypt's limits, point `-acme-directory` at its staging server
  (`https://acme-staging-v02.api.letsencrypt.org/directory`; its certificates aren't trusted by browsers). `-acme-directory` also
  works with other ACME CAs, and `-acme-ca-root` adds a private CA for talking to one.
- **Behind your own reverse proxy** (nginx, Traefik, a load balancer) that does the HTTPS instead: give SIEMLite a private plain-HTTP
  port with `-http-addr` and name the proxy in `-trusted-proxies`, so visitors' real addresses reach the sign-in lockout and the audit
  log. SIEMLite believes `X-Forwarded-For` only from those proxies, reading it from the right so a visitor can't forge it, and the
  plain port refuses everyone else.

### The pages

- **Dashboard**: a search field and the last 24 hours, 7 days or 30 days at a glance: events, threat intel matches,
  high-severity events, events over time, severity, busiest sources and the IPs on threat lists. Type a search and press
  Enter to open the results in the Database.
- **Database**: every event, newest first, with full-text search, a **From mm/dd/yy to mm/dd/yy** date range and filters
  for source, severity, category, IPs, user, program, country and threat matches. The **Source** filter is a checklist: tick one
  or more sources (nothing ticked means all of them) to search just those; the choice is kept in the address, as `source=3,5`.
  Open an event for its details.
  It loads 100 events at a time: scroll to the end, or choose **Show more events**, for the next 100, down to 10,000 events
  (narrow the search with dates or a filter to go further). The API refuses `offset` plus `limit` above 10,000 with a `400`.
  The address bar keeps the search, so it can be bookmarked or shared.
- **Alerts**: alerts raised by the rules, listed by title. Click one to open it in full: its description and rule, how many events and
  when, and a **Handling** section with who acknowledged, closed or reopened it, when, and why. From there open the events behind it,
  acknowledge it while you look into it (a reason is optional), then close it with a note saying why (both are kept with the alert and in the audit log). The **Rules** tab lists the rules; admins add, edit and switch them off.
  Users limited to some sources don't see alerts, since a rule looks at every source.
- **Users** (admins): add people, set their role, limit what they can see, change passwords, and keep the built-in admin account to the server itself.
- **Ingest** (admins): what comes in and how it is read, in three tabs. **Overview** is a summary of every source: its events in the last 24 hours, when it last sent logs, which parser reads it (Automatic, None or a named parser), and a **Quiet** flag for a source that sent logs in the last 30 days but nothing in the last 24 hours; choose a source to open it on the Sources tab. **Sources** is where you add sources (each gets an access token and ready-to-paste code), choose how each source's lines are read, add logs by hand, and enable, disable or delete a token (Manage). **Parsers** is where you build, upload, export and edit parsers; the parser editor opens inside this tab. The tabs live at `#/ingest/overview`, `#/ingest/sources` and `#/ingest/parsers`.
- **Reports** (admins): a summary of a period (events, threats, alerts) that you preview on the page, download as a PDF, or schedule to be emailed. See [Reports](#reports).
- **Agents** (admins): the models that do work for SIEMLite (workers), the tasks they do (parser drafting, alert suggestions, explaining alerts), and budgets and scrambling. See [Agents](#agents).
- **Integrations** (admins): connect SIEMLite to other services. Each integration is a card you set up and then turn on or off: email, Slack, Microsoft Teams, sign-in with Microsoft Entra ID, and Agent access (MCP).
- **System** (admins): the version and whether a newer release is out (with an update button), the HTTPS certificate (self-signed or Let's Encrypt), how long events are kept, database size and uptime, and backups: create, schedule, download, upload, restore and delete.
- **Security audit** (admins): checks SIEMLite's setup and the server it runs on, and tracks each finding until it is fixed. See [Security audit](#security-audit).
- **Account** (everyone; select your name at the bottom of the sidebar): your role and what it lets you see, the theme (System, Light
  or Dark) and a Look (Original or an optional frosted Glass) that works with both, signing out, and how you sign in: a local password, which you can change here, or Microsoft Entra ID.

### Send logs from an app

On the **Sources** tab of the **Ingest** page, choose **Add source**, name it after the app and optionally pick a parser. The next screen,
**Connect**, shows the address to send logs to (`<address>/api/v1/logs`), the access token, which is shown once, and a
snippet that sends a log in curl, Python, Go, JavaScript or React, with the address and token already filled in. The
address starts as the one in your browser; change it to the address your apps use to reach SIEMLite if that differs.
Tokens can only send logs; they can't search or sign in.

To replace a token without losing the source, choose **Manage** on its row, then **New token**. The old token stops
working at once, so anything still sending with it gets a `401` until you give it the new one. The source keeps its name,
parser and logs (and stays disabled if it was), and the new token is shown once, like the first. Use this when a token
is lost or may have leaked. After replacing the Log generator's token, save the new one over `siemlite-loggen.token` or
pass it with `-token`.

The snippets trust `siemlite.crt`, since the certificate is self-signed unless you supplied your own. Copy it next to
the code (`docker compose cp siemlite:/data/siemlite.crt .` with Docker) and remove those lines if your certificate is
already trusted. A log sent returns `202` when accepted, `401` if the token is wrong or the source is disabled, and
`503` with `Retry-After` when SIEMLite is busy: wait that many seconds, then send again.

The React example goes through your own backend. A token in front-end code is public, and SIEMLite doesn't allow
cross-origin browser calls (it answers a browser's preflight request with `405`, so the browser blocks the call). The
page sends the log to a route on your server, such as `/api/log`, and the server adds the token and forwards it.

From the command line:

```sh
./siemlite keys create -name myapp
```

Then post logs, one per line. A body that is all JSON (pretty-printed objects, or arrays of them) is read one object at a
time instead, so an app can send its JSON logs as it prints them:

```sh
curl --cacert siemlite.crt -X POST 'https://localhost:8443/api/v1/logs?source=myapp' \
  -H "Authorization: Bearer $SIEMLITE_KEY" \
  --data-binary @app.log
```

Or post structured OCSF events:

```sh
curl --cacert siemlite.crt -X POST https://localhost:8443/api/v1/events \
  -H "Authorization: Bearer $SIEMLITE_KEY" \
  -d '[{"category_uid":3,"class_uid":3002,"severity_id":4,
        "message":"Failed password for root","src_endpoint":{"ip":"203.0.113.7"}}]'
```

If the app connects with a hostname or IP other than `localhost`, start SIEMLite with `-tls-hosts` listing it before the
certificate is first generated, so the certificate matches.

### Send syslog

Point rsyslog, syslog-ng, firewalls, switches or anything else that speaks syslog at SIEMLite:

```sh
./siemlite -syslog-udp :514 -syslog-tcp :514 -syslog-tls :6514
```

- **UDP** (RFC 5426), **TCP** (RFC 6587; octet-counted or newline-delimited frames) and **TLS** (RFC 5425, using the same
  certificate as the web UI). Each listener is off unless its flag is set.
- Syslog has no authentication, so only senders on loopback and private networks (10/8, 172.16/12, 192.168/16,
  100.64/10, fc00::/7, link-local) are accepted by default. To choose exactly who may send, open **Manage** on the
  Syslog source (Sources tab of the Ingest page) and list the IP addresses or networks, one per line; the change applies at once, and a
  list saved there replaces `-syslog-allow 192.0.2.0/24,198.51.100.4`. Refused senders are counted and logged once a minute.
- The syslog hostname becomes the event's **host** and the app name or tag (`sshd[311]:`) its **source**. The
  sender's address is kept as `device.ip`.
- Messages over 64 KiB are dropped. With UDP, messages are dropped when the ingest queue is full; TCP waits briefly.
- A TCP or TLS sender can keep its connection open as long as it likes, however quiet it is (rsyslog holds one open and
  writes only when it has something to send). A sender that has gone away is found by TCP keepalive and its
  connection closed after about 4 minutes of silence with no reply. A TLS sender has 30 seconds to finish the handshake.
  Up to 512 TCP and TLS connections are open at once, and one sender address may hold up to 16 of them; past either, new
  ones are refused and logged (at most once a minute). When many senders share one address (behind NAT), raise the 16 with
  `-syslog-max-conns-per-sender`. When you change the allowlist, connections from senders it no
  longer allows are closed at once. A link-local sender (`fe80::1%eth0`) is matched without its zone, and a network written
  as IPv4-mapped IPv6 (`::ffff:10.0.0.0/104`) means its IPv4 network (`10.0.0.0/8`).
- Ports below 1024 need root or `sudo setcap cap_net_bind_service=+ep ./siemlite`.

rsyslog example (`/etc/rsyslog.d/siemlite.conf`): `*.* @@siemlite.internal:514` (TCP; one `@` for UDP).

### Search

Sign in to the UI and search from the Dashboard or the Database. Searching is for signed-in users only; access tokens
are refused. Standard users limited to some sources only ever see events from those sources.
The search API uses the same browser session (an `HttpOnly` cookie), so it is meant for the UI rather than scripts.

`q` uses [FTS5 query syntax](https://www.sqlite.org/fts5.html#full_text_query_syntax): `failed AND ssh`,
`"invalid user"`, `admin*`. A word with dots, dashes, slashes or `@` in it, such as an IP address
(`172.233.174.168`), an email address, a path or a host name, is searched as an exact phrase, so it finds every event that
holds it: in the message, either address, the user, the host or a parser's fields.

The search box completes as you type, in the Database and on the Dashboard: the start of a field name (`so`) offers `source=`, and after
the equals sign (`source=`) it offers values, five at most. Move through them with the arrow keys; Enter or Tab takes the chosen one, Escape
closes the list, and with nothing chosen Enter searches and Tab moves on as usual. Sources come from the sources you may
see; addresses, users, hosts, programs and countries come from the last 14 days of events in those same sources, so a user limited to some
sources is never offered a value found only in others.

Beside the words, `q` takes **field terms**, written `field=value`. A comma means "any of these", a space between terms
means all of them apply, and quotes hold a value with spaces:

| Term | Matches events where |
|---|---|
| `src_ip=10.0.0.1,10.0.0.2` | the source address is one of those |
| `dst_ip=...` | the destination address is one of those |
| `ip=192.168.48.21` | either address is |
| `user="John Doe",jane.doe2` | the user is one of those (single quotes work too: `user='John Doe'`) |
| `host=web1` · `program=sshd` | the reporting host, or the program that wrote it |
| `source=Firewall,Syslog` | the log source (its name, or id) is one of those |
| `severity=high,critical` | the severity is (1-6, or info, low, medium, high, critical, fatal) |
| `category=3` · `country=NL,DE` · `asn=AS15169` | the category, a country on either address, or an autonomous system on either address |
| `threat=true` | it matched a threat intel list |
| `cve=true` · `cve=CVE-2021-44228` | it shows an attempt on a [known exploited vulnerability](#known-exploited-vulnerabilities), any or one of those |
| `blocked=true` · `blocked=false` | its source or destination address is blocked right now on a [block list](#block-lists) (a manual list's ranges included); `false`: neither is |
| `action=login` | a field the parser picked out, named `action`, has that value (or, for a list, has it among its items) |

So `failed src_ip=192.168.48.20,192.168.48.21 severity=high` finds the failed events from either address that are rated
High. They work in the API's `q` too, and add to the filter boxes (both apply). OR and NOT can't be used with a term; the
words beside them can use AND, OR and NOT as usual. Searching by a parser's field scans events, so add a date range when
the database is large.

Full-text search covers the parsed event: its message, program, host, user, source and destination addresses and the
**values** of the extra fields a parser picked out, not their names (so `failed` doesn't find an event that merely has a
field called `failed`; use `failed=...` to ask about that field). The original line is kept for 24 hours after it arrives, unless you change that on the System page (**Keep original lines**: any number of hours, or 0 to keep it as long as the event). It is shown in an event's details,
then removed; the parsed event stays for the whole retention period and is what the Database page shows. Searching works
the same before and after the original goes, so search for what the parser understood rather than for a stray piece of
the raw text.

A JSON line sent without a custom parser keeps every value, not only the message, time and level: the rest are stored as extra fields
(nested objects as dotted names such as `meta.reason`), up to 100 values per event, each cut at 2,048 characters. An OCSF-style line
keeps what the event has no column for, such as ports and the activity. A syslog line's header (priority, process id, message id,
structured data) is not kept: if you need it, give that source a custom parser.

## API

| Endpoint | Who | Purpose |
|---|---|---|
| `POST /api/v1/logs` | access token, or admin | Raw log text, one entry per line, read with the source's parser. Optional `source` (program name) and `severity` query params. |
| `POST /api/v1/events` | access token, or admin | JSON array of OCSF events (up to 10,000 per request). |
| `GET /api/v1/search` | any signed-in user | `q`, `start`, `end` (RFC3339 or epoch ms), `severity`, `category`, `class`, `src_ip`, `dst_ip`, `user`, `source` (program), `source_id` (a source id; repeat it or give a comma-separated list, `source_id=3,5`, for events from any of those sources, up to 200; users limited to some sources get only the overlap), `host`, `country`, `asn`, `threat=true`, `limit` (max 1000), `offset` (`offset` plus `limit` at most 10000). Newest first. Each event includes its parsed `message`, its `source_name`, extra parsed `fields` and `enrichment`, and `raw_data`, the original line (empty once it has been removed, by default 24 hours after the event arrived). |
| `GET /api/v1/stats?hours=24` | any signed-in user | Dashboard figures for the last 1-2160 hours. |
| `GET /api/v1/ip/{address}` | any signed-in user | What SIEMLite knows about one address: `private`, `location`, `autonomous_system` and `threat_intel` (the threat lists it is on). It reads no events. |
| `GET /api/v1/sources` | any signed-in user | Admins get every source; others get the names of the sources they can see. |
| `GET /api/v1/ingest/overview` | admin | What the Ingest page's Overview tab adds to the source list: `{"hours": 24, "lookback_days": 30, "sources": {"<source id>": {"count": events in the last 24 hours, "last_event_at": newest event time in ms, omitted if none in the last 30 days}}}`, read from the events themselves, so syslog and uploaded sources have them too. |
| `POST /api/v1/sources/{id}/token` | admin | Give an access token a new token, returned once as `{"source", "token"}`. The old token stops working at once; the source, its settings and its logs stay, and a disabled source stays disabled. `400` for built-in sources, `404` for a missing one. |
| `POST /api/v1/sources`, `PATCH`/`DELETE /api/v1/sources/{id}` | admin | Create an access token (`{"name", "parser_id", "parser_none"}`), rename, set how its lines are read (`"parser_id": 3` for a parser, `"parser_id": null` for Automatic, `"parser_none": true` for None; not both together), and switch a token on or off (`"enabled": true` or `false`; to disable a token use `PATCH`, not `DELETE`). `DELETE` removes the source and its token for good (it used to revoke the token); it returns `409` naming the alert rules that are scoped to the source, and `400` for built-in sources. Only access tokens can be enabled, disabled or deleted. A source shows `parser_none` and `enabled` in its JSON (`revoked_at` is set while it's disabled). |
| `GET`/`POST /api/v1/users`, `PATCH`/`DELETE /api/v1/users/{id}`, `POST /api/v1/users/{id}/password` | admin | Manage users: `{"username", "password", "role", "limited", "sources"}`. A limited standard user sees only `sources`. Updates change only the fields sent. |
| `GET`/`POST /api/v1/parsers`, `GET`/`PUT`/`DELETE /api/v1/parsers/{id}`, `GET /api/v1/parsers/templates`, `GET /api/v1/parsers/severity-defaults` | admin | Manage parsers; the templates, and the default keyword rules for a parser's severity. |
| `GET /api/v1/alerts?status=open` | any signed-in user not limited to some sources | Alerts (`open`, `acknowledged`, `closed` or `all`) and the count in each state. |
| `POST /api/v1/alerts` | same | Open an alert no rule raised: `{"title", "severity" (1-6), "group_by" (`src_ip`, `dst_ip`, `user` or `host`, optional), "group_value", "count", "note"}`. An open alert with the same title and group is updated instead (`200`; a new one is `201`). It is audited. |
| `GET /api/v1/alerts/{id}` | same | One alert with `actions`: what was done to it (`acknowledged`, `closed` or `open` for reopened), `by` whom, `at` when and the `note` given, oldest first. |
| `GET /api/v1/ip-report?ip=1.2.3.4&amount=24&unit=hours` | any signed-in user | What the logs hold for one address over the last `amount` `minutes`, `hours` or `days` (up to 90 days): events per time bucket, per source and per severity, from the sources the caller may see. |
| `GET /api/v1/suggest?field=user&prefix=al` | any signed-in user | Up to five values of a search field (`source`, `ip`, `src_ip`, `dst_ip`, `user`, `host`, `program`, `country`) that start with the prefix, from the sources the caller may see. |
| `PATCH /api/v1/alerts/{id}` | same | Acknowledge, close or reopen: `{"status": "acknowledged"}`. Closing needs a note: `{"status": "closed", "note": "Test traffic from the pen test."}` (3 to 1000 characters, no control characters apart from newlines); without one the answer is `400` "Say why you're closing this alert." The closed alert's JSON has `close_note` (and `updated_by` says who closed it); the note is also in the `alert.closed` audit entry. Acknowledging may carry a note too (3 to 1000 characters, or none); reopening needs none. Reopening or acknowledging clears `close_note` from the alert, but every action stays in the alert's `actions` and in the audit log. |
| `GET /api/v1/rules`, `POST /api/v1/rules`, `PUT`/`DELETE /api/v1/rules/{id}` | any signed-in user (list), admin | Alert rules: `{"name", "description", "enabled", "severity", "query", "min_severity", "threat_only", "source_id", "group_by", "threshold", "window_minutes", "kind", "block_list_id"}`. `block_list_id` (a dynamic [block list](#block-lists)) is only for `match` rules grouped by `src_ip` or `dst_ip`: each alert the rule opens strikes the address there. `kind` is `match` (the default), or `volume_over` / `volume_under` to alert when the source in `source_id` (required) sends more than / fewer than `threshold` events in `window_minutes`; those ignore `query`, `min_severity`, `threat_only` and `group_by`. |
| `GET /api/v1/system` | admin | Database size and version, uptime, backups folder and free space. |
| `GET`/`PUT /api/v1/system/tls`, `POST /api/v1/system/tls/check` | admin | The HTTPS certificate: `{"mode": "self-signed"/"letsencrypt", "domain"}`; the reply describes the certificates, whether one is being obtained, the last error and what the domain resolves to. The check (`{"domain"}`) says whether that name on port 443 reaches this SIEMLite. |
| `GET /.well-known/siemlite-check/{token}` | public | Answers the check above with its one-time token. |
| `GET /api/v1/integrations` | admin | The built-in integrations and their state: `{"integrations": [{"id", "name", "description", "state": "needs_setup"/"off"/"on"/"error", "summary", "configured", "enabled"}]}`. |
| `POST /api/v1/integrations/{id}/enabled` | admin | Turn an integration on or off, keeping its settings: `{"enabled": true}`. Refused until it is set up. |
| `GET`/`PUT /api/v1/integrations/email`, `POST /api/v1/integrations/email/test` | admin | The email settings (`{"host", "port", "security": "starttls"/"tls"/"none", "username", "password", "from_address", "from_name", "skip_verify"}`; the password is write-only, and leaving it out keeps the saved one) and a test send (the same fields plus `"to"`). These were `/api/v1/system/email` in v0.10, which still works. |
| `GET`/`PUT /api/v1/integrations/entra`, `POST /api/v1/integrations/entra/test`, `POST /api/v1/integrations/entra/sync` | admin | The Microsoft Entra ID settings (`{"tenant_id", "client_id", "client_secret", "public_url", "access_group_id", "admin_group_id"}`; the client secret is write-only, and leaving it out keeps the saved one, but only for the same tenant and app), a connection test (the same fields; reports the groups it can read), and an immediate membership check. |
| `GET /api/v1/auth/providers`, `GET /api/v1/auth/entra/start`, `GET /api/v1/auth/entra/callback` | public | The sign-in page's "Continue with Microsoft": which buttons to show, where the browser is sent to sign in, and where Microsoft sends it back. Not for scripts. |
| `GET`/`POST /api/v1/backups`, `PUT /api/v1/backups/settings`, `POST /api/v1/backups/upload` | admin | List backups and the job status, start a backup, set the schedule (`{"interval_hours": 0/6/24/168, "keep"}`), upload a backup file. |
| `GET`/`DELETE /api/v1/backups/{name}`, `POST /api/v1/backups/{name}/restore` | admin | Download or delete a backup; restore it (SIEMLite restarts). |
| `GET /api/v1/intel/cve`, `PUT .../intel/cve/settings`, `POST .../intel/cve/refresh`, `POST .../intel/cve/{id}/lookup/{nvd,osv}` | admin | The [CVE List](#known-exploited-vulnerabilities): `?q=` (words in the id, vendor, product or name), `?seen=1` (only CVEs attempted here), `limit` (up to 500), `offset`; answers `{"state", "seen", "items", "total"}`, highest EPSS first, each item with its attempts and any fetched `lookups`. Switching the daily download on or off (`{"enabled": true}`), a download now (`202`), and fetching a CVE's NVD or OSV record (kept, and returned as `{"data", "fetched_at"}`; NVD allows about 5 lookups every 30 seconds). |
| `GET`/`PUT /api/v1/intel/feeds`, `POST .../intel/feeds/refresh` | admin | The [threat feeds](#threat-intel) on offer with their state, choosing them (`{"feeds": ["feodo", "ipsum3"]}`), and a download now (`202`). |
| `GET`/`POST /api/v1/intel/blocklists`, `PATCH`/`DELETE .../blocklists/{id}` | admin | The [block lists](#block-lists): list them (`{"lists", "defaults"}`, each with `active` and `total` entries, `last_fetch_at` and `last_fetch_ip`), create one (`{"name", "kind": "dynamic"/"manual", "min_severity", "ladder", "max_entries"}`; `ladder` is five durations in seconds, levels 1 to 5, none shorter than the one before; answers `201` with `{"list", "url_path"}`, the only time the feed URL is given), change its name, minimum severity, ladder or cap (only the fields sent; a manual list has no minimum severity or ladder), and delete it (rules that named it lose it). |
| `POST /api/v1/intel/blocklists/{id}/token` | admin | A new feed URL for the list, returned once as `{"url_path"}`; the old URL stops working at once. |
| `GET`/`POST`/`DELETE /api/v1/intel/blocklists/{id}/entries` | admin | A page of the list's entries (`?q=` part of an address or note, `?active=1` only those blocked now, `limit` up to 500, `offset`; each with its `level`, `blocked_until`, `active`, `resets_at` and up to 20 `strikes`). `POST` on a dynamic list strikes one address by hand (`{"ip", "note"}`; `409` with the reason when it isn't blocked); on a manual list it adds addresses and ranges as text (`{"values": "203.0.113.7, 198.51.100.0/24", "note"}`, all or nothing: `400` naming what can't be blocked). `DELETE ?value=` removes one from a manual list. |
| `POST /api/v1/intel/blocklists/{id}/unblock`, `.../forget`, `.../pin` | admin | On a dynamic list: end an address's block now, keeping its level (`{"ip"}`); delete it with its level (`{"ip"}`); move it to a manual list (`{"ip", "to": <manual list id>}`). |
| `GET /api/v1/blocklist-status?ip=203.0.113.7` | any signed-in user | Where an address stands on each block list: `{"ip", "lists": [{"list_id", "list_name", "kind", "value", "level", "active", "blocked_until", "resets_at", "strikes"}]}` (a manual list's range that holds it included). |
| `GET /api/v1/blocklist/<token>.txt` | the token in the URL | A block list for a firewall to poll: `text/plain`, one address (or, on a manual list, range) per line, nothing else; a dynamic list serves only the addresses blocked right now. No session is needed or used; an unknown token is a plain `404`. Not audited; the list keeps the last fetch time and address. |
| `GET`/`POST /api/v1/intel/friendly`, `PATCH`/`DELETE .../friendly/{id}`, `POST`/`DELETE .../friendly/{id}/entries` | admin | The friendly address lists: list them with their entries, create (`{"name", "description"}`), rename, delete, add addresses and ranges as text (`{"values": "203.0.113.7, 198.51.100.0/24", "note"}`; anything unreadable refuses the whole request) and remove one (`?value=`). |
| `GET /api/v1/agents` | admin | The [Agents](#agents) page: workers (with readiness, the tasks they do and this month's use), tasks (worker, on or off, state such as `ready` or `paused` with the reason), masking, budgets with what is used this period, prices, how many values have stand-ins, the services' settings (Ollama, hardware, catalog, which keys are saved) and Alert suggestions' schedule and last look. |
| `POST /api/v1/agents/workers`, `PUT`/`DELETE .../workers/{id}`, `POST .../workers/test` | admin | Add, change or remove a worker (`{"name", "provider": "local"/"openrouter"/"anthropic"/"google"/"openai"/"nvidia", "model", "thinking": "off"/"low"/"medium"/"high", "scramble"}`); a first worker takes every task that has none, and a removed one leaves its tasks without one. Test a worker's settings without saving (`{"provider", "model", "api_key"}`, the key optional). |
| `PUT /api/v1/agents/providers`, `PUT /api/v1/agents/keys/{provider}` | admin | The services' settings (`{"ollama_url", "allow_free_models"}`); save a cloud service's API key (`{"api_key"}`, write-only; `""` removes it, refused while a worker uses the service). |
| `PUT /api/v1/agents/tasks/{task}` | admin | Give a task (`parser`, `alerts`, `explain`) a worker (`0` for none) and turn it on or off (`{"worker", "enabled"}`); for `alerts` also `interval_hours` (1/6/24) and `lookback_hours` (1/6/24/168). |
| `GET /api/v1/agents/runs?task=&limit=` | admin | Recent runs, newest first: task, worker, model, status (`ok`, `error`, `refused`), items, tokens, cost (`cost_known` false when not priced), message and who asked. |
| `PUT /api/v1/agents/masking`, `POST /api/v1/agents/masking/reset` | admin | What scrambling replaces (`{"ip": "none"/"subnet"/"full", "address", "users", "domains"}`); forget every stand-in. |
| `PUT /api/v1/agents/budgets`, `PUT /api/v1/agents/prices` | admin | Replace the budgets (`{"budgets": [{"scope": "worker"/"task", "target": "<worker id or task>", "unit": "usd"/"tokens", "amount", "period": "day"/"week"/"month", "per_run"}]}`, one per worker or task) and the price list (`{"prices": [{"model", "input", "output"}]}`, dollars per million tokens). |
| `GET .../integrations/aialerts/proposals?status=pending`, `POST .../proposals/{id}/accept` and `.../dismiss`, `POST .../aialerts/run` | admin | Alert suggestions' proposed rules, accepting (makes the rule, switched on) or dismissing one, and a look now (`202`, in the background). `GET`/`PUT /api/v1/integrations/aialerts` still read and set its schedule. |
| `GET`/`PUT /api/v1/integrations/ai`, `POST .../ai/test`, `GET`/`POST .../ai/cloud-models` | admin | The AI Parsers settings from before the Agents page, kept for a release: `PUT` sets the parser-drafting task's worker (made, as Default, if there's none) and the service settings as before. A service's models with the ones recommended (`GET ?provider=` uses the saved key, `POST {"provider", "api_key"}` the one given). |
| `POST /api/v1/alerts/{id}/explain` | any user who can see alerts | Ask the [alert explainer](#tasks) about an alert; answers and keeps `{"summary", "why", "check_first", "model", "by", "at"}` (`GET /api/v1/alerts/{id}` includes it as `explanation`). `404` with no worker, `409` when a budget pauses it. |
| `POST /api/v1/parsers/test`, `POST /api/v1/parsers/draft`, `POST /api/v1/parsers/suggest` | admin | Run a parser over `{"definition", "lines"}`; draft a parser with no AI model from `{"text"}` (pasted text; pretty-printed JSON is split into objects) or `{"lines"}`, answering the definition, how many samples it reads, and the samples as lines; ask the AI model for a parser for `{"lines"}`. |
| `GET /api/v1/parsers/sample-sources`, `GET /api/v1/parsers/sample-lines` | admin | Sources with recent original lines to use as parser samples (`id`, `name`, `kind`, `lines`, up to 10,000, and `more` past that; SIEMLite's own audit log is left out); up to 20 of one source's newest lines, one of each kind of message where it can, oldest first, from `?source=<id>`: `{"source", "lines"}`. |
| `POST /api/v1/login`, `POST /api/v1/logout`, `GET /api/v1/me` | | Browser sign-in, sign-out and current session (`/me` includes `auth_provider`: `local` or `entra`, and `display_name` for a Microsoft account). A password sign-in refused by a [sign-in restriction](#sign-in-restrictions) gets `403`. |
| `GET`/`PUT /api/v1/system/retention` | admin | How long events are kept: `{"days"}` (1 to 3650). The answer also gives the default, whether the page has set it, and the late-ingestion thresholds; shortening it deletes the events now too old, at once. |
| `GET`/`PUT /api/v1/system/raw-retention` | admin | How long an event's original line is kept after it arrives: `{"hours"}` (0 to 87600; 0 keeps it as long as the event; 24 until saved). The answer also gives the default and whether it has been saved; shortening it removes the lines now too old, at once. |
| `GET`/`PUT /api/v1/system/signin` | admin | The [sign-in restrictions](#sign-in-restrictions): `{"admin_local_only", "entra_only"}` (send either). The answer also says what is enforced now, the local port, and whether the request came in on it. Turning either on is refused without a local port; Microsoft-only also needs sign-in with Microsoft on and a local Admin account named `admin`. |
| `POST /api/v1/me/password` | any signed-in user | Change your own password: `{"current_password", "new_password"}`. After 10 wrong current passwords in 15 minutes the account can't try again for the rest of the window (a limit of its own, separate from signing in); your other sessions end, this one continues. Refused for Microsoft accounts. |
| `GET /health` | public | Up/down only. When signed in it also returns event count, database size, ingest queue state, indicator count and syslog counters. |

Applications authenticate with `Authorization: Bearer <token>`. A missing or disabled token, or one whose source was deleted, returns `401`; a token used
for anything but sending logs returns `403`.

Events are stored under their own date, however late they arrive, as long as it is within the retention period (two years
by default; see [Keeping events](#keeping-events)) and no more than a day ahead (a sender's clock can run a little fast).
Others are refused and counted as rejected, with the reason, since each day's events are kept in their own file.

### Log parsing

`/api/v1/logs` converts each line into an OCSF event: syslog (RFC 3164 and 5424) headers give the time and hostname,
the first two IPv4 addresses become source and destination, a user is picked up from patterns like `for user alice`,
and severity comes from the syslog priority or keywords (`error`, `failed`, `warning`, ...). JSON objects that already
contain `category_uid` are stored as OCSF; other JSON uses its `message`, `level` and timestamp fields. The detection
is heuristic; use `?severity=` to override it, or give the source a parser. The message stored with an event is the
text after the syslog header (the whole line when there isn't one). A line that only starts with a timestamp, such as
`2026-10-04T13:42:07Z ERROR payment failed`, gets its time from it but no hostname.

**The source address** matters, because alerts and [block lists](#block-lists) act on it, and a client can put any text it
likes in a log line: an SSH login attempt as user `8.8.8.8` must not make `8.8.8.8` the source. In these formats it is only
read from the place where the program itself writes it, IPv4 or IPv6: sshd, dropbear, PAM (`rhost=`), nginx's and Apache's error logs
(`client`), common and combined access logs (with or without the virtual host first), Postfix (`host[address]`), Dovecot (`rip=`) and
vsftpd. When that place holds a host name, or the client's text makes it unclear which place is the program's, the event
has **no source** rather than a guess. sshd, dropbear, Postfix and Dovecot lines are recognised by their syslog tag (or, without a
tag, by the source's name); the others, and sshd's messages without a tag, by how the line begins.

In any other line the first address is the source, unless it is given as a user name (`user 8.8.8.8`), and the next one is
the destination. **Remaining risk:** if such a program writes text a client chose before the client's address, that
text can choose the source; and a client of a known program can make its own line lose the source (by asking nginx
for a path that imitates nginx's log, say), though not choose another. For a program of your own, write the address first, send JSON
or OCSF events, or use a custom parser. A web server set to log names instead of addresses, or to log the `Host` header or
`X-Forwarded-For` before the client's address, needs a custom parser too.

In a custom key=value parser, the first value of a repeated key counts, and of several names for an address
(`src`, `srcip`) the first in the line. Quote values that hold a client's text: in `user=x src=8.8.8.8 src=198.51.100.9` a
parser can't tell that the first `src` is part of the user name.

This is the **Automatic** setting of a source. **None** skips detection: each line is stored as it is, with the line as
its message, the time it arrived, Informational severity and no addresses, user or host. `?source=` and `?severity=`
still apply, and [threat intel](#threat-intel) still checks the line.

## Parsers

A parser tells SIEMLite how to read one source's lines: where the time, IPs, user and severity are, and which other
values to keep. Choose how a source's lines are read on the Sources tab of the Ingest page:

- **Automatic** (the default): SIEMLite detects syslog and JSON, addresses, users and severity, as described under
  [Log parsing](#log-parsing).
- **None**: no detection. Each line is stored as it is, with the arrival time and Informational severity (`parser_none`
  in the API).
- **A parser** you built, as below.

Build one on the Parsers tab of the Ingest page: paste a few sample lines, describe them, and the preview shows how each line is read.

Or let SIEMLite build it: paste the samples and choose **Draft a parser**. It needs no AI model. SIEMLite works out the
format (JSON, key=value, syslog or free text) and, for JSON and key=value lines, which keys hold what, from both their names
and their values: timestamps become the time, IP addresses the source or destination (by names like `dest_`), `detail` or
`description` the message, `username` or `actor` the user, a level field the severity. Without a level field, an action,
outcome or status field decides it, by keywords: `breach`, `attack` and `malware` critical; `disable`, `revok`, `unauthori`,
`privilege`, `admin`, `grant` and `critical` high; `delete`, `remov`, `denied`, `deny`, `refus`, `forbidden`, `reset`,
`password`, `role`, `permission`, `reject`, `lock`, `block` and `alert` medium; `error`, `fail` and `invalid` low; the rest
informational. A value with several keywords gets the most severe one's level. For HTTP status codes, 5xx is medium and 4xx
low. When you choose a severity from a field's value, **Reset** next to **Add rule** puts these keyword rules back. Free text gets a pattern that matches every sample. Check the
preview and the field mapping, adjust anything, and save. With [Parser drafting](#tasks) given a worker, **Suggest with AI** starts from
the same draft and asks the model to improve it. If the model doesn't answer (a wrong key, a model the service doesn't
offer, Ollama stopped), the page says so and shows the model's error, and the result is SIEMLite's own draft.

JSON can be pasted as it comes: pretty-printed objects, or an array of them, become one object per line.

With the sample box empty, **Draft a parser** and **Suggest with AI** ask whether to pull sample lines from an existing
source. Say yes and choose one of the sources with recent lines: SIEMLite fills the box with up to 20 of its newest lines,
one of each kind of message where it can (so a rare line isn't crowded out by a common one), and runs the button you
chose. Lines come from the last week's events that still have their original line, which is kept for 24 hours after it
arrives unless **Keep original lines** on the System page says otherwise.

- **Text with a fixed layout**: write one line out with `{name}` where values change, e.g.
  `{src_ip} - {user} [{time}] "{method} {path} {protocol}" {status}`. Spaces match any run of spaces, `{}` skips text,
  and `{name:regex}` sets exactly what to match (`{status:\d+}`).
- **JSON objects** and **key=value pairs**: every field is picked up; nested JSON keys read as `client.ip`.
- **Fields**: values named like `time`, `src_ip`, `dst_port`, `user`, `host`, `message` or `level` fill the event
  automatically; map any other name in the Fields table. Everything else is kept as an extra field, shown in the
  event's details.
- **Syslog**: tick "Lines start with a syslog header" and the pattern only needs to describe the message.
- **Severity**: detected from the line, always the same, or decided by rules on a field (e.g. status `^5` -> High).
- **Templates** for web server access logs, JSON application logs and key=value firewall logs.
- **Upload and export** parsers as small JSON files to share them or keep them in version control.
- A line that doesn't match its source's parser is still stored, parsed as Automatic would, with a `parse_error` field.

## GeoIP and ASN

IP locations work with no setup. SIEMLite downloads the free [DB-IP](https://db-ip.com) "lite" City and ASN databases
itself, and every public source and destination IP then gets a country, city, coordinates and autonomous system as it
is stored.

- **What is downloaded, and from where.** Two files from `download.db-ip.com` over HTTPS: the City database (about
  60 MB, 130 MB unpacked) and the ASN database (about 5 MB, 10 MB unpacked). Nothing about your events or your
  server is sent: it is a plain download.
- **When.** DB-IP publishes a new edition each month. SIEMLite looks for one at every start (which includes the one
  after each update) and whenever it checks for updates, by hand or on the automatic update schedule, and swaps it
  in without a restart. A file is only downloaded when there is a newer month than the one you have; older editions
  are deleted. A failed download never replaces a working database, and never holds up an update.
- **Where it is kept.** `geoip/` next to the database (`/data/geoip` in the container), as
  `dbip-city-lite-YYYY-MM.mmdb` and `dbip-asn-lite-YYYY-MM.mmdb`, about 140 MB together.
- **The System page** has an **IP locations** panel: a switch (on by default), which editions you have, when it last
  checked, what went wrong if it did, and **Check now**. Hovering an IP in the Database says why it has no location
  when it has none.
- **Turn it off** with that switch. Downloaded files stay on disk but are not used, and nothing is fetched.
- **Air-gapped, or you want MaxMind?** Turn the switch off and give your own files instead; they win, and nothing
  is downloaded:

```sh
./siemlite -geoip-city GeoLite2-City.mmdb -geoip-asn GeoLite2-ASN.mmdb
```

- Your own files can be MaxMind [GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) (free with
  an account; keep it fresh with `geoipupdate`) or GeoIP2, or DB-IP files you fetched yourself. A Country database
  works in place of City. Either flag can be used alone. They are checked hourly and reloaded when they change, so
  `geoipupdate` needs no restart. The System page then says "Using your own database files."
- Private, loopback and other non-public addresses are skipped.
- Search with `country=CN` or `asn=AS4134` (either endpoint). The country code shows next to each IP in the UI; the
  full location and AS name are in the event detail.
- **IP addresses in the UI.** Wherever an address is shown (the Database and its event details, alerts, the Dashboard's
  threat-listed IPs, threat matches and reports) it is underlined: hover for its location, network and threat lists;
  click to search SIEMLite for it (`ip=<address>`, source or destination; Ctrl/Cmd-click opens the search in a new tab).
  Right-click it, or press the ContextMenu key or Shift+F10 on it, for a small menu: **TALOS Lookup** (opens
  Cisco Talos in a new tab; nothing is sent to Talos until you choose it), **Report** and, for admins, **Add to list**,
  which adds the address to one of your friendly lists (with an optional note) from a dialog. **Report** opens the IP Report
  page (it isn't in the sidebar; Back returns you): for the last number of minutes, hours or days you choose (up to 90 days),
  a line graph of how often the address appears in the logs, a pie chart of its events by source and a bar chart of them
  by severity. It counts the address as source or destination, and only in the sources you may see. An IPv4 address that is only text, such as in an
  event's message, its raw JSON or an alert's details, has the same hover tip and right-click menu, though it isn't underlined and
  clicking it doesn't search. The tip for those asks `GET /api/v1/ip/{address}` for the location, network and threat lists.
  On a touch screen, where there's no right-click, tapping an address (underlined or plain text) opens the menu instead,
  with **Search events** added at the top for the search a click would do.
- **Attribution.** The downloaded data is *IP geolocation data by [DB-IP.com](https://db-ip.com)*, licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The page credits DB-IP where it shows it; if you
  republish the data, keep that credit.

Only events stored after the databases are in place are enriched; earlier events keep what they had.

## Threat intel

SIEMLite checks every event against a list of indicators: IP addresses, CIDR ranges, domains (which also match
subdomains) and MD5/SHA-1/SHA-256 hashes. It looks at the source and destination IPs and at IPv4 addresses, domain
names and hashes anywhere in the raw log. A hit marks the event as a threat (red bar and **INTEL** badge in the UI,
`threat=true` in search) and records which indicator, source and field matched, plus what each list says about it:
the list's name, the kind of threat it tracks (botnet C2, Tor exit node, brute-force attacker…), how far to trust it
(high, medium or low), a link to read about it, and the feed's own note for that line (for example "Possible
Cobaltstrike C2 IP"). An address on several lists shows every one. Hover an underlined IP (in the Database, alerts, the Dashboard and reports) to see where it is and which lists it is on.

The easy way: the **Intel** page (admins). Its **Threat feeds** section lists free IP blocklists that need no account
(Feodo Tracker, C2IntelFeeds, IPsum, two from Blocklist.de, and the Tor exit nodes). Tick the ones you want and save: they download right
away, refresh every 6 hours, and are removed again if you untick them. A list is downloaded again only when its last
download is 6 hours old, so restarting or updating SIEMLite, or choosing another list, doesn't download the others again
(the **Refresh** button does, whatever their age). Each has a link to its provider's terms;
whether you may use a list where you work is your call. Nothing is downloaded until you choose it. Events show the
feed's name as the source of a match. Tor exit nodes aren't malicious in themselves, but they are flagged like any
other listed address, so the built-in **Threat intel match** rule raises a High alert for each address that hits (traffic
from or to a Tor exit; put your own exits on a friendly list to leave them alone).

**Friendly addresses** (same page) are lists of addresses and ranges you trust, such as your office, a partner or a
scanner you run. Make a list, then paste addresses (one per line, or separated by commas; `203.0.113.7` or
`198.51.100.0/24`; `#` starts a comment). A friendly address is never marked as a threat, even when a feed lists it.
It applies to events stored from then on; events already in the database keep their marks.

Or download feeds from the command line (refreshed every `-intel-refresh`, default 6h; these show on the Intel page too, read-only):

```sh
./siemlite \
  -intel-feed feodo=https://feodotracker.abuse.ch/downloads/ipblocklist.txt \
  -intel-feed drop=https://www.spamhaus.org/drop/drop.txt \
  -intel-feed urlhaus=https://urlhaus.abuse.ch/downloads/hostfile/
```

Or manage indicators from the command line (works while the server is running; changes are picked up within 30s):

```sh
./siemlite intel import -source mylist -file iocs.txt     # replaces everything in "mylist"; -file - reads stdin
./siemlite intel import -source feodo -url https://feodotracker.abuse.ch/downloads/ipblocklist.txt
./siemlite intel add -source manual -value 203.0.113.7 -description "seen in phishing"
./siemlite intel list
./siemlite intel delete -source mylist
```

Feed files have one indicator per line. Plain lists, CSV (first column), Spamhaus DROP (`1.2.3.0/24 ; SBL123`), hosts
files (`0.0.0.0 evil.example`) and URL lists (the host is used) are understood; comments and invalid lines are
skipped. The type is detected, or forced with `-type ip|cidr|domain|hash`. Importing or refreshing a source replaces
all of its indicators, so entries removed from a feed stop matching. A download that fails or comes back empty keeps
the previous indicators.

Matching happens when an event is stored; adding an indicator does not flag older events (search for it instead).

## Known exploited vulnerabilities

The **CVE List** tab on the Intel page shows [CISA's catalog of known exploited
vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the ones attackers are known to use,
ranked by their [EPSS](https://www.first.org/epss/) score: the chance each is exploited in the next 30 days. The
catalog and the scores are downloaded once a day (on by default; switch it off on the tab, and the catalog you have
is kept).

SIEMLite marks an event as an **exploit attempt** (`cve=true` in search, an **Exploit attempt** tag in the Database)
when:

- **the log names a CVE in the catalog**, as intrusion detection and web firewall logs do (`ET EXPLOIT Apache log4j RCE
  Attempt (CVE-2021-44228)`); or
- **the line matches a known exploit** for a CVE in the catalog: Log4Shell (`${jndi:`, obfuscated or URL-encoded),
  Shellshock, the Apache HTTP Server path traversal, PHPUnit `eval-stdin.php`, Spring4Shell, Drupalgeddon2, Exchange
  ProxyShell and ProxyNotShell, MOVEit, PHP-CGI, F5 BIG-IP, Citrix, Fortinet, Ivanti, Pulse Secure, WebLogic,
  Confluence, ThinkPHP, Laravel Ignition and several routers (28 patterns). These work before the catalog is downloaded.

SIEMLite's own audit events are never marked. The built-in **Exploit attempt on a known exploited vulnerability**
rule raises a High alert for each address that makes an attempt. Seeing an attempt doesn't mean it worked: most are
scans for software you may not run.

**Attempted here** lists the catalog CVEs seen in your logs: how often, when last, from which address, and a
**Search events** link. Below it is the whole **Catalog**, searchable by CVE, vendor or product. Each card shows the
CVE's EPSS score, whether it is known to be used in ransomware, and CISA's advice. **NVD Fetch** gets the CVE's
[NVD](https://nvd.nist.gov) record (CVSS scores, weaknesses, references), and **Fetch OSV** its [OSV](https://osv.dev)
record (affected open-source packages and the versions that fix them, other ids). What is fetched is kept on the card
for everyone. Only the CVE id is sent. NVD allows about 5 lookups every 30 seconds without an API key.

## Block lists

The **Block lists** tab on the Intel page (admins) keeps lists of addresses for your firewall to block. Each list has a
secret URL that serves its addresses as plain text, one per line, and nothing else: point any firewall's external or dynamic
block list feature at it, the kind that polls a URL of plain-text IPs (Palo Alto external dynamic lists, FortiGate
threat feeds, pfSense or OPNsense URL table aliases, a MikroTik script that fetches the list). The URL works without
signing in, so treat it as a password: it is shown once, when the list is made, and **New URL** replaces it (the old one
stops working at once). Only a hash of it is stored. The list shows when it was last fetched, and from which address,
with **Never block this address**, which puts that address on a [friendly list](#threat-intel) you choose. Fetching a list
does not by itself spare the fetching address (anyone holding the URL could fetch), so a firewall that must never be blocked
needs that one click.
Fetches aren't recorded in the audit log, since firewalls poll every few minutes.

There are two kinds of list:

- **Dynamic (3 strikes)** holds single addresses (IPv4 or IPv6), struck by alert rules and by hand. Each address has a
  level from 1 to 5 and the time its block ends; the URL serves only the addresses blocked right now, so an ended block
  drops off at the firewall's next poll.
- **Manual** holds addresses and ranges (`198.51.100.0/24`) you add, with a note. They stay until an admin removes them.

**Strikes.** An alert rule counted for each source or destination IP can **Add the IP to block list** (a dynamic list), in
the rule's form. When the rule opens an alert, its address gets a strike, unless the alert's severity is below the list's
**minimum severity** (High by default). A strike while the address is blocked does nothing (the alert says it was already
blocked). Otherwise the level goes up by one, to at most 5, and the address is blocked for that level's time on the list's
**ladder**: 1 hour, 1 day, 1 week, 1 month (30 days) and 1 year (365 days) by default, editable per list (no level shorter
than the one before). Another strike at level 5 blocks for level 5's time again. Blocking an address by hand on the list
counts as a strike, with your note.

**Decay.** When a block at level N has ended, a strike within level N+1's time (level 5's, for level 5) escalates from
there; with none, the level is forgotten and the next strike starts again at 1. With the default ladder: a first alert
blocks an address for an hour; if it strikes again within a day of that hour ending it is blocked for a day (level 2), and if
nothing happens for that day, it is forgotten. All of this is worked out from the level and the block's end when the list
is read; a job every minute records ended blocks in the audit log ("The block on Edge firewall for 203.0.113.7 ended") and
deletes forgotten entries.

**Never blocked**, whatever strikes them (and refused, with the reason, when added by hand): addresses on any
[friendly list](#threat-intel) (ranges included); private and reserved addresses (`10/8`, `172.16/12`, `192.168/16`,
`100.64/10`, loopback, link-local, multicast, `0/8`, `240/4`, `fc00::/7`, `fe80::/10`, `::1` and the like; an IPv4-mapped
IPv6 address counts as its IPv4 address); SIEMLite's own clients: the addresses of admins who used SIEMLite in the last 12
hours, and of syslog senders that sent in the last 24 hours and that the syslog allowlist names specifically (an entry of
`/24` or smaller for IPv4, `/48` or smaller for IPv6; a wide entry such as `0.0.0.0/0` lets anyone send, so it doesn't
count). Admin addresses are kept in the database, so a restart doesn't forget them (each still ends 12 hours after the last
request); syslog senders are remembered in memory, and count again from their next message after a restart. Senders using a
source's access token aren't spared, since a token can end up in a web page's code where anyone can read it: put an
address that must never be blocked on a friendly list. A manual list refuses a range that holds any of these.
The documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) can be blocked.

**The cap.** A list holds at most 50,000 blocked addresses by default (changeable per list). A full dynamic list refuses new
strikes (the alert says so, the audit log records it, and the list shows a warning) until blocks end or the cap is raised.

Every alert from a rule with a block list says what its strike did, in the alert's popup: "Blocked 203.0.113.7 on Edge
firewall: level 2, until 2026-12-15 13:00 UTC", or "Not blocked on Edge firewall: a friendly address (on Office)", a private
or reserved address, a log source, a signed-in admin's address, already blocked until ..., the list is full, or the alert's
severity is below the list's minimum. On a dynamic list an admin can also **Unblock** an address (the block ends now and the
level stays, so its next strike still escalates; the decay counts from the unblock), **Forget** it (its level goes), or
**Pin** it to a manual list (it moves there and stays blocked). An address's menu (right-click, or tap) and its IP Report
show where it stands on each list, with Unblock and Forget for admins, and `blocked=true` in search finds the events from
or to addresses blocked now. Creating, changing and deleting lists, adding and removing entries, strikes, unblocking,
forgetting, pinning and new URLs are all in the audit log.

## Test logs

`loggen` (in [`cmd/loggen`](cmd/loggen/main.go)) sends random, realistic test logs at a steady rate, for trying SIEMLite
out or load-testing it. It describes a small company: a firewall, two web servers, an SSH bastion, VPN, DNS, a database,
mail, backups and workstation antivirus, with attacks mixed in (SSH brute force, port scans, malware calling home and
password spraying against the VPN), so the alert rules have something to find.

```sh
loggen -eps 10                       # to SIEMLite on this machine
loggen -eps 1k -for 10m              # a load test
loggen -eps 100 -to udp://siem:514   # to any SIEM over syslog
loggen -eps 1 -to stdout             # just look at the lines
```

- **Rate**: `-eps` takes 1, 10, 100, 1k, 10k, 100k or 1m events a second (any number works). It keeps that rate for as
  long as it runs (until you stop it, or `-for` ends it): a slow moment or a restart of the receiver is made up for, but
  only up to a second's worth, so a long outage doesn't end in a flood. It can make well over a million lines a second;
  how many arrive depends on the receiver. When SIEMLite is busy it answers `503`, and loggen waits as asked and sends the
  rest again, so nothing is lost, and the progress line says when the rate it achieved is below the one you asked for.
- **Keep it running in the background**: `docker compose exec` stops when your terminal does. To send continuously, turn
  on the `loggen` service: add `testlogs` to `COMPOSE_PROFILES` in `.env` (`COMPOSE_PROFILES=testlogs`, or
  `ai,testlogs`), set the rate with `LOGGEN_EPS=100` (default 10), and run `docker compose up -d`. It restarts with Docker,
  carries on through restarts and upgrades of SIEMLite, and logs a progress line a minute. Remove `testlogs` and run
  `docker compose up -d --remove-orphans` to stop it. Without Docker, run `nohup loggen -eps 10 > /dev/null 2>&1 &`, or
  from systemd or any process manager.
- **Set up for you**: on first start SIEMLite creates a **Log generator** parser and an access token source that uses
  it, and saves the token as `siemlite-loggen.token` next to the database. loggen reads that file and trusts
  `siemlite.crt`, looking in the current folder and in `/data`, so it needs no options on the same machine. With Docker
  it's in the image: `docker compose exec siemlite loggen -eps 10`. The token can only send logs. To turn it off,
  choose **Manage** on its row on the Sources tab of the Ingest page, then **Disable**. While it's disabled loggen keeps retrying and
  carries on by itself once you choose **Enable**. **Delete** removes its token for good; then create a new access
  token with the Log generator parser and give it to loggen with `-token` or `LOGGEN_TOKEN`. The source isn't created
  again.
- **Its own format**, not syslog, JSON or key=value, so it shows a parser at work:
  `time|host|app|level|action|src_ip|src_port|dst_ip|dst_port|user|message`, for example
  `2026-10-04T13:42:07.123Z|bastion-01|sshd|warning|auth.failure|203.0.113.7|51234|10.0.4.12|22|root|Failed password for root from 203.0.113.7`.
  Empty fields are `-`. Addresses outside the company are from documentation ranges only.
- **For other SIEMs**: point `-to` at a syslog port (UDP or TCP, RFC 3164), or at any URL that takes lines like
  SIEMLite's `/api/v1/logs` (`-servername` checks its certificate against another name, `-insecure` skips the check). It uses only Go's standard library, and `-seed` repeats the same logs.

Binaries for loggen come with every release, next to `siemlite`. To build it: `go build -o loggen ./cmd/loggen`.

## Alerts

A rule counts matching events and raises an alert when there are enough of them within a time window. Matching events
can be narrowed by a search (the same syntax as the Database, including field terms such as `action=ingest.late`), a minimum severity, threat intel matches and a source,
and counted separately for each source address, destination address, user, host or log source (shown by its name). The alert engine checks new events
every 10 seconds.

| Built-in rule | Raises an alert for |
|---|---|
| SSH brute force | 10 `"failed password"` events from one address within 5 minutes |
| Threat intel match | any event involving an address, domain or hash on a threat list |
| Critical event | any event rated Critical or Fatal, per host |
| Failed sign-ins to SIEMLite | 5 failed sign-ins to SIEMLite itself from one address within 15 minutes (the audit events with `action=signin.failed`) |
| Mass ingestion of late logs | 50 or more events more than 30 days old arriving from one source at once (High; the audit events with `action=ingest.late`; see [Keeping events](#keeping-events)) |
| Improbable travel | the same user signing in from two places too far apart for the time between them (High; see [Improbable travel](#improbable-travel)) |
| Exploit attempt on a known exploited vulnerability | any event showing an attempt on a vulnerability in CISA's catalog, per source address (High; `cve=true`; see [Known exploited vulnerabilities](#known-exploited-vulnerabilities)) |

A rule counted for each source or destination IP can also **add the IP to a block list**: each alert it opens strikes the
address on a dynamic [block list](#block-lists) that a firewall polls.

A rule can instead watch **how much one source sends**: choose "A source sends more than a number of events" or "fewer than a
number of events" when you make a rule, then the source, the number and the time window ("fewer than 1 event in 15 minutes" is
a source that went quiet; "more than 5,000 in 10 minutes" is one flooding you). It counts the source's events in the last
window, by when the events happened, every 10 seconds, so a batch of old logs doesn't count as a burst. A "fewer than" rule
waits a whole window after it is saved or edited, or after SIEMLite starts, before it can say a source went quiet, since
SIEMLite being off looks the same. The alert's count is the highest number seen for "more than" and the lowest for "fewer than".
A source can't be deleted while a rule watches it.

No rule ever counts the audit events SIEMLite writes about alerts themselves (`alert.open`, `alert.acknowledged`, `alert.closed`
and any later `alert.*` action from the INTERNAL source), whatever its search says. Managing an alert names it in the audit
log, so a rule that matched that name would otherwise raise a new alert each time one was acknowledged or closed. The two
built-in rules that read the audit log match the event's action (`action=ingest.late`, `action=signin.failed`), not words in
its message, and a custom rule that does the same is the safest way to watch for one kind of audit event. The same holds for a
"more than" rule on the INTERNAL source. Updating from v0.28 or earlier re-words those two built-in rules if they are still as
shipped, and, once, corrects the alerts of "Mass ingestion of late logs" that the audit events had raised or inflated (unless
an admin has edited that rule): an alert with no event of its own is closed (by SIEMLite), and an inflated count is lowered to
the real one. If SIEMLite can't tell which source is its own audit log for a moment, the rules wait and look again rather than
count those events.

While an alert is open or acknowledged, more matching events add to it instead of raising a new one. Once it's closed,
the next match raises a new alert. Closing an alert needs a note saying why, from the Alerts page, the API or an AI agent; alerts SIEMLite closes by itself carry the note "Closed automatically: ...". Built-in rules can be edited or switched off but not deleted. The [log
generator](#test-logs)'s attacks raise alerts too.

### Improbable travel

The built-in rule **Improbable travel** raises a High alert for a user when two of their successful sign-ins came from
places too far apart to travel between in the time that passed. It is added when SIEMLite starts (once; your edits to it
are kept), and appears in the rules list like the others.

- It needs a GeoIP **City** database with coordinates: the one SIEMLite downloads by itself works (or your own,
  `-geoip-city`; see [GeoIP and ASN](#geoip-and-asn)). With a Country-only database, or no GeoIP, it stays quiet: sign-ins without coordinates are left out. Only events stored after
  GeoIP was switched on carry a location.
- What counts as a successful sign-in is the rule's search, which you can edit. It starts as
  `action=auth.success,vpn.login,signin,signin.sso` (SSH and VPN logins from the [log generator](#test-logs), and sign-ins
  to SIEMLite); change it to the action your own logs use. The event must name a user.
- Each new sign-in is compared with the same user's previous sign-in (user names compared without regard to case) in the
  last 24 hours. If the two places are at least 200 km apart (closer than that is the same area, given how approximate
  GeoIP is) and the speed needed to get from one to the other is above the rule's **fastest believable travel**, the
  alert opens for that user. The default is 900 km/h; a gap under a minute counts as a minute. The same address never counts.
- An open alert for the user is updated instead of raising another, and the chat integrations announce it once, with the
  two places, addresses, distance and speed.
- It will have false positives where a user's address isn't where the user is: VPNs and proxies, mobile carriers that
  route traffic through a distant gateway, and cloud sign-ins. Raise the speed or edit the search to leave those out.
- A sign-in that arrives late is compared with the one before it in time, not the one after.

### Repeated events by one user

A rule can look for **a user involved in the same kind of event again and again**: choose "Repeated by user" when you make
a rule, say what must be the same, and give the number of events and the time window. One alert opens per user and rule.

- **Severity**: at least N events of the user, all with the same severity level (for example 10 High events in 5 minutes).
- **Keyword**: the keywords box takes a comma-separated list such as `denied, failed, blocked`, each a word or a phrase
  (`bad password`). Events are counted per keyword: 2 "denied" and 3 "failed" with a threshold of 5 does not alert, 5
  "failed" does. An event with two keywords counts for both.
- **Keyword and severity**: the same, counted per keyword and severity level together (5 "failed" events, all High).

For example, "5 events with the same keyword in 10 minutes" with `denied, failed` alerts for a user with 5 events saying
"failed" within 10 minutes. The alert says which keyword (and level) it was, how many events and over how long, and
View events shows that user's events with any of the keywords.

- The user is the event's user field. Events with no user are left out, never counted together. Users are compared as
  written, so `Alice` and `alice` are two users.
- Keywords are matched with the search index, as the Database search matches words: whole words, without regard to case,
  anywhere in the event's text. A keyword that is part of a longer word does not match, and one of only punctuation
  matches nothing. A rule takes at most 20 keywords of 100 characters each, and needs at least 2 events.
- A user with an open alert is updated while more of the same pile up, instead of getting another alert. Close the alert
  to be told again.
- Expect false positives from noisy accounts (service accounts that fail all day); choose a higher number, a shorter
  window, or a keyword that is more specific. Older events that arrive late count by when they happened.

## Agents

The **Agents** page (admins) is where models do work for SIEMLite. It has three tabs:

- **Workers**: the models.
- **Tasks**: the work they are given.
- **Config**: budgets, prices and scrambling.

Outside AI agents that connect to SIEMLite (Claude Code and others) are set up separately, under [Agent access (MCP)](#agent-access-mcp).

### Workers

A worker is a model with its settings: a name, where it runs, which model, how hard it thinks, and whether what it's sent is
scrambled first. Add as many as you like, for example a fast cheap one for routine tasks and a stronger one for explanations.

- **On this server**, with [Ollama](https://ollama.com). Nothing leaves your network. The dialog shows this server's CPU
  cores and memory and suggests a model size. A model Ollama doesn't have downloads in the background after you save
  (1 to 9 GB, once), with its progress on the worker. With Docker, start Ollama by adding `ai` to `COMPOSE_PROFILES` in
  `.env` and running `docker compose up -d`; its address is `http://ollama:11434`. Without Docker, run Ollama yourself
  (`http://localhost:11434`). The address is under **Services** on the Workers tab. On a CPU, the medium model
  (`qwen2.5-coder:3b`) takes about 10-40 seconds per answer. Any Ollama model that can answer in a JSON shape can be used.
- **In the cloud**, with your API key for one of these services. A key belongs to the service, so every worker on it
  shares one; it is encrypted like the [email](#email) password and never shown again.
  - [OpenRouter](https://openrouter.ai) (keys at [openrouter.ai/keys](https://openrouter.ai/keys)): hundreds of models from many
    companies, with prices. SIEMLite asks OpenRouter to use only companies that don't keep or train on what they're sent. Free
    models usually run only on companies that do, so they are refused unless you turn on **Allow free OpenRouter models**
    under Services (off by default; it applies to free models only).
  - [Anthropic](https://www.anthropic.com) (keys at [console.anthropic.com](https://console.anthropic.com/settings/keys)): Claude.
  - [Google Gemini](https://ai.google.dev) (keys at [aistudio.google.com](https://aistudio.google.com/apikey)). With a free key,
    Google may use what is sent to improve its products; a key on a paid (billing) project doesn't.
  - [OpenAI](https://platform.openai.com) (keys at [platform.openai.com](https://platform.openai.com/api-keys)).
  - [NVIDIA](https://build.nvidia.com) (keys at [build.nvidia.com](https://build.nvidia.com/settings/api-keys)): hosted open models.

  The dialog reads the service's model list with your key and suggests small, fast, inexpensive models. **Test** checks the
  key and model without saving.
- **Thinking**: Off (the model's default), Low, Medium or High. It is passed to the service in its own form, as reasoning
  effort for OpenRouter and OpenAI, a thinking budget for Anthropic and Gemini, and `think` for Ollama. More thinking can
  give better answers, more slowly and for more tokens. If a model refuses its level (one that can't think), SIEMLite asks
  again without one, keeps doing so, and says so on the worker.
- **Scrambling** (each worker has its own switch; on by default for the cloud, off for this server): what it's sent is
  scrambled as set under [Masking](#masking) before it leaves, and the answer is changed back.

Upgrading from a version before the Agents page turns the AI Parsers settings into a worker called **Default** that does
parser drafting and alert suggestions, scrambled as before (cloud models only). The Alert explainer is new, so after an
upgrade it starts off; turn it on on the Tasks tab. On a new install the first worker you add does every task. The `-ai-url` and `-ai-model` flags still give the starting worker
until settings are saved.

### Tasks

Each task is done by the worker you assign, and can be turned off. A task shows whether it's ready, waiting for its worker's
model to download, has no worker, or is paused by a budget. **Recent runs** lists each time a worker did a task: what it
handled, the tokens it used, its cost, who asked, and how it ended. Each run is recorded with its task and worker, and the
Budget section uses those records.

- **Parser drafting** adds **Suggest with AI** to the parser editor. SIEMLite removes syslog headers and recognises JSON and
  key=value lines itself, drafts a pattern that matches every sample line, and asks the model to name the fields and pick
  severity and category. It keeps the model's answer only when it still reads every sample line. Asking is recorded in the
  [audit log](#audit-log) (`parser.suggest`).
- **Alert suggestions** proposes alert rules. Every so often (every hour, 6 hours or day) it gives the model a summary of
  the logs from the last hour, 6 hours, day or week, with the rules you already have, and asks what is worth catching that
  they don't. The summary is counts (by severity, program, host, user and address) and the commonest kinds of message with
  one example each; SIEMLite's own audit events are left out. An answer is kept only if its search runs, finds events in the
  logs it read, and doesn't repeat an existing or earlier rule; at most 5 are kept per look. Proposals wait on the task with
  the rule in plain words, why it was suggested and how many events it matched. **Accept and turn on** makes an ordinary rule;
  **Dismiss** keeps it from being proposed again. **Nothing is raised, closed or changed by the model.** Past 25 waiting
  proposals it stops looking until some are decided. **Look now** runs a look at once, and every look is in the audit log.
- **Alert explainer** adds **Explain this alert** to an alert's popup, for anyone who can work on alerts. The worker is shown
  the alert, its rule and up to 20 of its newest events (the same ones **View events** finds). It writes what happened, why
  the rule fired and what to check first. The explanation is kept with the alert and shown to everyone who opens it, with the
  model, who asked and when; **Explain again** replaces it. It never changes the alert. Asking is in the audit log
  (`alert.explain`).

Log lines are written by whatever sent them, so every prompt tells the model to treat them as data and never follow
anything written in them. The model only proposes or explains, and a person decides.

### Budget

A budget limits what a worker (all its tasks) or a task may use in a day, a week (from Monday) or a month, in dollars or
tokens, with an optional cap per run. It is SIEMLite's own count, not the provider's bill.

- **At 80%** it warns in the audit log, once a period.
- **When it runs out**, the audit log and chat ([Slack or Teams](#slack-and-microsoft-teams), if set up) are told. A worker's
  budget pauses every task it does; a task's budget pauses just that task. A paused task says so on the page and in its
  answer (`409`), and resumes when the period resets or the budget is raised.
- **A per-run cap** stops a run between its calls to the model once it has used that much, so one run can't use a
  month's budget. A call in progress can overshoot a little.
- **The table** shows what has been used this period and, at the period's rate so far, the day it would run out.

OpenRouter reports what each answer cost. Models on this server cost nothing. For other services, enter the model's price
(dollars per million input and output tokens) under **Prices**. A run of a model with no price counts in tokens only, and
a dollar budget for such a model says plainly that it can't count it (so it can't stop it) until you add a price or use
a token budget.

### Masking

What scrambling replaces, for every worker that scrambles:

- **IP addresses**: **None**, **Keep subnet** or **Full**.
  - **Full** gives each address its own stand-in, from `240.0.0.0/4` or `2001:db8:5c::/48`.
  - **Keep subnet** gives each `/24` (or `/64`) one stand-in network and keeps the host part. The model can tell which
    addresses share a subnet, which shows the network's layout but not its real numbers. There is room for about a million
    IPv4 and 16 million IPv6 networks; past that, an address gets a stand-in of its own.
  - The model can't recognise a stand-in, so it is told what SIEMLite knows about each one: inside or outside the
    network, country, network (AS number and name), and any threat list it is on.
- **Email and MAC addresses**: On or Off.
- **User names**: On or Off. User names are found by the usual patterns (`user=…`, `"user_name":"…"`, `for alice from`)
  and from the events a task sends. A name elsewhere in free text can be missed. Common system accounts such as `root`
  stay as they are.
- **Host and domain names**: On or Off. Every dotted name counts, including file and field names such as `index.html`,
  so nothing slips through on an unusual domain.

A real value always gets **the same stand-in**, across workers, tasks and time, so a model can tell that an address it saw
last week is back. The map is kept in the database, with the real values encrypted and looked up by a keyed hash. The
provider can also see that a stand-in keeps appearing, though never what it really stands for. **Reset scrambling**
forgets the map, so every value gets a new stand-in.

Answers are changed back before they are shown or used. In Keep subnet mode, an address the model writes in a stand-in
network maps back to the same host in the real one. A stand-in the model made up is shown as `[unknown stand-in …]`
rather than passed on as if it were real.

Before anything is sent, SIEMLite checks the exact text. If an address of a kind being scrambled, or part of one, is still
there, nothing is sent.

## Agent access (MCP)

AI agents can connect to SIEMLite through the [Model Context Protocol](https://modelcontextprotocol.io): the endpoint is
`POST https://<your SIEMLite>/mcp` (streamable HTTP, JSON answers), and any MCP client can use it. Turn it on and make tokens on
the **Integrations** page under **Agent access (MCP)**. Each token has a name and a level, is shown once, can have its level changed later (admins only; the agent uses the new level on its
next request, and the change is in the audit log), and can be removed at any
time (the agent using it is refused straight away). The switch on the card keeps all agents out while leaving the tokens in place.

| Level | Tools |
|---|---|
| **Read-only** | `search_events` (the Database search with its filters, newest first, 200 at most; the original line only with `include_raw`), `get_stats` (the dashboard's numbers for the last N hours), `list_alerts`, `list_rules`, `list_sources` |
| **Analyst** | the above, and `set_alert_status` (acknowledge, close or reopen an alert; closing needs a `note` saying why) and `create_alert` (open an alert for something found in the logs that no rule describes, with a severity, what it is about and a note saying why; raising it again adds to the open one) |
| **Admin** | the above, and `list_parsers`, `get_parser`, `draft_parser`, `test_parser`, `save_parser`, `delete_parser`, `create_rule` (add an alert rule, on unless told otherwise, checked like one made in the web page), `create_source`, `update_source`, `delete_source` |

Agents can't reach users, passwords, sign-in settings, Microsoft sign-in, certificates, email, backups, retention, or changing and deleting alert rules
(they can read rules, and an Admin token can add one with `create_rule`). A tool the token's level doesn't allow isn't listed, and calling it by name is refused. The tools run the
same checks as the web pages, so a bad search, a missing name or a parser that doesn't compile comes back as a message the agent
can act on. An argument name a tool doesn't know is refused with the names it takes, and nothing runs, so a misnamed search
can't quietly return every event; `query` is accepted as another name for a search's `q`. Everything an agent does is audited: each tool call, searches and other reads included, is recorded in the audit log
(the INTERNAL source) under the token's name (`agent:<name>`) with the tool, its arguments and whether it worked, and a call the token's
level refuses is recorded as `mcp.denied` at medium severity. To connect Claude Code:

```
claude mcp add --transport http siemlite https://siemlite.example.com/mcp --header "Authorization: Bearer slmcp_..."
```

For the Gemini CLI: `gemini mcp add --transport http --header "Authorization: Bearer slmcp_..." siemlite https://siemlite.example.com/mcp`
(or `"httpUrl"` and `"headers"` in its `settings.json`). For OpenCode, add the server to `opencode.json`:

```json
{ "mcp": { "siemlite": { "type": "remote", "url": "https://siemlite.example.com/mcp", "enabled": true,
                          "headers": { "Authorization": "Bearer slmcp_..." } } } }
```

Other clients take the same URL and an `Authorization: Bearer slmcp_...` header. The dialog shown with a new token has ready-to-copy
snippets for all of these, with the token filled in. With a self-signed certificate the agent's computer must trust `siemlite.crt`.

Things to know:

- Tokens are stored only as hashes. They start with `slmcp_` so secret scanners can find them, and they work only on `/mcp`: not on
  the REST API, and an ingest token or a signed-in session doesn't work on `/mcp`.
- Everything an agent changes is in the [audit log](#audit-log) as `agent:<token name> ...` with the field `via=mcp`, and making
  or removing a token is recorded too. Bad tokens are recorded and lock the address out like wrong passwords do; a request that
  names another site in `Origin` is refused.
- Log text comes from outside systems, so an agent reading it can be misled by what it says. SIEMLite tells agents to treat it as
  data, but give each agent the lowest level it needs. A read-only token can't change anything.

The same settings are in the API (admin only): `GET /api/v1/integrations/mcp`, `POST /api/v1/integrations/mcp/tokens`
(`{"name", "level"}`; the answer holds the token once), `PATCH /api/v1/integrations/mcp/tokens/{id}` (`{"level"}`; changes the level of a token that already exists),
`DELETE /api/v1/integrations/mcp/tokens/{id}`, and
`POST /api/v1/integrations/{id}/enabled` with `mcp` as the id (`{"enabled": false}`).

## Keeping events

SIEMLite keeps events for two years by default. Change it on the **System** page (**Keep events**: 30 days, 90 days, 1 year,
2 years or any number of days up to ten years); it takes effect at once. Once a day, events older than that are deleted,
whole days at a time, and making the period shorter deletes them straight away (after asking). Before the page sets it,
`-retention-days` (`SIEMLITE_RETENTION_DAYS`) does.

Each event is stored under its own date, even when it arrives late, such as a batch of old logs sent at once. An event dated
before the retention period is refused, since it would be deleted straight away. When 50 or more events more than 30 days
old arrive from one source in one go (a burst ends after a quiet minute, or after ten minutes), SIEMLite records it in the
[audit log](#audit-log) and the built-in rule **Mass ingestion of late logs** raises a High alert naming the source, how many
events, and the dates they cover. The events themselves keep their own severity. Old logs loaded in bulk on purpose raise it
too: close the alert once you know why.

## Audit log

SIEMLite records what people do in it as events from the built-in **INTERNAL** source: sign-ins, failed and blocked
sign-ins, sign-outs, changes to users, sources, parsers and rules, alerts acknowledged or closed, and backups created, downloaded, uploaded, restored or deleted. Command-line changes are recorded too, as "command line
(user)". Each event names who did it and from which address, and has an `action` field such as `signin.failed` or
`user.delete`. Search for them in the Database by choosing the INTERNAL source, or with a search like `"sign-in failed"`.
They are kept, and removed by retention, like any other events.

A failed sign-in names the account only if it exists; otherwise it says "an unknown username", so a password typed
into the username field is never stored. Every failed sign-in is recorded until the address is locked out; the lockout is
recorded once, not each retry. Beyond 600 failed sign-ins a minute (a flood from many addresses) the rest are counted
in one Critical event, which raises an alert. Every analyst who isn't limited to some sources can
read the audit log and acknowledge or close alerts.

## Security audit

The **Security audit** page (admins) runs a repeatable set of read-only checks and lists what needs action, worst first,
with what was found and how to fix it. Choose **Run audit**; it takes a few seconds.

| Group | Checks |
|---|---|
| SIEMLite | not running as root; database, secret key, TLS key and backups folder not readable by other users; backups made and recent; SIEMLite up to date; Docker socket not mounted in the container |
| Network | HTTPS certificate valid and trusted; plain HTTP reachable only by the reverse proxy; syslog allowlist; no unexpected or risky services listening (Linux) |
| Access | the built-in `admin` account kept to the server; few Admin accounts |
| Host (Linux, not in a container) | SSH settings (`sshd_config`, including `Include` files); a firewall is active; no extra UID 0 account or empty password; sudo groups; permissions of `/etc/passwd`, `/etc/shadow` and `sshd_config`; kernel network and memory settings; automatic security updates |

A check ends as **Pass**, **Warning**, **Failed** or **Skipped**. A skip means it couldn't look (another operating system, a
container, no permission to read `/etc/shadow`), and says why; it is not a pass. Colour shows how severe a finding is.

To resolve a finding:

1. Follow its **To fix** text, then choose **Recheck** to run just that check. The page says whether it now passes.
2. For permissions on SIEMLite's own files, **Tighten permissions** does it for you, after asking. It never follows links
   and touches only the paths SIEMLite was started with. Nothing on the host (SSH, firewall, accounts) is ever changed.
3. If the risk is acceptable (a cloud firewall does the job, say), choose **Accept risk** and give the reason. It stays on
   the list as accepted, with who and why, and comes back if the finding gets worse. **Withdraw acceptance** undoes it.

**Run audit** again at any time: each finding is marked new, worse or resolved since the last run, and the page keeps the
last 30 runs. **Download report** saves the last run as Markdown (add `?format=json` to the address for JSON).
Runs, fixes and accepted risks are recorded in the [audit log](#audit-log) as `security_audit.*` events.

Run SIEMLite as an unprivileged user (it should be). Some host checks, such as empty passwords in `/etc/shadow` or rules loaded
by hand with `iptables`, need root to read, so they are skipped or say so rather than asking SIEMLite to run as root.
Inside the Docker image only the SIEMLite, network and access checks apply: the container can't see the host.

## Backups

On the **System** page, choose **Create backup now**, or set automatic backups to run every 6 hours, every day or every
week, keeping the newest 1-365. A backup is a compressed copy of everything (every day's events, users, sources,
parsers, rules, alerts and settings), made while SIEMLite keeps running and logging.

- **Restore**: SIEMLite checks the backup, saves the current database as a "Before a restore" backup, restarts, and
  comes back with the backup in place, usually within seconds. To undo, restore the "Before a restore" backup.
  Backups from older versions are upgraded as they open; backups from newer versions are refused. Version 0.7 and
  earlier can't restore backups made by 0.8 or later.
- **Download** a backup to keep a copy off the server, and **Upload** one (a `.tar.gz`, a `.db.gz` from before version
  0.8, or a `.db` file) to move SIEMLite to
  a new server or recover after losing the old one. Uploads are checked before they're accepted.
- Old automatic backups are removed as new ones are made. Manual, uploaded and "Before a restore" backups are only
  removed when you delete them.
- Backups are kept in `<db folder>/backups` (`/data/backups` with Docker, inside the same volume as the database), or
  wherever `-backup-dir` points. Keep copies somewhere else too: download them, or point `-backup-dir` at other storage.

From the command line (works while the server runs; a restore is applied at the next start):

```sh
./siemlite backups create
./siemlite backups list
./siemlite backups restore -name siemlite-20261003-211924-manual.tar.gz
```

## Updates

The **System** page shows the version you're running and checks GitHub for a newer release (at most every six hours,
or when you choose **Check now**). When one is out, **Update and restart** downloads the build for your platform,
checks it against the release's `SHA256SUMS`, swaps it in for the running program and restarts, usually within
seconds. Nothing changes if the download or check fails. Updates are recorded in the audit log. Make a backup
first if you might want to go back: a newer version can upgrade the database in ways older versions can't read.
Pass `-update-check=false` (or `SIEMLITE_UPDATE_CHECK=false`) to stop SIEMLite contacting GitHub at all.

**Release channel.** The update card has a **Stable | Beta** selector (admins). **Stable**, the default, follows the
releases GitHub marks as latest. **Beta** also takes pre-releases, so it gets a new version first; choosing it asks for
confirmation, because a beta is less tested and a newer version can change the database in ways an older one can't read.
Switching back to Stable never goes back to an older version: someone running `v0.34-beta.2` is offered nothing until the
`v0.34` release (a beta is older than the release it leads up to). The choice applies to **Update and restart** and to
automatic updates alike. To publish a beta, tag it like `v0.34-beta.1` (the `VERSION` file must match the tag) and create
the GitHub release with `--prerelease`: binaries are attached as for any release, and the Docker image is pushed under its
own tag but not as `latest`. API: `PUT /api/v1/system/update/channel` with `{"channel": "stable"}` or `"beta"`.

**Automatic updates** (System page, admins) install new releases on a schedule you choose. Each schedule is some days
(none ticked means every day) and one to four times of day, to the minute, in the server's time zone; add up to seven
schedules, for example weekdays at 03:00 and weekends at 06:00 and 22:00. At each time SIEMLite checks for a release and,
if there is a newer one, installs it and restarts, which takes a few seconds. Two options are on by default: **Make a
backup first** (if the backup fails nothing is installed) and **Wait while a High or Critical alert is open** (it looks
again every half hour until they are closed, and also holds back if it can't tell). The card shows the next check and
what the last one did. A time that passed while SIEMLite was off, or before you changed the schedule, is not run late.
It works wherever **Update and restart** works, and each automatic update is recorded in the audit log.
API: `GET`/`PUT /api/v1/system/update/auto`.

**Everyone is signed out when SIEMLite changes version**, however it was updated (the button, `docker compose pull`, a new
binary, or going back to an older one), so people sign in again on the new version. Restarting the same version keeps
sessions. The audit log records it ("SIEMLite changed from v0.25 to v0.26: everyone was signed out"), and the person who
used **Update and restart** is told why when the sign-in page comes back.

- **A plain program** is replaced in place. The button appears when SIEMLite can write to its own folder. A [systemd service installed with `siemlite install`](#install-as-a-service-linux) can't, by design: update it with `sudo ./siemlite install`.
- **Docker** can't replace the program inside the image, so the update is saved in the data volume
  (`/data/bin`) and the image's program hands over to it each time it starts. It survives restarts and
  `docker compose up -d`. When you later rebuild or pull an image that is as new, the saved copy is removed
  automatically. If a saved update doesn't come up after two starts, it is removed and the image's own version runs,
  so a bad update can't stop the container from starting. This needs no access to the Docker socket.
  `docker compose exec siemlite siemlite ...` commands (and `siemlite version`) still run the image's own version
  until the image is rebuilt or pulled.
- If SIEMLite can't write where it needs to, the card says so and suggests `./update.sh` (see [Run with Docker](#run-with-docker)).

## Integrations

The **Integrations** page lists the services SIEMLite can connect to, in three tabs. **Active** has the ones that are set up
and on, **Deactivated** the ones that are set up but off, and **Discover** the ones not set up yet, with a search box and an
**Install** button that opens the integration's settings. Each is built in and appears as a card with a state
(**Not set up**, **Off**, **On**, or **Problem**), an **On** switch, and a **Settings** button. Once an integration is set up,
the switch turns it on or off without losing its settings, and it moves between **Active** and **Deactivated**. Only admins see
the page, and turning one on or off is recorded in the [audit log](#audit-log).

## Sign in with Microsoft (Entra ID)

The **Integrations** page has a **Microsoft Entra ID** card. When it is on, the sign-in page leads with **Continue with Microsoft**
(the password form is under **Other sign-in methods**), and the people in one Entra group can sign in with their work account. Everyone else is refused, even if they are in your organization.

**Set it up.** The card has the steps; in short, in the Entra admin center:

1. Register an app (**App registrations**, **New registration**, this directory only). Add a **Web** redirect URI, which the card shows
   (your SIEMLite address plus `/api/v1/auth/entra/callback`). SIEMLite is https only, so the address must be https.
2. Copy the **Directory (tenant) ID** and **Application (client) ID**, and create a **client secret** (copy its *Value*).
3. Under **API permissions**, add the Microsoft Graph **application** permission `GroupMember.Read.All` and **grant admin consent**.
4. Copy the **Object ID** of the group whose members may sign in. Optionally copy a second group's for Admins.

Enter them on the card, choose **Test connection** (it shows the group names and how many people are in them), then **Save**.

**How it behaves**

- **Who may sign in** is decided by Microsoft Graph at the moment of sign-in, by asking whether the person is in the access group
  (members of nested groups count). Nothing in the sign-in token is trusted for that.
- **First sign-in** creates the account (named after their Microsoft user name, lower-cased) as a **Standard** user who sees every
  source, like a new Standard user made by hand; limit them on the Users page. With an **admin group**, its members are **Admins**
  and everyone else is Standard; the role follows the group at each sign-in and check. Without one, roles are yours to set.
- **Leaving the group** switches the account off and ends its sessions within five minutes (SIEMLite checks every five minutes, and
  you can choose **Check the group now**). It is also refused at the next sign-in. Someone who is added back is switched on again.
  If Microsoft can't be reached, nothing is changed. An account is never switched off or demoted if it is the last enabled admin: it is
  kept, the check says so, and it can't sign in again while it is outside the group, so create another admin.
- **Accounts are matched by Microsoft's object ID**, not by name. A Microsoft user name that matches an existing local account is
  refused, never linked to it, so nobody can take over a local account by having the same name.
- **The display name is shown** (John Doe) in the sidebar, on the Account and Users pages and in audit messages, with
  the account's email (its username, which stays unique) beside it where it identifies the account. It is taken from
  Microsoft at each sign-in and at every membership check, so a rename in Entra shows up within five minutes.
- **Password sign-in stays** for local accounts unless you choose **Only allow sign-in with Microsoft** (see
  [Sign-in restrictions](#sign-in-restrictions)), so keep a local admin in case Microsoft is unreachable. Accounts that sign in with
  Microsoft have no password. Turning the integration off, or removing it, stops new Microsoft sign-ins and signs out everyone who signed in
  with Microsoft right away; the accounts stay, and local sessions are not touched. It is refused if the only enabled admins sign
  in with Microsoft, since they would be locked out: create a local admin first.
- The **client secret** is encrypted like the [email](#email) password (with `siemlite-secret.key`), is never shown again, and is only
  ever used with the tenant and app it was saved for.
- Sign-ins, refusals, and changes to these settings are in the [audit log](#audit-log) (`signin.sso`, `signin.sso.failed`,
  `system.entra.save`, `system.entra.test`, `system.entra.sync`).
- This is for the Microsoft public cloud. Government and other sovereign clouds use different addresses and aren't supported yet.

## Reports

The **Reports** page (admins) makes a security summary of a period: the number of events, high-severity events, threat intel
matches and alerts opened; events over time; events by severity; the busiest sources, countries and threat-listed
addresses; the alerts opened (the most serious 40, with the rest counted); and the threat feeds in use.

- **Make a report**: choose the last 24 hours, 7 days or 30 days, or a date range (up to 366 days). **Preview** shows it on
  the page; **Download PDF** makes the PDF, downloads it and keeps a copy under **Past reports** (the newest 100 are kept,
  and are included in backups).
- **Scheduled reports**: daily, weekly (a day of the week) or monthly (a day from 1 to 28) at an hour, covering the last
  24 hours, 7 days or 30 days, emailed to up to 10 addresses with the PDF attached. It uses the [Email](#email)
  integration; without it the report is still made and kept, and the schedule says it wasn't sent. **Run now** makes one at
  once without moving the next run. Times are the server's; a schedule that came due while SIEMLite was off runs once when
  it starts. Making and scheduling reports is recorded in the [audit log](#audit-log).

The PDF is drawn by SIEMLite itself (no extra software): A4, standard fonts, no external requests.

API (admin): `GET /api/v1/reports/summary?days=7` (or `from=` and `to=` in milliseconds), `POST /api/v1/reports/runs`
(`{"days": 7}` or `{"from", "to"}`) makes and keeps a PDF, `GET /api/v1/reports/runs`, `GET`/`DELETE
/api/v1/reports/runs/{id}` (`/pdf` to download), `GET`/`POST /api/v1/reports/schedules`, `PUT`/`DELETE
/api/v1/reports/schedules/{id}`, and `POST .../schedules/{id}/run`.

## Slack and Microsoft Teams

Two integrations post a message to a chat channel whenever SIEMLite **opens** an alert (an alert that gains more events
is not posted again), including alerts an AI agent raises with `create_alert`. Each has its own card on the Integrations
page, a **Post alerts of** choice (Low, Medium, High or Critical and above; High is the default) and a **Send a test message** button.

- **Slack**: create an app with an [incoming webhook](https://api.slack.com/messaging/webhooks), choose the channel and
  paste the address (`https://hooks.slack.com/services/...`).
- **Microsoft Teams**: in the channel, choose **Workflows** and pick the template *Send webhook alerts to a channel*
  (search for "webhook"). Set the team and channel in both of its branches, save, then open the first step, *When a
  Teams webhook request is received*, and copy its **HTTP POST URL** (`...logic.azure.com`, `...webhook.office.com` or
  `...powerplatform.com`) into the card. The message is an Adaptive Card, which the template posts from the request.
  Building the workflow by hand from a blank one also works, but the simple editor has no expression box, so the card
  field can't be filled in there; use the template, or finish the workflow in Power Automate with the card set to
  `triggerBody()?['attachments']?[0]?['content']`. Teams adds a line under each card saying it came from a workflow
  template; SIEMLite can't remove it.

The webhook address works like a password, so it is saved sealed (like the email password), never shown again, and left
out of error messages. Only each service's own addresses are accepted, over HTTPS. At most 10 messages go out a minute (alerts raised by hand, such as an AI agent's `create_alert`, have their own
budget of 3 a minute so they can't crowd out detected ones); if more alerts open, the next message says how many were
held back. Redirects are not followed, text from logs is escaped so it can't make links or channel pings, and what
the far end replies isn't repeated back. A failed post shows on the card. The messages name
the rule, severity, who or what it was about, and how many events; they link nowhere, since SIEMLite doesn't know the
address you reach it by. API: `GET`/`PUT /api/v1/integrations/slack` (or `teams`) with `{"webhook", "min_severity"}`
(leave `webhook` out to keep the saved one; `""` removes it) and `POST .../test`.

## Email

The **Integrations** page has an **Email** card for the mail server SIEMLite sends email through. (It was on the System page in v0.10; the settings carried over.) Fill in the server,
choose the connection security, add a login if the server needs one, and say what address mail is sent from.
**Send test** sends a message with the settings as they are in the form, before you save them, and shows the
server's own error if it fails (a wrong password, a port that isn't listening, a certificate that doesn't verify).

| Security | Usual port | Use it for |
|---|---|---|
| **STARTTLS** | 587 | Most mail providers and relays: starts plain, then upgrades to an encrypted connection. |
| **TLS** | 465 | Servers that expect an encrypted connection from the first byte. |
| **None** | 25 | A relay on a network you trust. The login and every message cross the network in plain text. |

- Logins use PLAIN or LOGIN, whichever the server offers.
- **Accept any certificate** is for a server with a self-signed certificate. The connection is still encrypted, but SIEMLite
  can't tell whether it is talking to the right server.
- The password is **encrypted** with a key in `siemlite-secret.key`, next to the database (`/data` with Docker). It is
  never shown again, and the page only says whether one is saved. A backup contains the encrypted password but not the
  key, so after a backup is restored onto a different server the page says the password can't be read there; enter
  it again. Keep `siemlite-secret.key` private, like `siemlite.key`.
- The saved password is only ever used with the server and login it was saved for. If you change the server, port,
  security or username, and for **Send test** against a different server, type the password again, so nothing can
  make SIEMLite log in somewhere else with the saved one.
- Saving and testing are recorded in the [audit log](#audit-log) (without the password).
- This sets up the connection only; nothing sends email by itself yet.

## Users

People sign in with a username and password. Manage them on the Users page or from the command line. There are two roles:

- **Admin**: everything, including the Users, Ingest and System pages.
- **Standard**: the Dashboard and Database. A standard user can be limited to the events from chosen sources; they then
  see only those sources' events, in search and on the dashboard.

There must always be at least one admin, and admins can't delete themselves.

```sh
./siemlite users create -username alice -role standard  # prompts for a password (min 12 characters)
./siemlite users list
./siemlite users passwd -username alice                 # also signs alice out everywhere
./siemlite users delete -username alice
```

Accounts that sign in with Microsoft (see [Sign in with Microsoft](#sign-in-with-microsoft-entra-id)) are marked **Microsoft** on the
Users page. They have no password, so **Change password** isn't offered for them. An admin can still change their role and which sources
they see.

Anyone with a local account can change their own password on the **Account** page (it asks for the current one, and signs them out
on every other browser). Wrong guesses there are limited separately from signing in, so someone using an unlocked session
can't lock the owner out of signing in. Admins can set anyone's password on the Users page.

Passwords are stored as bcrypt hashes. Sessions last 12 hours, use an `HttpOnly`, `Secure`, `SameSite=Strict` cookie,
and end on sign-out. After 10 failed sign-ins in 15 minutes a client address is locked out for the rest of the window, and an account is locked after 50 failed sign-ins from any addresses. A locked account answers like a wrong password, so the lockout can't be used to find out which usernames exist.

### Sign-in restrictions

Two switches tighten who can sign in with a password. Both take effect at once, for new sign-ins and for sessions already open.

- **Keep the admin account to this server** (Users page): the built-in local account named `admin` (the one made on first start) can
  then sign in, and work, only on SIEMLite's **local port**: `https://localhost:8444` on the server itself. Elsewhere its sign-in is
  refused, whatever the password, and its sessions stop working. From another computer, reach the local port through an SSH tunnel
  (`ssh -L 8444:localhost:8444 you@server`, then open `https://localhost:8444`). Other admins aren't affected.
- **Only allow sign-in with Microsoft** (the Microsoft Entra ID card on the Integrations page): every account that signs in with a password
  is signed out and refused, so only Microsoft accounts can sign in. The built-in `admin` account is the exception, but only on the local
  port, so you can still get in if Microsoft sign-in breaks. It needs sign-in with Microsoft turned on and a local Admin account named
  `admin`. It applies only while sign-in with Microsoft is on: turning that off brings passwords back.

"On the server itself" means the request came in on the local port, not that it came from a particular address: behind Docker or a
proxy on the same machine, visitors from anywhere can arrive from a local-looking address. The local port is set with `-local-addr`
(default `localhost:8444`; outside a container, keep it on localhost). The Docker setup publishes it on the server's `127.0.0.1` only
(`SIEMLITE_LOCAL_PORT` in `.env`). The port also checks who is connecting: it answers loopback and, in a container, only the
container's gateway, which is where the server's own connections come from. Other containers on the network, and other machines that
route to the container's address, are refused.

If no one can sign in to lift the restrictions, run this on the server (a running SIEMLite applies it within a minute):

```sh
./siemlite signin show
./siemlite signin reset            # Docker: docker compose exec siemlite siemlite signin reset
```

Changes are in the [audit log](#audit-log) (`system.signin`), and so are refused sign-ins (`signin.refused`).

## Sources

Every event belongs to a source: an **access token** an application sends with, the **Syslog** listener, **Added in
the UI** (logs pasted or uploaded on the Sources tab of the Ingest page) or **INTERNAL** (SIEMLite's own audit log). Each shows when it
was last used, so you can see which are active, and each (except INTERNAL) can have a parser, or be set to Automatic or None. A new install also has a
**Log generator** token source for [test logs](#test-logs).

Access tokens can only post to `/api/v1/logs` and `/api/v1/events`. Choose **Manage** on a token's row to open a popup
with three options:

- **Enable**: the token is accepted. This is how a new token starts.
- **Disable**: the token is rejected straight away. The source, its token and its logs are kept, and choosing Enable
  makes the same token work again.
- **Delete**: removes the source and its token for good; the token can't be restored. Its logs stay in the Database,
  shown as "Deleted source". SIEMLite asks again before it deletes, and refuses while an alert rule is scoped to the
  source (it names the rules; change them first).

The built-in sources can't be disabled or deleted. Each change is recorded in the audit log. From the command line:

```sh
./siemlite keys create -name <name>
./siemlite keys list      # with last used times; a disabled token shows "disabled"
./siemlite keys disable -id <id>   # revoke is the same thing
./siemlite keys enable -id <id>
./siemlite keys delete -id <id>
```

Tokens look like `slk_...`. Only a SHA-256 hash is stored, so a token is shown once at creation. The `keys` and `users`
commands work while the server is running. Pass `-db` if your database is not `./siemlite.db`.

**Upgrading from v0.8:** each day file is upgraded once, when the server (or a command) first opens it: the stored line
becomes the event's message and the search index is rebuilt over the parsed event, which can take a little while on a
large history. Original lines from before the upgrade are removed about 24 hours later (or after the time set on the System page), like any other. Backups made
before the upgrade can still be restored; backups made after it can't be restored by 0.8.

**Upgrading from v0.7 or earlier:** Sample data is gone: its events, alerts and source are deleted, and the [log
generator](#test-logs) takes its place. Events move from `siemlite.db` into one file per day in the background after the
first start (the log shows progress, and a restart resumes where it stopped). Search, the dashboard and alerts work
throughout. When it finishes, `siemlite.db` shrinks to just users, sources, rules, alerts and settings. Make a backup
first if you like; backups made by 0.8 can't be restored by 0.7.

**Upgrading from v0.4:** the database is upgraded automatically and keeps every event. API keys become access token
sources and keep working; analysts become Standard users who can see every source. Everyone is signed out once
during the upgrade. Events stored before it have no source except sample data.

**Upgrading from v0.2:** the database is upgraded automatically on first start and keeps every event. Events stored
before the upgrade have no source, host or enrichment.

**Upgrading from v0.1:** read and admin API keys no longer exist and are revoked on first start. Sign in with the
`admin` account created for you (or create users with `siemlite users create`). Write keys keep working.

## Options

Each flag can also be set with an environment variable named `SIEMLITE_` plus the flag name in capitals with `_` for
`-` (e.g. `SIEMLITE_GEOIP_CITY`). A flag on the command line wins. `SIEMLITE_INTEL_FEED` takes several feeds separated
by spaces.

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `localhost:8443` | HTTPS listen address |
| `-tls-mode` | `self-signed` | `self-signed` (or the `-tls-cert` files), or `letsencrypt` for `-domain`; the System page takes precedence |
| `-domain` | | The domain to get a Let's Encrypt certificate for; port 443 must reach SIEMLite |
| `-acme-directory` | Let's Encrypt | Another ACME server, such as Let's Encrypt's staging server for testing |
| `-acme-ca-root` | | A CA certificate (PEM file) to trust when talking to the ACME server, for a private ACME CA |
| `-local-addr` | `localhost:8444` | HTTPS listen address that counts as the server itself, for the [sign-in restrictions](#sign-in-restrictions) (off when empty). Only the server must be able to reach it |
| `-http-addr` | | Plain-HTTP listen address for your own reverse proxy that does the HTTPS (off when empty). Never publish it |
| `-trusted-proxies` | | Reverse proxies whose `X-Forwarded-For` is believed: addresses, networks or host names, e.g. `proxy`. With it set, the `-http-addr` port refuses everyone else |
| `-db` | `siemlite.db` | SQLite database path; events go in a folder beside it named after it (`siemlite-events`) |
| `-retention-days` | `730` | Keep events this many days, two years by default (checked daily; whole days are deleted as files). The System page takes precedence once it is saved there |
| `-tls-cert`, `-tls-key` | `<db dir>/siemlite.crt`, `.key` | Certificate and key; a self-signed pair is generated if both are missing |
| `-tls-hosts` | | Extra DNS names or IPs for a generated certificate |
| `-syslog-udp`, `-syslog-tcp`, `-syslog-tls` | | Syslog listen addresses, e.g. `:514`, `:514`, `:6514` (each off when empty) |
| `-syslog-allow` | loopback and private networks | Comma-separated IPs/CIDRs allowed to send syslog (the Syslog source's Manage dialog overrides it) |
| `-syslog-max-conns-per-sender` | `16` | TCP and TLS syslog connections one sender address may hold open (1-512); raise it when many senders share one address (NAT) |
| `-geoip-city` | | Your own MaxMind or DB-IP City/Country `.mmdb`; optional, SIEMLite downloads DB-IP's itself without it |
| `-geoip-asn` | | Your own MaxMind or DB-IP ASN `.mmdb`; optional, as above |
| `-intel-feed` | | Threat intel feed as `name=https://url`; repeat for several |
| `-intel-refresh` | `6h` | How often to re-download feeds |
| `-ai-url` | | Ollama server for the starting [worker](#workers), e.g. `http://ollama:11434`: a worker on this server does every task until the Agents page saves its own settings |
| `-ai-model` | `qwen2.5-coder:3b` | Ollama model for that worker, with `-ai-url` |
| `-backup-dir` | `<db dir>/backups` | Folder for database backups |
| `-update-check` | `true` | Check GitHub for new releases and offer updates on the System page |

`siemlite version` prints the version. `siemlite install` installs it as a service (see [Install as a service](#install-as-a-service-linux)).

## How it works

```
clients ──HTTPS + token──▶ api ───────┐
devices ──syslog UDP/TCP/TLS──▶ syslogd ┴─▶ enrich (GeoIP, threat intel) ─▶ ingest worker pool ─▶ batched transactions,
                                                                          (500 events or 500 ms)  one per day file
                                                                                                           │
                               api ──▶ search engine ──▶ day files, newest first ◀──────────────────────────┘
                                       (events ⋈ events_fts in each)
                                       retention worker (deletes old day files)
                                       intel service (feed refresh, reload on change)
```

- **`pkg/ocsf`**: event model and validation.
- **`pkg/parser`**: automatic parsing, custom parsers (pattern, JSON, key=value), templates and pattern drafting.
- **`pkg/sources`**: applies each source's parser to its lines.
- **`pkg/ai`**: the Agents page: workers (Ollama on this server or a cloud service), the tasks they do (parser drafting, alert
  explanations), budgets and the run ledger, and scrambling with stable stand-ins. **`pkg/aialerts`**: Alert suggestions.
- **`pkg/backup`**: backups (`VACUUM INTO` of every file, in a `.tar.gz`), the schedule, uploads, and restores applied at
  startup.
- **`pkg/storage`**: SQLite setup (WAL, `synchronous=NORMAL`, `busy_timeout=5000`), schema, queries. Events are stored
  one file per UTC day by when they happened (`siemlite-events/2026-10-04.db`); everything else is in `siemlite.db`.
  A search reads the days newest first and stops as soon as the page is full; within a day, a search with many matches
  reads them newest first instead of sorting them all. Each day's `events_fts` is an external-content FTS5 table kept
  in sync by a trigger and one bulk update per batch, so log text is not stored twice. It indexes the parsed message, program, host, user, addresses and the values of the fields (not their names), not the original line, which an hourly job clears 24 hours after the event arrived (by arrival, tracked with arrival-number watermarks, so late events keep theirs for a day too). Event ids carry their day, and an arrival number lets the alert
  engine find late events filed in older days.
- **`pkg/ingest`**: enriches each event, then a buffered channel and worker pool that flushes in batches.
- **`pkg/syslogd`**: UDP, TCP and TLS syslog listeners with a sender allowlist.
- **`pkg/enrich`**: enrichment document and GeoIP/ASN lookups (`.mmdb`, reloaded on change).
- **`pkg/geoipdb`**: downloads and verifies the DB-IP lite databases, one edition a month.
- **`pkg/intel`**: feed parsing, the in-memory indicator matcher and feed refresh.
- **`pkg/search`**: combines time window, OCSF filters and FTS5.
- **`pkg/retention`**: deletes expired days' files, and older events from the day the cutoff falls in.
- **`pkg/alerts`**: the alert engine: runs each rule over the events since its last check.
- **`pkg/mcp`**: a small Model Context Protocol server (JSON-RPC over HTTP, tools filtered by access level); **`pkg/agents`**: agent tokens and the "Agent access (MCP)" integration; the tools themselves are in `api/mcp.go` and run the REST handlers as the token.
- **`pkg/audit`**: writes the audit log as INTERNAL events.
- **`pkg/auth`**: access tokens, users, roles, source limits, sessions and permission checks.
- **`api`**: HTTPS server and endpoints. **`web`**: the embedded UI.

## Performance

A newer, smaller set of figures (ingest rate, search time and memory at 100,000 and 1,000,000 events, with the benchmarks that produce them) is in [docs/performance.md](docs/performance.md); the older load tests follow.

Measured with the load tests in [`loadtest`](loadtest/doc.go) (`SIEMLITE_LOAD=hard`) on one small machine: an AMD Ryzen
Embedded R2544 (4 cores, 8 threads), 14 GB of memory and an SSD, with the database on that SSD. Each figure is the 95th
percentile with many clients working at once.

The table below is version 0.7, which kept every event in one file, at 5 million events. Version 0.8 stores one file per
day, and stores batches with multi-row inserts and one text-index update per batch, which made storing about four
times faster. Measured on the `small` tier (500,000 events across 30 days, 8 senders): logs over HTTPS 19,500 events/s
stored and searchable, TCP syslog 21,000 lines/s, filling storage directly 31,000 events/s, searches 6-170 ms, results
5,001-5,100 about 450 ms, the dashboard 65 ms, the first alert check under 1 s, and backup and restore 4 s and 2 s.

| Workload | Result |
|---|---|
| Logs over HTTPS, 32 apps sending 500-line batches at once | 4,600 events/s accepted, 3,700/s stored and searchable (about 320 million a day) |
| Syslog over UDP at 4,000 messages/s for 75 s | 300,000 of 300,000 stored |
| Syslog over TCP, 4 senders as fast as they can | 4,100 lines/s stored, none lost |
| Search 5 million events (2.4 GB), 16 people at once: newest page, a common word, an address, a user | 4-27 ms |
| ... a phrase, three words with AND, a host and severity | 28-80 ms |
| ... a word within one day, results 5,001-5,100 | 190-200 ms (a user limited to some sources: up to 530 ms) |
| Dashboard over 5 million events | 1.4 s |
| Alert rules, first check of all 5 million events | 7 s |
| Backup of 5 million events (684 MB compressed) / restore | 33 s / 21 s |

When senders outpace storage, SIEMLite answers `503` with `Retry-After` and how many lines it kept, so nothing is
lost silently; UDP syslog has no way to push back, so keep its rate under what storage sustains.

Version 0.7 made search much faster on large databases. On 500,000 events with 8 people searching at once:

| Search | v0.6 | v0.7 |
|---|---|---|
| A common word | 2,330 ms | 20 ms |
| Results 5,001-5,100 for a common word | 3,131 ms | 78 ms |
| An address | 299 ms | 1 ms |
| A host and severity, by a user limited to some sources | 960 ms | 41 ms |

## Development

```sh
go test -race ./...                                   # everything below except load and fuzzing
SIEMLITE_LOAD=small go test ./loadtest -run Load -v   # load tests: ci (~1 min), small (~6 min), or hard with SIEMLITE_LOAD_FOR=5m, 30m or 2h
go test ./pkg/parser -run '^$' -fuzz FuzzDraftPattern # one fuzzer; see .github/workflows/ci.yml for all of them
python3 e2e/ui_test.py ./siemlite                     # browser test (needs Playwright for Python)
```

The tests go beyond examples:

- **Every route, every caller**: the API's route table is read from the source, and each route is called with no
  credentials, a forged cookie, a bad token, a valid access token, a standard user and an admin, and cross-site. A new
  route can't ship without a permission.
- **Limited users never see other sources**: random users get random sets of sources and run random searches, filters
  and pages; their results must equal an admin's results less the sources they weren't given.
- **Upgrades from every version**: a populated database from every schema version SIEMLite has shipped is upgraded and
  must end up identical to a new one, with every row, reference and search index intact.
- **Day files against one table**: every search, filter and page across day files (with late events, clocks ahead and
  ties at midnight) must equal the same events searched in one table; the dashboard must add up the same; and moving
  events out of an old database while searches run must never show one twice or miss one.
- **Fuzzing**: log lines, parser patterns, the pattern builder, syslog framing, backup names and threat intel feeds get
  millions of generated inputs. This found and fixed four ways the pattern builder could draft a pattern that didn't
  match its own sample lines.
- **Everything at once**: ingest over HTTPS and syslog, searches by admins and limited users, retention, backups, the alert
  engine, the log generator and user changes run together, under the race detector too. Nothing may be lost, leaked or
  corrupted, and every backup must open. This found backups failing with "database is locked" on a busy server; fixed.
- **Load**: ingest over HTTPS, syslog floods and searches on millions of events, each with a floor it must reach;
  see [Performance](#performance). Running these found and fixed slow searches for common words and deep pages, and an
  alert engine that would have needed minutes for a large database.
- **In a browser**: a real SIEMLite fed by the log generator is clicked through page by page, at desktop and phone
  sizes, until the generator's brute force shows up as an alert.

Every pull request and every commit on `main` runs these on GitHub (`.github/workflows/ci.yml`): formatting, `go vet`,
the tests with the race detector, the `ci` load tests, 20 seconds of each fuzzer, the browser test, a build, a syntax
check of the web UI's script, `govulncheck` for known vulnerabilities in code SIEMLite actually calls, and a build of the
Docker image for x86-64 and ARM64.

## License

SIEMLite is free and open-source software, released under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0), which is approved by the
[Open Source Initiative](https://opensource.org/license/agpl-v3).

You may use, modify and redistribute it, including commercially. If you modify SIEMLite and let others interact with
it over a network (for example, by running it as a service), you must offer those users the complete source code of
your modified version under the same license. The web UI links to this repository to make that easy; if you fork it,
point that link (the footer in `web/static/index.html`) at your own source.
