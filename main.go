// SIEMLite: an embedded, OCSF-normalized SIEM backed by SQLite + FTS5.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"siemlite/api"
	"siemlite/pkg/agents"
	"siemlite/pkg/ai"
	"siemlite/pkg/aialerts"
	"siemlite/pkg/alerts"
	"siemlite/pkg/audit"
	"siemlite/pkg/auth"
	"siemlite/pkg/backup"
	"siemlite/pkg/blocklist"
	"siemlite/pkg/certs"
	"siemlite/pkg/chatnotify"
	"siemlite/pkg/cve"
	"siemlite/pkg/email"
	"siemlite/pkg/enrich"
	"siemlite/pkg/entra"
	"siemlite/pkg/geoipdb"
	"siemlite/pkg/ingest"
	"siemlite/pkg/integrations"
	"siemlite/pkg/intel"
	"siemlite/pkg/ocsf"
	"siemlite/pkg/parser"
	"siemlite/pkg/report"
	"siemlite/pkg/retention"
	"siemlite/pkg/search"
	"siemlite/pkg/secaudit"
	"siemlite/pkg/secret"
	"siemlite/pkg/sources"
	"siemlite/pkg/storage"
	"siemlite/pkg/syslogd"
	"siemlite/pkg/update"
)

// versionFile is the release this build is, from the VERSION file.
//
//go:embed VERSION
var versionFile string

// version returns the release, e.g. "v0.7".
func version() string { return strings.TrimSpace(versionFile) }

// startExe is this program's path, read before an update can replace it (on
// Linux the path of a replaced program reads back as "... (deleted)").
var startExe, _ = os.Executable()

func main() {
	var err error
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println("SIEMLite", version())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "keys" {
		err = runKeys(os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "users" {
		err = runUsers(os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "intel" {
		err = runIntel(os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		err = runHealthcheck(os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "signin" {
		err = runSignin(os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "backups" {
		err = runBackups(os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "install" {
		err = runInstall(os.Args[2:])
	} else {
		err = run()
		if errors.Is(err, errRestart) {
			err = restartSelf()
		}
	}
	if err != nil {
		slog.Error("siemlite failed", "err", err)
		os.Exit(1)
	}
}

// errRestart asks main to start SIEMLite again, after a restore.
var errRestart = errors.New("restart requested")

func run() error {
	dbPath := flag.String("db", "siemlite.db", "SQLite database path")
	addr := flag.String("addr", "localhost:8443", "HTTPS listen address")
	localAddr := flag.String("local-addr", "localhost:8444", "HTTPS listen address that counts as the server itself, for the admin account when it is kept to the server (empty = off); only the server must be able to reach it")
	httpAddr := flag.String("http-addr", "", "plain-HTTP listen address for your own reverse proxy that does the HTTPS, e.g. 0.0.0.0:8080 (off when empty; never publish it)")
	tlsMode := flag.String("tls-mode", "self-signed", "HTTPS certificate: self-signed (or the -tls-cert files), or letsencrypt for -domain; the System page overrides it")
	domain := flag.String("domain", "", "domain to get a Let's Encrypt certificate for with -tls-mode=letsencrypt; port 443 must reach SIEMLite")
	acmeDirectory := flag.String("acme-directory", "", "ACME server for -tls-mode=letsencrypt (default Let's Encrypt; e.g. its staging server for testing)")
	acmeCARoot := flag.String("acme-ca-root", "", "extra CA certificate (PEM file) to trust when talking to the ACME server, for a private ACME CA")
	trustedProxies := flag.String("trusted-proxies", "", "reverse proxies whose X-Forwarded-For is believed: comma-separated addresses, networks or host names, e.g. 10.0.0.5")
	certFile := flag.String("tls-cert", "", "TLS certificate PEM (default: <db dir>/siemlite.crt, self-signed if missing)")
	keyFile := flag.String("tls-key", "", "TLS private key PEM (default: <db dir>/siemlite.key)")
	tlsHosts := flag.String("tls-hosts", "", "extra comma-separated DNS names/IPs for a generated certificate")
	retentionDays := flag.Int("retention-days", retention.DefaultDays, "keep events this many days (default two years); the System page takes precedence once it is saved there")
	geoCity := flag.String("geoip-city", "", "MaxMind/DB-IP City or Country .mmdb for IP geolocation")
	geoASN := flag.String("geoip-asn", "", "MaxMind/DB-IP ASN .mmdb for IP autonomous system lookup")
	cveURL := flag.String("cve-download-url", "", "for tests only: an address serving kev.json, epss_scores-current.csv.gz, nvd and osv/<id> in place of CISA, EPSS, NVD and OSV")
	geoURL := flag.String("geoip-download-url", "", "for tests only: an https address to download the DB-IP location files from instead of download.db-ip.com")
	var feeds feedFlag
	flag.Var(&feeds, "intel-feed", "threat intel feed to download, as name=https://url (repeatable)")
	intelRefresh := flag.Duration("intel-refresh", 6*time.Hour, "how often to re-download -intel-feed feeds")
	syslogUDP := flag.String("syslog-udp", "", "syslog UDP listen address, e.g. :514 (off when empty)")
	syslogTCP := flag.String("syslog-tcp", "", "syslog TCP listen address, e.g. :514 (off when empty)")
	syslogTLS := flag.String("syslog-tls", "", "syslog over TLS listen address, e.g. :6514 (off when empty)")
	syslogAllow := flag.String("syslog-allow", "", "comma-separated networks allowed to send syslog (default: loopback and private ranges)")
	aiURL := flag.String("ai-url", "", "Ollama server for the starting worker, e.g. http://ollama:11434: a worker on this server does every task until the Agents page saves its own settings")
	aiModel := flag.String("ai-model", ai.DefaultModel, "Ollama model for that worker, with -ai-url")
	updateCheck := flag.Bool("update-check", true, "check GitHub for new releases and offer updates on the System page")
	backupDir := flag.String("backup-dir", "", "folder for database backups (default: <db dir>/backups)")
	if err := flagsFromEnv(flag.CommandLine); err != nil {
		return err
	}
	flag.Parse()

	allow, err := parsePrefixes(*syslogAllow)
	if err != nil {
		return fmt.Errorf("-syslog-allow: %w", err)
	}
	proxies, err := api.ParseProxies(*trustedProxies)
	if err != nil {
		return fmt.Errorf("-trusted-proxies: %w", err)
	}

	if *certFile == "" {
		*certFile = filepath.Join(filepath.Dir(*dbPath), "siemlite.crt")
	}
	if *keyFile == "" {
		*keyFile = filepath.Join(filepath.Dir(*dbPath), "siemlite.key")
	}

	// In a container, an update chosen on the System page is saved in the data
	// volume; hand over to it before anything is opened.
	dataDir := filepath.Dir(*dbPath)
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	if path, note := update.Override(dataDir, version(), startExe); note != "" {
		slog.Warn("update", "detail", note)
	} else if path != "" {
		slog.Info("starting the update saved in the data folder", "program", path)
		if err := execProgram(path); err != nil {
			slog.Error("couldn't start the saved update; carrying on with this version", "err", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *backupDir == "" {
		*backupDir = filepath.Join(filepath.Dir(*dbPath), "backups")
	}
	// A restore chosen on the System page is applied before the database opens.
	restored, err := backup.ApplyPendingRestore(*dbPath, nil)
	if err != nil {
		slog.Error("restore not applied; starting with the current database", "err", err)
	}
	started := time.Now()
	db, err := storage.Open(ctx, storage.Options{Path: *dbPath})
	if err != nil {
		return err
	}
	defer db.Close()

	repo := storage.NewRepository(db)
	if err := repo.EnsureTravelRule(ctx); err != nil {
		return err
	}
	if err := repo.EnsureExploitRule(ctx, time.Now().UnixMilli()); err != nil {
		return err
	}

	// Enrichment runs on every event before it is stored.
	intelSvc := intel.NewService(repo, intel.Config{Feeds: feeds, FeedInterval: *intelRefresh})
	if err := intelSvc.Load(ctx); err != nil {
		return fmt.Errorf("load threat intel: %w", err)
	}
	enrichers := enrich.Chain{}
	// IP locations: your own -geoip-city/-geoip-asn files win; otherwise SIEMLite downloads the free
	// DB-IP databases itself (see pkg/geoipdb). The lookup starts empty and picks files up as they appear.
	var geo *enrich.GeoIP
	if geo, err = enrich.OpenGeoIP(*geoCity, *geoASN, nil); err != nil {
		return err
	}
	defer geo.Close()
	enrichers = append(enrichers, geo)
	own := *geoCity != "" || *geoASN != ""
	if own {
		slog.Info("GeoIP enrichment enabled with your own database files; nothing is downloaded", "city", *geoCity, "asn", *geoASN)
	}
	geoSvc := &geoipdb.Service{Dir: filepath.Join(dataDir, "geoip"), Store: repo, Target: geo, Own: own, Base: *geoURL}
	geoSvc.Load(ctx)
	enrichers = append(enrichers, intelSvc.Matcher)
	// Attempts on known exploited vulnerabilities (Intel, CVE List).
	cveCfg := cve.Config{}
	if base := strings.TrimRight(*cveURL, "/"); base != "" {
		cveCfg.KEVURL, cveCfg.EPSSURL = base+"/kev.json", base+"/epss_scores-current.csv.gz"
		cveCfg.NVDURL, cveCfg.OSVURL = base+"/nvd?cveId=", base+"/osv/"
	}
	cveSvc := cve.NewService(repo, cveCfg)
	if err := cveSvc.Load(ctx); err != nil {
		return fmt.Errorf("load the CVE catalog: %w", err)
	}
	enrichers = append(enrichers, cveSvc.Matcher)

	// The retention period: the System page's, or else -retention-days.
	days := *retentionDays
	if v, err := repo.Setting(ctx, retention.SettingKey, ""); err == nil && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= retention.MinDays && n <= retention.MaxDays {
			days = n
		}
	}
	var lateAudit atomic.Pointer[audit.Logger] // set once the audit log exists
	var cleanerRef atomic.Pointer[retention.Cleaner]
	retentionNow := func() int {
		if c := cleanerRef.Load(); c != nil {
			return c.Days()
		}
		return days
	}
	worker := ingest.New(repo, ingest.Config{BatchSize: 5000, FlushInterval: 500 * time.Millisecond, Enricher: enrichers,
		MaxAge:      time.Duration(max(days, 0)) * 24 * time.Hour,
		OnLateBatch: func(b ingest.LateBatch) { reportLateBatch(repo, lateAudit.Load(), b, retentionNow()) }})
	engine := search.NewEngine(repo)

	cleaner := retention.New(repo, retention.Config{RetentionDays: days, Interval: 24 * time.Hour})
	cleanerRef.Store(cleaner)
	var wg sync.WaitGroup
	bgCtx, cancelBackground := context.WithCancel(ctx)
	defer cancelBackground() // early-return paths; the normal path cancels explicitly below
	defer worker.Close()     // idempotent
	if db.MovingEvents() {
		// Upgrading from before day files: move the events in the background.
		// Search and alerts work meanwhile; a restart resumes where it stopped.
		wg.Add(1)
		go func() {
			defer wg.Done()
			slog.Info("moving events into one file per day", "folder", storage.EventsDir(*dbPath))
			last := time.Now()
			err := db.MoveLegacyEvents(bgCtx, func(moved, left int64) {
				if time.Since(last) >= 10*time.Second {
					last = time.Now()
					slog.Info("moving events into day files", "moved", moved, "left", left)
				}
			})
			switch {
			case err == nil:
				slog.Info("events moved into day files")
			case bgCtx.Err() == nil:
				slog.Error("moving events into day files stopped; it resumes at the next start", "err", err)
			}
		}()
	}
	wg.Add(3)
	go func() {
		defer wg.Done()
		cleaner.Run(bgCtx)
	}()
	go func() {
		defer wg.Done()
		cleaner.RunRaw(bgCtx)
	}()
	go func() {
		defer wg.Done()
		intelSvc.Run(bgCtx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		geo.Run(bgCtx, time.Hour)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		cveSvc.Run(bgCtx)
	}()
	wg.Add(1)
	go func() { // at every start, which includes the one after each update; never holds startup up
		defer wg.Done()
		if st := geoSvc.Check(bgCtx); st.LastError != "" {
			slog.Warn("GeoIP databases: " + st.LastError)
		}
	}()

	router := sources.New(repo)
	authn := auth.New(repo, nil)
	auditLog := audit.New(worker, router, nil)
	lateAudit.Store(auditLog)
	// Before anything can serve or back up this database: it settles what a restore left to do.
	newAdmin, err := bootstrapAdminUser(ctx, repo)
	if err != nil {
		return err
	}
	if restored != nil {
		auditLog.Record(ctx, restoredEntry(restored, newAdmin))
	} else if newAdmin != "" { // the start that applied the restore was interrupted
		auditLog.Record(ctx, audit.Entry{Action: "user.create", Actor: "SIEMLite", Class: audit.AccountChange, Severity: 4,
			Message: newAdminMessage(newAdmin), Fields: map[string]string{"target": newAdmin, "role": auth.RoleAdmin}})
	}
	// Nobody stays signed in across an update (or a rollback): people sign in again on the new version.
	if prev, ended, changed, err := repo.RollVersion(ctx, version()); err != nil {
		slog.Error("couldn't check whether the version changed", "err", err)
	} else if changed && ended > 0 {
		from := "the previous version"
		if prev != "" {
			from = prev
		}
		auditLog.Record(ctx, audit.Entry{Action: "system.version", Actor: "SIEMLite", Severity: 2,
			Message: fmt.Sprintf("SIEMLite changed from %s to %s: everyone was signed out (%d sessions)", from, version(), ended),
			Fields:  map[string]string{"from": prev, "to": version(), "sessions": strconv.FormatInt(ended, 10)}})
	}
	alertEngine := alerts.New(repo, nil)
	// Once per database: alerts that SIEMLite's own audit events raised or inflated (v0.28.1 and earlier) are corrected.
	if fixed, err := alertEngine.RepairSelfTriggered(ctx); err != nil {
		slog.Error("couldn't correct the alerts counted from SIEMLite's own audit events", "err", err)
	} else if len(fixed) > 0 {
		closed := 0
		for _, f := range fixed {
			if f.Closed {
				closed++
			}
		}
		auditLog.Record(ctx, audit.Entry{Action: "alert.repair", Actor: "SIEMLite", Severity: 2,
			Message: fmt.Sprintf("SIEMLite corrected %d alert(s) of the rule %s whose count came from its own audit events about managing the alert, and closed %d that no other event had caused",
				len(fixed), fixed[0].Rule, closed),
			Fields: map[string]string{"alerts": strconv.Itoa(len(fixed)), "closed": strconv.Itoa(closed)}})
	}
	// Block lists (Intel, Block lists): alerts strike addresses on them; firewalls poll them.
	blockSvc := blocklist.New(repo, blocklist.NewPeers(), auditLog, slog.Default())
	alertEngine.SetBlocker(blockSvc.StrikeAlert)
	wg.Add(1)
	go func() {
		defer wg.Done()
		blockSvc.Run(bgCtx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		alertEngine.Run(bgCtx, 10*time.Second)
	}()
	// AI workers and tasks: set up on the Agents page; -ai-url and -ai-model
	// give the starting worker until the page saves its own settings.
	agentSvc := agents.New(repo)
	aiSvc := ai.NewService(repo, secret.NewBox(secret.KeyPath(*dbPath)), ai.Defaults{OllamaURL: *aiURL, Model: *aiModel}, slog.Default())
	aiSvc.Runs, aiSvc.Scrambles = repo, repo // the run ledger and the stand-in map
	wg.Add(1)
	go func() {
		defer wg.Done()
		aiSvc.Run(bgCtx)
	}()
	// AI Alerts (the Alert suggestions task): proposes alert rules with its worker; switched on from the Agents page.
	slackSvc := chatnotify.New(chatnotify.Slack, repo, email.KeyPath(*dbPath))
	teamsSvc := chatnotify.New(chatnotify.Teams, repo, email.KeyPath(*dbPath))
	notifyChat := func(ctx context.Context, a chatnotify.Alert) {
		slackSvc.Notify(ctx, a)
		teamsSvc.Notify(ctx, a)
	}
	alertEngine.SetNotifier(func(ctx context.Context, o alerts.Opened) {
		note := o.Detail
		if o.Block != "" {
			note = strings.TrimSpace(note + " " + o.Block + ".")
		}
		a := chatnotify.Alert{Title: o.Rule.Name, Description: o.Rule.Description, Severity: o.Rule.Severity, GroupBy: o.Rule.GroupBy, GroupValue: repo.GroupDisplay(ctx, o.Rule.GroupBy, o.Group), Count: o.Count, Note: note, At: time.Now()}
		go func() { // chat can be slow; the alert engine must not wait for it
			cctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			notifyChat(cctx, a)
		}()
	})
	aiAlertsSvc := aialerts.New(repo, engine, aiSvc.ForTask(ai.TaskAlerts), auditLog, slog.Default())
	wg.Add(1)
	go func() {
		defer wg.Done()
		aiAlertsSvc.Run(bgCtx)
	}()

	backups, err := backup.New(*backupDir, db, repo, nil)
	if err != nil {
		return err
	}
	backups.CleanTemp()
	wg.Add(1)
	go func() {
		defer wg.Done()
		backups.Run(bgCtx)
	}()
	restartCh := make(chan struct{}, 1)

	if err := bootstrapLogGenerator(ctx, repo, *dbPath); err != nil {
		return err
	}

	hosts := []string{"localhost", "127.0.0.1", "::1"}
	if h, err := os.Hostname(); err == nil {
		hosts = append(hosts, h)
	}
	if host, _, ok := strings.Cut(*addr, ":"); ok && host != "" {
		hosts = append(hosts, host)
	}
	for _, h := range strings.Split(*tlsHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	fingerprint, generated, err := api.EnsureCertificate(*certFile, *keyFile, hosts)
	if err != nil {
		return err
	}
	if generated {
		slog.Info("generated self-signed TLS certificate", "cert", *certFile, "key", *keyFile)
	}
	acmeOpts := certs.Options{DirectoryURL: *acmeDirectory}
	if *acmeCARoot != "" {
		pemData, err := os.ReadFile(*acmeCARoot)
		if err != nil {
			return fmt.Errorf("-acme-ca-root: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return fmt.Errorf("-acme-ca-root: no certificate in %s", *acmeCARoot)
		}
		acmeOpts.HTTPClient = &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	}
	certMgr, err := certs.New(ctx, repo, *certFile, *keyFile, filepath.Join(filepath.Dir(*dbPath), "acme"),
		certs.Settings{Mode: *tlsMode, Domain: *domain}, acmeOpts, slog.Default())
	if err != nil {
		return err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		certMgr.Run(bgCtx) // picks up certificate files renewed outside SIEMLite
	}()

	var syslogSrv *syslogd.Server
	var syslogLive atomic.Pointer[syslogd.Server] // for Submit, which can run before Start returns
	if *syslogUDP != "" || *syslogTCP != "" || *syslogTLS != "" {
		syslogID, err := router.Builtin(ctx, storage.SourceSyslog)
		if err != nil {
			return err
		}
		// The allowlist saved from the Syslog source's Manage dialog wins over -syslog-allow.
		if saved, _ := repo.Setting(ctx, api.SyslogAllowSetting, ""); strings.TrimSpace(saved) != "" {
			if p, err := syslogd.ParseAllow(saved); err == nil && len(p) > 0 {
				allow = p
			}
		}
		cfg := syslogd.Config{
			UDPAddr: *syslogUDP, TCPAddr: *syslogTCP, TLSAddr: *syslogTLS, Allow: allow,
			Parse: func(ctx context.Context, line string) (*ocsf.Event, map[string]string, error) {
				return router.Parse(ctx, syslogID, line, parser.Defaults{})
			},
			Submit: func(ctx context.Context, ev *ocsf.Event, fields map[string]string) error {
				authn.TouchSource(ctx, syslogID)
				// A sender the allowlist names specifically is never blocked (private ones never are).
				if a, err := netip.ParseAddr(ev.Device.IP); err == nil && syslogLive.Load().NamesSender(a) {
					blockSvc.Peers().NoteSource(a)
				}
				return worker.SubmitWith(ctx, ev, ingest.SubmitOptions{SourceID: syslogID, Fields: fields})
			},
		}
		if *syslogTLS != "" {
			cfg.TLSConfig = certMgr.TLSConfig() // the same certificate as HTTPS, Let's Encrypt's included
		}
		if syslogSrv, err = syslogd.Start(cfg); err != nil {
			return fmt.Errorf("start syslog listener: %w", err)
		}
		syslogLive.Store(syslogSrv)
		defer syslogSrv.Close() // idempotent
		allowed := *syslogAllow
		if allowed == "" {
			allowed = "loopback and private networks"
		}
		slog.Info("syslog listening", "udp", *syslogUDP, "tcp", *syslogTCP, "tls", *syslogTLS, "allow", allowed)
	}

	emailSvc := email.NewService(repo, email.KeyPath(*dbPath))
	reportSvc := report.New(repo, emailSvc, auditLog, version(), slog.Default())
	reportSvc.Feeds = func(ctx context.Context) []string {
		v, err := intelSvc.Feeds(ctx)
		if err != nil {
			return nil
		}
		var names []string
		for _, f := range v.Feeds {
			if f.Selected {
				names = append(names, f.Name)
			}
		}
		return names
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		reportSvc.Run(bgCtx)
	}()
	entraSvc := entra.NewService(repo, repo, secret.NewBox(secret.KeyPath(*dbPath)), slog.Default())
	wg.Add(1)
	go func() {
		defer wg.Done()
		entraSvc.Run(bgCtx) // while sign-in with Microsoft is on, keeps accounts in step with the group
	}()
	var updates *update.Checker
	if *updateCheck {
		updates = update.New(version(), startExe)
		updates.DataDir = dataDir
		updates.OnCheck = func() { geoSvc.Check(bgCtx) } // also look for new location data; independent of the update
		if ch, err := repo.Setting(ctx, update.ChannelKey, update.Stable); err == nil {
			updates.SetChannel(ch)
		}
	}
	var autoUpdate *update.Auto
	if updates != nil {
		autoUpdate = &update.Auto{Checker: updates, Store: repo, Log: slog.Default(),
			Backup:     func(ctx context.Context) error { _, err := backups.Create(ctx, backup.Manual); return err },
			OpenAlerts: repo.CountOpenAlertsAtLeast,
			Restart: func() {
				select {
				case restartCh <- struct{}{}:
				default:
				}
			},
			Done: func(from, to string) {
				auditLog.Record(context.Background(), audit.Entry{Action: "system.update", Actor: "SIEMLite", Severity: 3,
					Message: fmt.Sprintf("SIEMLite updated itself from %s to %s on its schedule", from, to), Fields: map[string]string{"from": from, "to": to, "automatic": "true"}})
			}}
		wg.Add(1)
		go func() { defer wg.Done(); autoUpdate.Run(bgCtx) }()
	}
	srv := api.NewServer(*addr, api.Deps{
		DB: db, Repo: repo, Ingest: worker, Search: engine, GeoIP: geoSvc, Enricher: enrichers, Retention: cleaner,
		Auth: authn, Intel: intelSvc, CVE: cveSvc, Blocklist: blockSvc, Syslog: syslogSrv, Router: router, AI: aiSvc, AIAlerts: aiAlertsSvc, Reports: reportSvc, Slack: slackSvc, Teams: teamsSvc, Notify: notifyChat,
		Backups: backups, Started: started, Version: version(), Updates: updates, AutoUpdate: autoUpdate, Email: emailSvc, Agents: agentSvc, Integrations: integrations.New(emailSvc, slackSvc, teamsSvc, entraSvc, agentSvc), Entra: entraSvc, Proxies: proxies, LocalAddr: *localAddr, Certs: certMgr, Audit: auditLog, Alerts: alertEngine,
		SecAudit: secaudit.New(repo, hostname()), SecConfig: secaudit.Config{
			DBPath: *dbPath, SecretKeyPath: secret.KeyPath(*dbPath), TLSKeyPath: *keyFile, ACMEDir: filepath.Join(filepath.Dir(*dbPath), "acme"),
			Addr: *addr, LocalAddr: *localAddr, HTTPAddr: *httpAddr, SyslogUDP: *syslogUDP, SyslogTCP: *syslogTCP, SyslogTLS: *syslogTLS,
			SyslogAllow: splitList(*syslogAllow),
		},
		Restart: func() {
			select {
			case restartCh <- struct{}{}:
			default:
			}
		},
	})
	proxies.Refresh(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		proxies.Run(bgCtx)
	}()
	srv.RefreshSignin(ctx) // before the first request
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv.RunSignin(bgCtx)
	}()
	serveErr := make(chan error, 3)
	go func() { serveErr <- srv.Start(certMgr.TLSConfig()) }()
	if *localAddr != "" {
		go func() { serveErr <- srv.StartLocal(certMgr.TLSConfig()) }()
		slog.Info("local port listening; the admin account can sign in here when kept to the server", "url", "https://"+*localAddr)
	}
	if *httpAddr != "" {
		go func() { serveErr <- srv.StartPlain(*httpAddr) }()
		if proxies.Configured() {
			slog.Info("plain HTTP listening for the reverse proxy", "addr", *httpAddr, "trusted_proxies", *trustedProxies)
		} else {
			slog.Warn("plain HTTP is listening with no -trusted-proxies: every request will seem to come from the proxy, and anyone who reaches the port can use it",
				"addr", *httpAddr)
		}
	}
	// A saved update counts as working once it has stayed up for a few seconds.
	go func() {
		select {
		case <-time.After(5 * time.Second):
			update.MarkHealthy(dataDir)
		case <-ctx.Done():
		}
	}()
	slog.Info("SIEMLite listening (HTTPS only)", "version", version(), "url", "https://"+*addr, "db", *dbPath,
		"retention_days", days, "cert_sha256", fingerprint)

	var runErr error
	select {
	case <-ctx.Done():
		slog.Info("shutting down")
	case runErr = <-serveErr:
	case <-restartCh:
		slog.Info("restarting to apply a restore or update")
		runErr = errRestart
	}

	// Stop intake first, then flush the queue, then close the database.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && (runErr == nil || runErr == errRestart) && err != context.DeadlineExceeded {
		runErr = err
	}
	if syslogSrv != nil {
		syslogSrv.Close()
	}
	worker.Close()
	cancelBackground()
	wg.Wait()
	return runErr
}

func newAdminMessage(name string) string {
	return "The restored backup had no enabled admin left once removed accounts were deleted, so SIEMLite created a new admin account, " + name + "."
}

// restoredEntry is the audit entry for a restore that was applied; newAdmin is
// the admin account made because of it, or "".
func restoredEntry(ri *backup.RestoreInfo, newAdmin string) audit.Entry {
	e := audit.Entry{Action: "backup.restored", Actor: "SIEMLite", Severity: 4,
		Message: "SIEMLite restarted with the database restored from the backup " + ri.Backup +
			"; the database before it was saved as " + ri.SavedAs + ". Everyone was signed out and signs in again.",
		Fields: map[string]string{"target": ri.Backup, "saved_as": ri.SavedAs,
			"sessions": strconv.FormatInt(ri.SessionsEnded, 10)}}
	if len(ri.RemovedAgain) > 0 {
		names := strings.Join(ri.RemovedAgain, ", ")
		e.Message += " Accounts removed since the backup was made stay removed: " + names + "."
		e.Fields["removed"] = names
	}
	if newAdmin != "" {
		e.Message += " " + newAdminMessage(newAdmin)
		e.Fields["new_admin"] = newAdmin
	}
	if ri.RemovalsUnread != "" {
		e.Message += " The accounts removed since the backup was made couldn't be read, so check the Users page for people who shouldn't be back."
		e.Fields["removals_unread"] = ri.RemovalsUnread
	}
	return e
}

// bootstrapAdminUser creates a first admin account when no users exist, so a
// fresh install is never open and never locked out. The password is generated
// and printed once.
//
// It does the same after a restore that deleted the only enabled admin, a person
// who had been removed, and then returns the new account's name. The restored
// database itself says that is needed (storage.NeedsAdminKey), so a start that
// was interrupted is finished by the next one. At any other start with users,
// it does nothing.
func bootstrapAdminUser(ctx context.Context, repo *storage.Repository) (afterRestore string, err error) {
	need, err := repo.Setting(ctx, storage.NeedsAdminKey, "")
	if err != nil {
		return "", err
	}
	if need != "" {
		return bootstrapRestoredAdmin(ctx, repo, need)
	}
	n, err := repo.CountUsers(ctx)
	if err != nil || n > 0 {
		return "", err
	}
	password, err := auth.GeneratePassword()
	if err != nil {
		return "", err
	}
	if _, err := auth.CreateUser(ctx, repo, auth.BuiltinAdmin, password, auth.RoleAdmin); err != nil {
		return "", err
	}
	printNewAdmin("No users exist.", auth.BuiltinAdmin, password)
	return "", nil
}

// bootstrapRestoredAdmin makes the admin a restore left the database needing.
// need is storage.NeedsAdmin, or the name an interrupted start had picked: that
// account may exist, with a password nobody saw, so it gets a new one.
func bootstrapRestoredAdmin(ctx context.Context, repo *storage.Repository, need string) (string, error) {
	users, err := repo.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	taken, admins, made := map[string]bool{}, 0, false
	for _, u := range users {
		taken[strings.ToLower(u.Username)] = true
		if u.Role == auth.RoleAdmin && !u.Disabled {
			admins++
			made = made || need != storage.NeedsAdmin && u.Username == need && u.AuthProvider == storage.ProviderLocal
		}
	}
	if admins > 0 && !made { // someone has made one meanwhile, from the command line
		return "", repo.SetSetting(ctx, storage.NeedsAdminKey, "")
	}
	password, err := auth.GeneratePassword()
	if err != nil {
		return "", err
	}
	name := need
	if made {
		err = auth.SetPassword(ctx, repo, name, password)
	} else {
		name = auth.BuiltinAdmin
		for i := 2; taken[name]; i++ {
			name = fmt.Sprintf("%s-%d", auth.BuiltinAdmin, i)
		}
		if err = repo.SetSetting(ctx, storage.NeedsAdminKey, name); err == nil {
			_, err = auth.CreateUser(ctx, repo, name, password, auth.RoleAdmin)
		}
	}
	if err != nil {
		return "", fmt.Errorf("make an admin after the restore: %w", err)
	}
	printNewAdmin("The restored backup had no enabled admin left once removed accounts were deleted.", name, password)
	if st, err := auth.LoadSigninSettings(ctx, repo); err != nil || st.AdminLocalOnly || st.EntraOnly {
		fmt.Printf("The backup restricts who can sign in with a password. If this account is refused, use the local port on the server\n" +
			"itself (https://localhost:8444), or lift the restrictions with: siemlite signin reset\n\n")
	}
	return name, repo.SetSetting(ctx, storage.NeedsAdminKey, "") // it has been shown
}

func printNewAdmin(why, name, password string) {
	fmt.Printf("\n%s Created an admin account (password shown once, store it safely):\n\n"+
		"  username: %s\n  password: %s\n\n"+
		"Add people with: siemlite users create -username alice -role standard\n"+
		"Create an API key for an app that sends logs with: siemlite keys create -name myapp\n\n", why, name, password)
}

// LoggenTokenPath is where SIEMLite keeps the log generator's token: next to
// the database, e.g. siemlite-loggen.token.
func LoggenTokenPath(dbPath string) string {
	return strings.TrimSuffix(dbPath, filepath.Ext(dbPath)) + "-loggen.token"
}

// bootstrapLogGenerator sets up, once per database, a "Log generator" parser
// and an access token source that uses it, and saves the token where loggen
// finds it, so a new install has test data one command away. The token can
// only send logs; disable the source (Manage on the Sources tab of the Ingest page) to turn it
// off. Deleting the source or parser doesn't bring them back.
func bootstrapLogGenerator(ctx context.Context, repo *storage.Repository, dbPath string) error {
	if done, err := repo.Setting(ctx, "loggen_setup", ""); err != nil || done != "" {
		return err
	}
	def, err := json.Marshal(parser.LogGenerator)
	if err != nil {
		return err
	}
	pid, err := repo.CreateParser(ctx, parser.LogGenerator.Name, string(def), time.Now().UnixMilli())
	if errors.Is(err, storage.ErrParserExists) {
		list, lerr := repo.ListParsers(ctx)
		if lerr != nil {
			return lerr
		}
		for _, p := range list {
			if strings.EqualFold(p.Name, parser.LogGenerator.Name) {
				pid, err = p.ID, nil
			}
		}
	}
	if err != nil {
		return fmt.Errorf("log generator parser: %w", err)
	}
	_, token, err := auth.CreateKey(ctx, repo, "Log generator", &pid, false)
	if err != nil {
		return fmt.Errorf("log generator source: %w", err)
	}
	path := LoggenTokenPath(dbPath)
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return fmt.Errorf("save the log generator's token: %w", err)
	}
	if err := repo.SetSetting(ctx, "loggen_setup", "1"); err != nil {
		return err
	}
	fmt.Printf("Created a Log generator source for test data; its token is in %s.\n"+
		"Send test logs with: loggen -eps 10   (in Docker: docker compose exec siemlite loggen -eps 10)\n\n", path)
	return nil
}

// openForCLI opens the database for a management subcommand.
func openForCLI(dbPath string) (*storage.DB, *storage.Repository, error) {
	db, err := storage.Open(context.Background(), storage.Options{Path: dbPath, ReadConns: 2})
	if err != nil {
		return nil, nil, err
	}
	return db, storage.NewRepository(db), nil
}

// runKeys implements `siemlite keys create|list|enable|disable|delete`. API keys are for
// applications that send logs; they cannot search or sign in.
func runKeys(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: siemlite keys <create|list|enable|disable|delete> [flags]")
	}
	cmd, rest := args[0], args[1:]

	fs := flag.NewFlagSet("keys "+cmd, flag.ContinueOnError)
	dbPath := fs.String("db", "siemlite.db", "SQLite database path")
	name := fs.String("name", "", "key name, e.g. the app it belongs to (create)")
	id := fs.Int64("id", 0, "key id (enable, disable, delete)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	db, repo, err := openForCLI(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()

	switch cmd {
	case "create":
		kid, key, err := auth.CreateKey(ctx, repo, *name, nil, false)
		if err != nil {
			return err
		}
		fmt.Printf("Created source %d (%s). Its access token can only send logs. Shown once, store it safely:\n\n  %s\n", kid, *name, key)
		cliAudit(repo, audit.Entry{Action: "source.create", Message: cliActor() + " created the access token " + *name, Fields: map[string]string{"target": *name}})
	case "list":
		srcs, err := repo.ListSources(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("%-4s %-24s %-20s %-20s %s\n", "ID", "NAME", "CREATED", "LAST USED", "STATUS")
		for _, k := range srcs {
			if k.Kind != storage.SourceToken {
				continue
			}
			status, used := "active", "never"
			if !k.Enabled {
				status = "disabled"
			}
			if k.LastUsedAt != nil {
				used = time.UnixMilli(*k.LastUsedAt).Format("2006-01-02 15:04:05")
			}
			fmt.Printf("%-4d %-24s %-20s %-20s %s\n", k.ID, k.Name,
				time.UnixMilli(k.CreatedAt).Format("2006-01-02 15:04:05"), used, status)
		}
	case "enable", "disable", "revoke": // revoke is the old name for disable
		src, err := cliTokenSource(ctx, repo, *id)
		if err != nil {
			return err
		}
		on := cmd == "enable"
		if err := repo.SetSourceEnabled(ctx, *id, on, time.Now().UnixMilli()); err != nil {
			return err
		}
		if on {
			fmt.Printf("Enabled key %d (%s)\n", *id, src.Name)
			cliAudit(repo, audit.Entry{Action: "source.enable", Message: cliActor() + " enabled the access token " + src.Name, Fields: map[string]string{"target": src.Name}})
		} else {
			fmt.Printf("Disabled key %d (%s)\n", *id, src.Name)
			cliAudit(repo, audit.Entry{Action: "source.disable", Severity: 3, Message: cliActor() + " disabled the access token " + src.Name, Fields: map[string]string{"target": src.Name}})
		}
	case "delete":
		src, err := cliTokenSource(ctx, repo, *id)
		if err != nil {
			return err
		}
		if err := repo.DeleteSource(ctx, *id); err != nil {
			return err
		}
		fmt.Printf("Deleted key %d (%s). Its logs stay in the database as \"Deleted source\".\n", *id, src.Name)
		cliAudit(repo, audit.Entry{Action: "source.delete", Severity: 3, Message: cliActor() + " deleted the access token " + src.Name, Fields: map[string]string{"target": src.Name}})
	default:
		return fmt.Errorf("unknown keys command %q (want create, list, enable, disable or delete)", cmd)
	}
	return nil
}

// cliTokenSource finds the access token source with this id, with plain
// messages for a missing id or a built-in source.
func cliTokenSource(ctx context.Context, repo *storage.Repository, id int64) (*storage.Source, error) {
	src, err := repo.GetSource(ctx, id)
	if errors.Is(err, storage.ErrSourceNotFound) {
		return nil, fmt.Errorf("no key with id %d", id)
	}
	if err != nil {
		return nil, err
	}
	if src.Kind != storage.SourceToken {
		return nil, fmt.Errorf("%s is a built-in source; only access tokens can be enabled, disabled or deleted", src.Name)
	}
	return src, nil
}

// runUsers implements `siemlite users create|list|passwd|delete`.
func runUsers(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: siemlite users <create|list|passwd|delete> [flags]")
	}
	cmd, rest := args[0], args[1:]

	fs := flag.NewFlagSet("users "+cmd, flag.ContinueOnError)
	dbPath := fs.String("db", "siemlite.db", "SQLite database path")
	username := fs.String("username", "", "username")
	role := fs.String("role", auth.RoleStandard, "admin (everything) or standard (search) (create)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	db, repo, err := openForCLI(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()

	switch cmd {
	case "create":
		pw, err := readNewPassword()
		if err != nil {
			return err
		}
		if _, err := auth.CreateUser(ctx, repo, *username, pw, *role); err != nil {
			if errors.Is(err, storage.ErrUserExists) {
				return fmt.Errorf("user %q already exists", *username)
			}
			return err
		}
		fmt.Printf("Created %s %q\n", *role, *username)
		cliAudit(repo, audit.Entry{Action: "user.create", Class: audit.AccountChange, Message: cliActor() + " added the user " + *username, Fields: map[string]string{"target": *username}})
	case "passwd":
		pw, err := readNewPassword()
		if err != nil {
			return err
		}
		if err := auth.SetPassword(ctx, repo, *username, pw); err != nil {
			if errors.Is(err, storage.ErrUserNotFound) {
				return fmt.Errorf("no user %q", *username)
			}
			return err
		}
		fmt.Printf("Password updated for %q; their sessions were ended\n", *username)
		cliAudit(repo, audit.Entry{Action: "user.password", Class: audit.AccountChange, Severity: 2, Message: cliActor() + " changed the password for " + *username, Fields: map[string]string{"target": *username}})
	case "delete":
		blocked := ""
		if u, _, err := repo.GetUserForLogin(ctx, *username); err == nil && u.AuthProvider != storage.ProviderLocal {
			blocked = "; they can't sign in with Microsoft again until an admin allows it"
		}
		ok, err := repo.DeleteUser(ctx, *username, cliActor())
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("no user %q", *username)
		}
		fmt.Printf("Deleted user %q%s\n", *username, blocked)
		if blocked != "" {
			fmt.Println("To allow them, choose Allow again under Removed Microsoft accounts on the Users page.")
		}
		cliAudit(repo, audit.Entry{Action: "user.delete", Class: audit.AccountChange, Severity: 3, Message: cliActor() + " deleted the user " + *username + blocked, Fields: map[string]string{"target": *username}})
	case "list":
		users, err := repo.ListUsers(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("%-4s %-24s %-8s %s\n", "ID", "USERNAME", "ROLE", "CREATED")
		for _, u := range users {
			fmt.Printf("%-4d %-24s %-8s %s\n", u.ID, u.Username, u.Role,
				time.UnixMilli(u.CreatedAt).Format("2006-01-02 15:04:05"))
		}
	default:
		return fmt.Errorf("unknown users command %q (want create, list, passwd or delete)", cmd)
	}
	return nil
}

// flagsFromEnv sets each flag from SIEMLITE_<NAME> (e.g. -geoip-city from
// SIEMLITE_GEOIP_CITY) when that variable is non-empty, so containers can be
// configured with an env file. Flags on the command line still win.
// -intel-feed takes several feeds separated by spaces or newlines.
func flagsFromEnv(fs *flag.FlagSet) error {
	var err error
	fs.VisitAll(func(f *flag.Flag) {
		env := "SIEMLITE_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		v := strings.TrimSpace(os.Getenv(env))
		if v == "" || err != nil {
			return
		}
		values := []string{v}
		if _, repeatable := f.Value.(*feedFlag); repeatable {
			values = strings.Fields(v)
		}
		for _, one := range values {
			if e := f.Value.Set(one); e != nil {
				err = fmt.Errorf("%s: %w", env, e)
				return
			}
		}
	})
	return err
}

// runHealthcheck implements `siemlite healthcheck`, for container health
// checks where no curl is available. It exits non-zero unless /health
// answers 200. The certificate is not verified: this only checks liveness.
func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	url := fs.String("url", "https://127.0.0.1:8443/health", "health endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err := client.Get(*url)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health: %s", resp.Status)
	}
	return nil
}

// cliActor names whoever ran a command-line change, for the audit log.
// runSignin shows or lifts the sign-in restrictions, for when no one can sign
// in to change them. A running server picks the change up within a minute.
func runSignin(args []string) error {
	if len(args) == 0 || (args[0] != "show" && args[0] != "reset") {
		return fmt.Errorf("usage: siemlite signin <show|reset> [-db siemlite.db]")
	}
	fs := flag.NewFlagSet("signin "+args[0], flag.ContinueOnError)
	dbPath := fs.String("db", "siemlite.db", "SQLite database path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	db, repo, err := openForCLI(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	st, err := auth.LoadSigninSettings(ctx, repo)
	if err != nil && args[0] == "show" {
		return err
	}
	if args[0] == "show" {
		fmt.Printf("Admin account only on the server itself: %v\nOnly sign-in with Microsoft (while it is on): %v\n", st.AdminLocalOnly, st.EntraOnly)
		return nil
	}
	if err := auth.SaveSigninSettings(ctx, repo, auth.SigninSettings{}); err != nil {
		return err
	}
	fmt.Println("Sign-in restrictions lifted: the admin account can sign in from anywhere, and password sign-in is on. A running SIEMLite applies this within a minute.")
	cliAudit(repo, audit.Entry{Action: "system.signin", Class: audit.AccountChange, Severity: 4, Message: cliActor() + " lifted the sign-in restrictions from the command line"})
	return nil
}

func cliActor() string {
	if u := os.Getenv("USER"); u != "" {
		return "command line (" + u + ")"
	}
	return "command line"
}

// cliAudit records a command-line change in the INTERNAL audit log.
func cliAudit(repo *storage.Repository, e audit.Entry) {
	w := ingest.New(repo, ingest.Config{})
	defer w.Close() // flushes the event before the command exits
	if e.Actor == "" {
		e.Actor = cliActor()
	}
	audit.New(w, sources.New(repo), nil).Record(context.Background(), e)
}

// runBackups implements `siemlite backups list|create|restore`. A restore is
// applied the next time SIEMLite starts.
func runBackups(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: siemlite backups <list|create|restore> [flags]")
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("backups "+cmd, flag.ContinueOnError)
	dbPath := fs.String("db", "siemlite.db", "SQLite database path")
	dir := fs.String("backup-dir", "", "backups folder (default: <db dir>/backups)")
	name := fs.String("name", "", "backup to restore (restore)")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if *dir == "" {
		*dir = filepath.Join(filepath.Dir(*dbPath), "backups")
	}
	db, repo, err := openForCLI(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	m, err := backup.New(*dir, db, repo, nil)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch cmd {
	case "list":
		list, err := m.List()
		if err != nil {
			return err
		}
		fmt.Printf("%-48s %-15s %-20s %s\n", "NAME", "KIND", "CREATED", "SIZE")
		for _, b := range list {
			fmt.Printf("%-48s %-15s %-20s %.1f MB\n", b.Name, b.Kind, time.UnixMilli(b.CreatedAt).Format("2006-01-02 15:04:05"), float64(b.Size)/1048576)
		}
	case "create":
		b, err := m.Create(ctx, backup.Manual)
		if err != nil {
			return err
		}
		fmt.Printf("Created %s (%.1f MB) in %s\n", b.Name, float64(b.Size)/1048576, m.Dir())
		cliAudit(repo, audit.Entry{Action: "backup.create", Message: cliActor() + " created the backup " + b.Name, Fields: map[string]string{"target": b.Name}})
	case "restore":
		safety, err := m.StageRestore(ctx, *name)
		if err != nil {
			return err
		}
		fmt.Printf("The current database was saved as %s.\nRestart SIEMLite to restore %s.\n", safety.Name, *name)
		cliAudit(repo, audit.Entry{Action: "backup.restore", Severity: 4, Message: cliActor() + " chose to restore the backup " + *name + " at the next start; the database was saved as " + safety.Name, Fields: map[string]string{"target": *name}})
	default:
		return fmt.Errorf("unknown backups command %q (want list, create or restore)", cmd)
	}
	return nil
}

// feedFlag collects repeated -intel-feed name=url flags.
type feedFlag []intel.Feed

func (f *feedFlag) String() string {
	parts := make([]string, len(*f))
	for i, fd := range *f {
		parts[i] = fd.Name + "=" + fd.URL
	}
	return strings.Join(parts, ",")
}

func (f *feedFlag) Set(v string) error {
	name, url, ok := strings.Cut(v, "=")
	name, url = strings.TrimSpace(name), strings.TrimSpace(url)
	if !ok || name == "" || url == "" {
		return errors.New("want name=https://url")
	}
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return fmt.Errorf("feed %s: URL must start with https:// or http://", name)
	}
	*f = append(*f, intel.Feed{Name: name, URL: url})
	return nil
}

// parsePrefixes parses comma-separated CIDRs or bare IPs.
func parsePrefixes(s string) ([]netip.Prefix, error) { return syslogd.ParseAllow(s) }

// runIntel implements `siemlite intel import|add|list|delete`.
func runIntel(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: siemlite intel <import|add|list|delete> [flags]")
	}
	cmd, rest := args[0], args[1:]

	fs := flag.NewFlagSet("intel "+cmd, flag.ContinueOnError)
	dbPath := fs.String("db", "siemlite.db", "SQLite database path")
	source := fs.String("source", "", "indicator source name, e.g. feodo or manual")
	file := fs.String("file", "", "feed file to import, one indicator per line; - for stdin (import)")
	url := fs.String("url", "", "feed URL to download and import (import)")
	value := fs.String("value", "", "indicator: an IP, CIDR, domain, URL or hash (add)")
	typ := fs.String("type", "", "ip, cidr, domain or hash (default: detect)")
	desc := fs.String("description", "", "description stored with the indicators")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	db, repo, err := openForCLI(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	now := time.Now().UnixMilli()
	needSource := func() error {
		if strings.TrimSpace(*source) == "" {
			return errors.New("-source is required")
		}
		return nil
	}

	switch cmd {
	case "import":
		if err := needSource(); err != nil {
			return err
		}
		var r io.Reader
		switch {
		case *url != "" && *file != "":
			return errors.New("use -file or -url, not both")
		case *url != "":
			if *typ != "" || *desc != "" {
				return errors.New("-type and -description apply to -file imports only")
			}
			n, skipped, err := intel.FetchFeed(ctx, &http.Client{Timeout: 2 * time.Minute}, repo, intel.Feed{Name: *source, URL: *url})
			if err != nil {
				return err
			}
			fmt.Printf("Source %q now has %d indicators (%d lines skipped)\n", *source, n, skipped)
			return nil
		case *file == "-":
			r = os.Stdin
		case *file != "":
			f, err := os.Open(*file)
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		default:
			return errors.New("-file or -url is required")
		}
		inds, skipped, err := intel.ParseFeed(r, *typ, *source, *desc)
		if err != nil {
			return err
		}
		if len(inds) == 0 {
			return fmt.Errorf("no valid indicators found (%d lines skipped)", skipped)
		}
		n, err := repo.ReplaceIndicators(ctx, *source, inds, now)
		if err != nil {
			return err
		}
		fmt.Printf("Source %q now has %d indicators (%d lines skipped). A running server picks this up within 30s.\n", *source, n, skipped)
		cliAudit(repo, audit.Entry{Action: "intel.import", Message: fmt.Sprintf("%s imported %d threat indicators into %s", cliActor(), n, *source), Fields: map[string]string{"target": *source}})
	case "add":
		if err := needSource(); err != nil {
			return err
		}
		t, v, err := intel.Normalize(*typ, *value)
		if err != nil {
			return err
		}
		if _, err := repo.AddIndicators(ctx, []storage.Indicator{{Type: t, Value: v, Source: *source, Description: *desc}}, now); err != nil {
			return err
		}
		fmt.Printf("Added %s %s to %q\n", t, v, *source)
		cliAudit(repo, audit.Entry{Action: "intel.add", Message: cliActor() + " added the indicator " + v + " to " + *source, Fields: map[string]string{"target": *source}})
	case "list":
		srcs, err := repo.ListIntelSources(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("%-24s %-10s %s\n", "SOURCE", "COUNT", "UPDATED")
		for _, s := range srcs {
			fmt.Printf("%-24s %-10d %s\n", s.Source, s.Count, time.UnixMilli(s.UpdatedAt).Format("2006-01-02 15:04:05"))
		}
	case "delete":
		if err := needSource(); err != nil {
			return err
		}
		n, err := repo.DeleteIndicatorSource(ctx, *source)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("no indicators from source %q", *source)
		}
		fmt.Printf("Deleted %d indicators from %q\n", n, *source)
		cliAudit(repo, audit.Entry{Action: "intel.delete", Severity: 2, Message: fmt.Sprintf("%s deleted %d threat indicators from %s", cliActor(), n, *source), Fields: map[string]string{"target": *source}})
	default:
		return fmt.Errorf("unknown intel command %q (want import, add, list or delete)", cmd)
	}
	return nil
}

// readNewPassword prompts twice without echo on a terminal, or reads one line
// from stdin when piped (for scripts), so passwords never appear in argv.
func readNewPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprintf(os.Stderr, "Password (min %d characters): ", auth.MinPasswordLen)
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Repeat password: ")
	second, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(first) != string(second) {
		return "", errors.New("passwords do not match")
	}
	return string(first), nil
}

// reportLateBatch records a mass ingestion of late events in the audit log.
func reportLateBatch(repo *storage.Repository, log *audit.Logger, b ingest.LateBatch, retentionDays int) {
	name := fmt.Sprintf("source %d", b.SourceID)
	if src, err := repo.GetSource(context.Background(), b.SourceID); err == nil {
		name = src.Name
	}
	slog.Warn("mass ingestion of late logs", "source", name, "stored", b.Stored, "refused", b.Refused,
		"oldest", b.Oldest.UTC().Format(time.RFC3339), "newest", b.Newest.UTC().Format(time.RFC3339))
	log.LateBatch(context.Background(), name, b, retentionDays)
}

// hostname names this machine in security audit reports.
func hostname() string {
	h, _ := os.Hostname()
	return h
}

// splitList splits a comma-separated flag, dropping blanks.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
