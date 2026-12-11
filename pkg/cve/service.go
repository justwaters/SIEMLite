package cve

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"siemlite/pkg/storage"
)

// Where the catalog and scores come from.
const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	NVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
	OSVURL  = "https://api.osv.dev/v1/vulns/"
)

const (
	settingsKey   = "cve_feed"       // {"enabled": bool}; absent means on
	stateKey      = "cve_feed_state" // what the last download found
	maxKEVBytes   = 32 << 20
	maxEPSSBytes  = 32 << 20 // compressed; the whole file is about 3 MB
	maxEPSSLines  = 2_000_000
	maxLookupBody = 8 << 20
	flushEvery    = 10 * time.Second
	checkEvery    = 15 * time.Minute
	lookupTimeout = 30 * time.Second
)

// ID is a CVE id as written in the catalog.
var ID = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// Store is what the service needs from the database.
type Store interface {
	HitStore
	ReplaceKEV(ctx context.Context, list []storage.KEV) error
	KEVNames(ctx context.Context) (map[string]string, error)
	SaveCVELookup(ctx context.Context, cve, source string, body []byte, atMs int64) error
	Setting(ctx context.Context, key, def string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// Config adjusts the service; zero values use the defaults.
type Config struct {
	HTTPClient *http.Client  // default: 2 minute timeout
	Interval   time.Duration // between catalog downloads; default 24h
	KEVURL     string
	EPSSURL    string
	NVDURL     string // the CVE id is appended
	OSVURL     string // the CVE id is appended
	Logger     *slog.Logger
}

// State is what the CVE List shows about the catalog download.
type State struct {
	Enabled        bool   `json:"enabled"`
	Running        bool   `json:"running"`
	UpdatedAt      int64  `json:"updated_at,omitempty"` // last successful download
	TriedAt        int64  `json:"tried_at,omitempty"`
	CatalogVersion string `json:"catalog_version,omitempty"`
	Count          int    `json:"count"`
	EPSSDate       string `json:"epss_date,omitempty"`
	Error          string `json:"error,omitempty"`
	EPSSError      string `json:"epss_error,omitempty"`
}

// Service downloads the catalog, keeps the Matcher's copy current and stores its counts.
type Service struct {
	store   Store
	cfg     Config
	Matcher *Matcher

	mu      sync.Mutex
	running bool
	again   bool
}

// NewService returns a service; call Load, then Run.
func NewService(store Store, cfg Config) *Service {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 2 * time.Minute}
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 24 * time.Hour
	}
	if cfg.KEVURL == "" {
		cfg.KEVURL = KEVURL
	}
	if cfg.EPSSURL == "" {
		cfg.EPSSURL = EPSSURL
	}
	if cfg.NVDURL == "" {
		cfg.NVDURL = NVDURL
	}
	if cfg.OSVURL == "" {
		cfg.OSVURL = OSVURL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Service{store: store, cfg: cfg, Matcher: NewMatcher()}
}

// Load gives the matcher the stored catalog.
func (s *Service) Load(ctx context.Context) error {
	names, err := s.store.KEVNames(ctx)
	if err != nil {
		return err
	}
	if len(names) > 0 {
		s.Matcher.SetCatalog(names)
	}
	return nil
}

// Run downloads the catalog when it is due, and stores attempt counts, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	s.refreshIfDue(ctx)
	flush := time.NewTicker(flushEvery)
	check := time.NewTicker(checkEvery)
	defer flush.Stop()
	defer check.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.Matcher.Flush(fctx, s.store)
			cancel()
			return
		case <-flush.C:
			if err := s.Matcher.Flush(ctx, s.store); err != nil && ctx.Err() == nil {
				s.cfg.Logger.Warn("store CVE attempt counts", "err", err)
			}
		case <-check.C:
			s.refreshIfDue(ctx)
		}
	}
}

// Enabled reports whether the catalog is downloaded (on unless switched off).
func (s *Service) Enabled(ctx context.Context) (bool, error) {
	v, err := s.store.Setting(ctx, settingsKey, "")
	if err != nil || v == "" {
		return true, err
	}
	var c struct {
		Enabled bool `json:"enabled"`
	}
	if json.Unmarshal([]byte(v), &c) != nil {
		return true, nil
	}
	return c.Enabled, nil
}

// SetEnabled switches the download on or off; on starts one if none was made.
func (s *Service) SetEnabled(ctx context.Context, on bool) error {
	b, _ := json.Marshal(map[string]bool{"enabled": on})
	if err := s.store.SetSetting(ctx, settingsKey, string(b)); err != nil {
		return err
	}
	if on {
		if st, _ := s.State(ctx); st.UpdatedAt == 0 {
			s.RefreshAsync()
		}
	}
	return nil
}

// State returns what the last download found.
func (s *Service) State(ctx context.Context) (State, error) {
	var st State
	if v, err := s.store.Setting(ctx, stateKey, ""); err != nil {
		return st, err
	} else if v != "" {
		_ = json.Unmarshal([]byte(v), &st)
	}
	on, err := s.Enabled(ctx)
	st.Enabled = on
	s.mu.Lock()
	st.Running = s.running
	s.mu.Unlock()
	return st, err
}

func (s *Service) saveState(ctx context.Context, st State) {
	st.Enabled, st.Running = false, false
	b, _ := json.Marshal(st)
	if err := s.store.SetSetting(ctx, stateKey, string(b)); err != nil {
		s.cfg.Logger.Warn("save the CVE catalog state", "err", err)
	}
}

func (s *Service) refreshIfDue(ctx context.Context) {
	on, err := s.Enabled(ctx)
	if err != nil || !on {
		return
	}
	st, err := s.State(ctx)
	if err != nil {
		return
	}
	// A failed download is tried again after an hour, not every check.
	now := time.Now().UnixMilli()
	if now-st.UpdatedAt < s.cfg.Interval.Milliseconds() || (st.TriedAt > st.UpdatedAt && now-st.TriedAt < time.Hour.Milliseconds()) {
		return
	}
	s.runRefresh(ctx)
}

// RefreshAsync downloads the catalog now in the background; asked while one runs,
// another follows it.
func (s *Service) RefreshAsync() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		s.runRefresh(ctx)
	}()
}

func (s *Service) runRefresh(ctx context.Context) {
	s.mu.Lock()
	if s.running {
		s.again = true
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()
	for {
		s.Refresh(ctx)
		s.mu.Lock()
		if !s.again || ctx.Err() != nil {
			s.running, s.again = false, false
			s.mu.Unlock()
			return
		}
		s.again = false
		s.mu.Unlock()
	}
}

// Refresh downloads the catalog and EPSS scores and stores them. A failed catalog
// download keeps the stored one; failed scores keep the stored scores.
func (s *Service) Refresh(ctx context.Context) {
	st, _ := s.State(ctx)
	st.TriedAt = time.Now().UnixMilli()
	list, version, err := s.fetchKEV(ctx)
	if err != nil {
		st.Error = "Couldn't download CISA's catalog: " + err.Error()
		s.cfg.Logger.Warn("download the CVE catalog", "err", err)
		s.saveState(ctx, st)
		return
	}
	ids := make(map[string]int, len(list))
	for i, k := range list {
		ids[k.CVE] = i
	}
	date, err := s.fetchEPSS(ctx, func(id string, score, pct float64) {
		if i, ok := ids[id]; ok {
			list[i].EPSS, list[i].EPSSPct = &score, &pct
		}
	})
	st.EPSSError = ""
	if err != nil {
		st.EPSSError = "Couldn't download EPSS scores, so the last ones are kept: " + err.Error()
		s.cfg.Logger.Warn("download EPSS scores", "err", err)
		for i := range list { // half-read scores aren't used
			list[i].EPSS, list[i].EPSSPct = nil, nil
		}
	} else {
		st.EPSSDate = date
	}
	if err := s.store.ReplaceKEV(ctx, list); err != nil {
		st.Error = "Couldn't store CISA's catalog: " + err.Error()
		s.saveState(ctx, st)
		return
	}
	names := make(map[string]string, len(list))
	for _, k := range list {
		names[k.CVE] = k.Name
	}
	s.Matcher.SetCatalog(names)
	st.Error, st.UpdatedAt, st.CatalogVersion, st.Count = "", st.TriedAt, version, len(list)
	s.saveState(ctx, st)
}

func (s *Service) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SIEMLite")
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Service) fetchKEV(ctx context.Context) ([]storage.KEV, string, error) {
	resp, err := s.get(ctx, s.cfg.KEVURL)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("the server answered %s", resp.Status)
	}
	body := &io.LimitedReader{R: resp.Body, N: maxKEVBytes + 1}
	var doc struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CVE            string   `json:"cveID"`
			Vendor         string   `json:"vendorProject"`
			Product        string   `json:"product"`
			Name           string   `json:"vulnerabilityName"`
			DateAdded      string   `json:"dateAdded"`
			Description    string   `json:"shortDescription"`
			RequiredAction string   `json:"requiredAction"`
			DueDate        string   `json:"dueDate"`
			Ransomware     string   `json:"knownRansomwareCampaignUse"`
			CWEs           []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(body).Decode(&doc); err != nil {
		if body.N <= 0 {
			return nil, "", fmt.Errorf("the catalog is larger than %d MB", maxKEVBytes>>20)
		}
		return nil, "", fmt.Errorf("the catalog isn't valid JSON: %w", err)
	}
	var out []storage.KEV
	seen := map[string]bool{}
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVE))
		if !ID.MatchString(id) || seen[id] {
			continue
		}
		seen[id] = true
		cwes := []string{}
		for _, c := range v.CWEs {
			if c = strings.TrimSpace(c); c != "" && !strings.Contains(c, ",") {
				cwes = append(cwes, c)
			}
		}
		out = append(out, storage.KEV{CVE: id, Vendor: clip(v.Vendor, 200), Product: clip(v.Product, 200), Name: clip(v.Name, 300),
			Description: clip(v.Description, 4000), RequiredAction: clip(v.RequiredAction, 1000), DateAdded: clip(v.DateAdded, 20),
			DueDate: clip(v.DueDate, 20), Ransomware: strings.EqualFold(v.Ransomware, "Known"), CWEs: cwes})
	}
	// An empty catalog is a broken download, not CISA withdrawing everything.
	if len(out) == 0 {
		return nil, "", errors.New("the catalog lists no vulnerabilities")
	}
	return out, clip(doc.CatalogVersion, 40), nil
}

// fetchEPSS reads the daily EPSS file (gzip CSV: a "#model_version:...,score_date:..."
// comment, a "cve,epss,percentile" header, then one row per CVE) and returns its date.
func (s *Service) fetchEPSS(ctx context.Context, each func(id string, score, pct float64)) (string, error) {
	resp, err := s.get(ctx, s.cfg.EPSSURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the server answered %s", resp.Status)
	}
	zr, err := gzip.NewReader(&io.LimitedReader{R: resp.Body, N: maxEPSSBytes})
	if err != nil {
		return "", fmt.Errorf("the scores aren't gzip: %w", err)
	}
	defer zr.Close()
	sc := bufio.NewScanner(zr)
	date, rows := "", 0
	for n := 0; sc.Scan(); n++ {
		if n > maxEPSSLines {
			return "", errors.New("the scores file is far larger than expected")
		}
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			if _, after, ok := strings.Cut(line, "score_date:"); ok {
				date, _, _ = strings.Cut(after, "T")
				date = clip(strings.TrimSpace(date), 20)
			}
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 || f[0] == "cve" {
			continue
		}
		score, err1 := strconv.ParseFloat(f[1], 64)
		pct, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil || score < 0 || score > 1 || pct < 0 || pct > 1 {
			continue
		}
		rows++
		each(strings.ToUpper(f[0]), score, pct)
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if rows == 0 {
		return "", errors.New("the scores file has no scores")
	}
	return date, nil
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
