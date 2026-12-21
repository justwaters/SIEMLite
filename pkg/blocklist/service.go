package blocklist

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"siemlite/pkg/audit"
	"siemlite/pkg/storage"
)

// Limits and defaults.
const (
	DefaultMaxEntries  = 50_000
	MaxMaxEntries      = 1_000_000
	DefaultMinSeverity = 4 // high
	MaxLists           = 50
	MaxAdd             = 1000 // values in one manual add
)

// Error is a request that can't be done, with the HTTP status that says why and a message for people.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func bad(msg string) error      { return &Error{http.StatusBadRequest, msg} }
func notFound(msg string) error { return &Error{http.StatusNotFound, msg} }
func conflict(msg string) error { return &Error{http.StatusConflict, msg} }

// Auditor records what happened; *audit.Logger satisfies it.
type Auditor interface {
	Record(ctx context.Context, e audit.Entry)
}

// Service keeps the block lists.
type Service struct {
	repo  *storage.Repository
	peers *Peers
	audit Auditor
	log   *slog.Logger
	now   func() time.Time
	// mu makes changes to entries one at a time: a strike reads an entry and then writes it.
	mu sync.Mutex
	// keptPeers is what was last saved of the admins and firewalls never blocked (see savePeers).
	keepMu    sync.Mutex
	keptPeers string
}

// New returns a service. peers and auditor may be nil.
func New(repo *storage.Repository, peers *Peers, auditor Auditor, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	if peers == nil {
		peers = NewPeers()
	}
	return &Service{repo: repo, peers: peers, audit: auditor, log: log, now: time.Now}
}

// SetClock replaces the clock (tests). The peers use it too.
func (s *Service) SetClock(now func() time.Time) {
	s.now = now
	s.peers.now = now
}

// Peers are SIEMLite's own clients, never blocked.
func (s *Service) Peers() *Peers { return s.peers }

func (s *Service) record(ctx context.Context, e audit.Entry) {
	if s.audit == nil {
		return
	}
	if e.Actor == "" {
		e.Actor = "SIEMLite"
	}
	s.audit.Record(ctx, e)
}

// --- Feed tokens ---

const tokenPrefix = "bl_"

var tokenRe = regexp.MustCompile(`^bl_[A-Za-z0-9_-]{43}$`)

// NewToken returns a new random feed token (32 random bytes) and the hash that is stored.
func NewToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate token: %w", err)
	}
	token = tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token), nil
}

// HashToken is the stored form of a token: its hex SHA-256 (the token has 256 random bits, so a
// fast unsalted hash is enough).
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// FeedPath is the URL path a firewall polls for a token.
func FeedPath(token string) string { return "/api/v1/blocklist/" + token + ".txt" }

// --- Lists ---

// ListSpec is what an admin sets on a list. Nil fields are left as they are (or default, on create).
type ListSpec struct {
	Name        *string
	Kind        string // on create
	MinSeverity *int
	Ladder      *Ladder
	MaxEntries  *int
}

func (sp ListSpec) apply(l *storage.BlockList) error {
	if sp.Name != nil {
		name := strings.TrimSpace(*sp.Name)
		if name == "" || len([]rune(name)) > 60 || strings.IndexFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return bad("Give the list a name of up to 60 characters.")
		}
		l.Name = name
	}
	if l.Kind == storage.BlockManual && (sp.MinSeverity != nil || sp.Ladder != nil) {
		return bad("A manual list has no minimum severity or ladder: its entries stay until they are removed.")
	}
	if sp.MinSeverity != nil {
		if *sp.MinSeverity < 1 || *sp.MinSeverity > 6 {
			return bad("The minimum severity must be 1 (info) to 6 (fatal).")
		}
		l.MinSeverity = *sp.MinSeverity
	}
	if sp.Ladder != nil {
		if err := sp.Ladder.Validate(); err != nil {
			return bad("Ladder: " + err.Error() + ".")
		}
		l.Ladder = sp.Ladder.Seconds()
	}
	if sp.MaxEntries != nil {
		if *sp.MaxEntries < 1 || *sp.MaxEntries > MaxMaxEntries {
			return bad(fmt.Sprintf("The list can hold 1 to %d addresses.", MaxMaxEntries))
		}
		l.MaxEntries = *sp.MaxEntries
	}
	return nil
}

// CreateList makes a list and returns its id and feed token (the only time the token is known).
func (s *Service) CreateList(ctx context.Context, sp ListSpec) (*storage.BlockList, string, error) {
	if sp.Kind != storage.BlockDynamic && sp.Kind != storage.BlockManual {
		return nil, "", bad("The kind must be dynamic or manual.")
	}
	if sp.Name == nil {
		return nil, "", bad("Give the list a name of up to 60 characters.")
	}
	l := storage.BlockList{Kind: sp.Kind, MinSeverity: DefaultMinSeverity, Ladder: DefaultLadder.Seconds(), MaxEntries: DefaultMaxEntries}
	if err := sp.apply(&l); err != nil {
		return nil, "", err
	}
	lists, err := s.repo.BlockLists(ctx, s.now().UnixMilli())
	if err != nil {
		return nil, "", err
	}
	if len(lists) >= MaxLists {
		return nil, "", bad(fmt.Sprintf("There are already %d block lists; delete one first.", MaxLists))
	}
	token, hash, err := NewToken()
	if err != nil {
		return nil, "", err
	}
	id, err := s.repo.CreateBlockList(ctx, l, hash, s.now().UnixMilli())
	if errors.Is(err, storage.ErrBlockNameTaken) {
		return nil, "", conflict(err.Error())
	} else if err != nil {
		return nil, "", err
	}
	out, err := s.repo.GetBlockList(ctx, id, s.now().UnixMilli())
	return out, token, err
}

// GetList returns a list, or a not-found Error.
func (s *Service) GetList(ctx context.Context, id int64) (*storage.BlockList, error) {
	l, err := s.repo.GetBlockList(ctx, id, s.now().UnixMilli())
	if errors.Is(err, storage.ErrBlockListNotFound) {
		return nil, notFound(err.Error())
	}
	return l, err
}

// Lists returns every list with its counts.
func (s *Service) Lists(ctx context.Context) ([]storage.BlockList, error) {
	return s.repo.BlockLists(ctx, s.now().UnixMilli())
}

// UpdateList changes a list's name, and a dynamic list's minimum severity, ladder and cap. It
// returns the list as it was and as it is now.
func (s *Service) UpdateList(ctx context.Context, id int64, sp ListSpec) (before, after *storage.BlockList, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before, err = s.GetList(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	l := *before
	if err := sp.apply(&l); err != nil {
		return nil, nil, err
	}
	if err := s.repo.UpdateBlockList(ctx, l, s.now().UnixMilli()); errors.Is(err, storage.ErrBlockNameTaken) {
		return nil, nil, conflict(err.Error())
	} else if errors.Is(err, storage.ErrBlockListNotFound) {
		return nil, nil, notFound(err.Error())
	} else if err != nil {
		return nil, nil, err
	}
	after, err = s.GetList(ctx, id)
	return before, after, err
}

// DeleteList deletes a list and its entries, and returns its name.
func (s *Service) DeleteList(ctx context.Context, id int64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, err := s.repo.DeleteBlockList(ctx, id)
	if errors.Is(err, storage.ErrBlockListNotFound) {
		return "", notFound(err.Error())
	}
	return name, err
}

// RegenerateToken gives a list a new feed token and returns it: the old URL stops working at once.
func (s *Service) RegenerateToken(ctx context.Context, id int64) (*storage.BlockList, string, error) {
	l, err := s.GetList(ctx, id)
	if err != nil {
		return nil, "", err
	}
	token, hash, err := NewToken()
	if err != nil {
		return nil, "", err
	}
	if err := s.repo.SetBlockToken(ctx, id, hash, s.now().UnixMilli()); errors.Is(err, storage.ErrBlockListNotFound) {
		return nil, "", notFound(err.Error())
	} else if err != nil {
		return nil, "", err
	}
	return l, token, nil
}

// --- The feed ---

// Feed writes a list's blocked values, one per line, for the firewall holding token, and records the
// fetch. It returns storage.ErrBlockListNotFound for a token that names no list (or isn't one).
func (s *Service) Feed(ctx context.Context, token, fromIP string, w io.Writer) error {
	if !tokenRe.MatchString(token) {
		return storage.ErrBlockListNotFound
	}
	hash := HashToken(token)
	l, stored, err := s.repo.BlockListByToken(ctx, hash)
	if err != nil {
		return err
	}
	// The row was found by its hash; comparing again in constant time costs nothing and keeps the
	// check from depending on how the index compared.
	if subtle.ConstantTimeCompare([]byte(stored), []byte(hash)) != 1 {
		return storage.ErrBlockListNotFound
	}
	now := s.now()
	if err := s.repo.RecordBlockFetch(ctx, l.ID, now.UnixMilli(), fromIP); err != nil {
		s.log.Warn("recording a block list fetch failed", "list", l.Name, "err", err)
	}
	if a, ok := ParseAddr(fromIP); ok {
		s.peers.NoteFeed(a) // the firewall itself is never blocked
	}
	bw := bufio.NewWriterSize(w, 32<<10)
	err = s.repo.BlockFeed(ctx, l, now.UnixMilli(), func(v string) error {
		if _, err := bw.WriteString(v); err != nil {
			return err
		}
		return bw.WriteByte('\n')
	})
	if err != nil {
		return err
	}
	return bw.Flush()
}

// --- What is never blocked ---

// ParseAddr reads one address, normalised (IPv4-mapped IPv6 becomes IPv4, no zone).
func ParseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// ParseValues reads addresses and ranges from text, separated by newlines, spaces, commas or
// semicolons, with # starting a comment. Ranges come back with their host bits cleared (a
// single-address range as the address); what couldn't be read comes back in bad.
func ParseValues(text string) (values, badOnes []string) {
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' }) {
			v, ok := normalizeValue(tok)
			if !ok {
				badOnes = append(badOnes, tok)
				continue
			}
			if !seen[v] {
				seen[v] = true
				values = append(values, v)
			}
		}
	}
	return values, badOnes
}

func normalizeValue(tok string) (string, bool) {
	if p, err := netip.ParsePrefix(tok); err == nil {
		bits := p.Bits()
		if p.Addr().Is4In6() {
			if bits < 96 {
				return "", false
			}
			bits -= 96
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), bits).Masked()
		if p.Bits() == p.Addr().BitLen() {
			return p.Addr().String(), true
		}
		return p.String(), true
	}
	if a, ok := ParseAddr(tok); ok {
		return a.String(), true
	}
	return "", false
}

// prefixOf reads a stored value (an address or a range) as a range.
func prefixOf(v string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked(), true
	}
	if a, ok := ParseAddr(v); ok {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// Refusal is why an address or range may not be blocked; empty when it may.
func (s *Service) refusal(ctx context.Context, p netip.Prefix) (string, error) {
	single := p.Bits() == p.Addr().BitLen()
	if single && Reserved(p.Addr()) || !single && ReservedOverlap(p) {
		return "a private or reserved address", nil
	}
	lists, err := s.repo.FriendlyLists(ctx)
	if err != nil {
		return "", err
	}
	for _, l := range lists {
		for _, e := range l.Entries {
			if f, ok := prefixOf(e.Value); ok && f.Overlaps(p) {
				return "a friendly address (on " + l.Name + ")", nil
			}
		}
	}
	if single && s.peers.Source(p.Addr()) || !single && s.peers.SourceIn(p) {
		return "a log source sending to SIEMLite", nil
	}
	if single && s.peers.Admin(p.Addr()) || !single && s.peers.AdminIn(p) {
		return "a signed-in admin's address", nil
	}
	if single && s.peers.Feed(p.Addr()) || !single && s.peers.FeedIn(p) {
		return "a firewall that fetches a block list", nil
	}
	return "", nil
}

// peersKey is the setting that keeps the admins and firewalls never blocked across restarts.
const peersKey = "blocklist.peers"

// maxKeptPeers bounds how many addresses of each kind are kept (the latest).
const maxKeptPeers = 1000

type keptPeers struct {
	Admins map[string]int64 `json:"admins"` // address: last seen, Unix seconds
	Feeds  map[string]int64 `json:"feeds"`
}

// Restore reads back the admins and firewalls that are never blocked, as savePeers kept them, and
// the last fetch of each list (which is all that is known of fetches from before they were kept).
// main calls it at start, before any alert can strike.
func (s *Service) Restore(ctx context.Context) error {
	v, err := s.repo.Setting(ctx, peersKey, "")
	if err != nil {
		return err
	}
	if v != "" {
		var k keptPeers
		if err := json.Unmarshal([]byte(v), &k); err != nil {
			s.log.Warn("block lists: the kept admin and firewall addresses can't be read; they count again from their next request", "err", err)
		}
		for kind, m := range map[*tracker]map[string]int64{&s.peers.admins: k.Admins, &s.peers.feeds: k.Feeds} {
			for ip, sec := range m {
				if a, ok := ParseAddr(ip); ok {
					kind.note(a, time.Unix(sec, 0), 0)
				}
			}
		}
	}
	lists, err := s.repo.BlockLists(ctx, s.now().UnixMilli())
	if err != nil {
		return err
	}
	for _, l := range lists {
		if a, ok := ParseAddr(l.LastFetchIP); ok && l.LastFetchAt > 0 {
			s.peers.feeds.note(a, time.UnixMilli(l.LastFetchAt), 0)
		}
	}
	return nil
}

// savePeers keeps the admins and firewalls that are never blocked in the database, when they have
// changed: a new address, or one seen again ten minutes or more after it was last kept. Sweep
// calls it every minute.
func (s *Service) savePeers(ctx context.Context) error {
	now := s.now()
	round := func(m map[string]int64) map[string]int64 {
		for k, sec := range m {
			m[k] = sec + 599 - (sec+599)%600 // up to the next ten minutes: kept a little longer, never shorter
		}
		return m
	}
	b, err := json.Marshal(keptPeers{
		Admins: round(s.peers.admins.recent(now, AdminWindow, maxKeptPeers)),
		Feeds:  round(s.peers.feeds.recent(now, FeedWindow, maxKeptPeers)),
	})
	if err != nil {
		return err
	}
	s.keepMu.Lock()
	defer s.keepMu.Unlock()
	if string(b) == s.keptPeers {
		return nil
	}
	if err := s.repo.SetSetting(ctx, peersKey, string(b)); err != nil {
		return err
	}
	s.keptPeers = string(b)
	return nil
}

// Refusal says why an address may never be blocked (a friendly address, a private or reserved one,
// a log source, a signed-in admin, a firewall fetching a list), or "" when it may.
func (s *Service) Refusal(ctx context.Context, a netip.Addr) (string, error) {
	a = a.Unmap()
	return s.refusal(ctx, netip.PrefixFrom(a, a.BitLen()))
}

// --- Strikes ---

// Strike is one strike: from an alert (AlertID, RuleName, Severity) or by hand (By, Note).
type Strike struct {
	AlertID  int64
	RuleName string
	Severity int // the alert's; 0 by hand (no minimum applies)
	By       string
	Note     string
}

// Result is what a strike did.
type Result struct {
	List    string
	IP      string
	Blocked bool      // a new block (or a longer one)
	Level   int       // the level now
	Until   time.Time // when the block ends
	Reason  string    // why it wasn't blocked
}

// When is how times are written in the sentences people read.
func When(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// Sentence says what happened, for the alert and the audit log.
func (r Result) Sentence() string {
	if r.Blocked {
		return fmt.Sprintf("Blocked %s on %s: level %d, until %s", r.IP, r.List, r.Level, When(r.Until))
	}
	if r.List == "" {
		return "Not blocked: " + r.Reason
	}
	return fmt.Sprintf("Not blocked on %s: %s", r.List, r.Reason)
}

var severityNames = []string{"unknown", "info", "low", "medium", "high", "critical", "fatal"}

// SeverityName is the word for a severity (1-6).
func SeverityName(n int) string {
	if n < 0 || n >= len(severityNames) {
		return strconv.Itoa(n)
	}
	return severityNames[n]
}

// Strike strikes an address on a dynamic list. A strike that can't block (the address is never
// blocked, is blocked already, the list is full, the alert is below the list's minimum severity)
// comes back with Blocked false and the reason; err is for lists that don't exist and failures.
func (s *Service) Strike(ctx context.Context, listID int64, ip netip.Addr, st Strike) (Result, error) {
	ip = ip.Unmap().WithZone("")
	res := Result{IP: ip.String()}
	l, err := s.GetList(ctx, listID)
	if err != nil {
		return res, err
	}
	res.List = l.Name
	if l.Kind != storage.BlockDynamic {
		return res, bad(l.Name + " is a manual list: add addresses to it instead.")
	}
	if st.Severity > 0 && st.Severity < l.MinSeverity {
		res.Reason = fmt.Sprintf("the alert's severity (%s) is below the list's minimum (%s)", SeverityName(st.Severity), SeverityName(l.MinSeverity))
		return res, nil
	}
	if why, err := s.Refusal(ctx, ip); err != nil {
		return res, err
	} else if why != "" {
		res.Reason = why
		return res, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ladder := LadderFromSeconds(l.Ladder)
	now := s.now()
	cur, err := s.repo.GetBlockEntry(ctx, l.ID, ip.String())
	if err != nil {
		return res, err
	}
	var state State
	if cur != nil {
		state = State{Level: cur.Level, Until: time.UnixMilli(cur.BlockedUntil)}
	}
	next, ignored := state.Strike(ladder, now)
	if ignored {
		res.Level, res.Until = state.Level, state.Until
		res.Reason = "already blocked until " + When(state.Until)
		return res, nil
	}
	n, err := s.repo.CountActiveBlocks(ctx, l.ID, now.UnixMilli())
	if err != nil {
		return res, err
	}
	if n >= l.MaxEntries {
		res.Reason = fmt.Sprintf("the list is full (%d blocked)", n)
		return res, nil
	}
	err = s.repo.SaveBlockStrike(ctx, l.ID, ip.String(), next.Level, next.Until.UnixMilli(), storage.BlockStrike{
		At: now.UnixMilli(), AlertID: st.AlertID, RuleName: st.RuleName, Level: next.Level, By: st.By, Note: st.Note}, now.UnixMilli())
	if err != nil {
		return res, err
	}
	res.Blocked, res.Level, res.Until = true, next.Level, next.Until
	return res, nil
}

// StrikeAlert strikes the address of an alert that just opened on its rule's block list, keeps
// what that did with the alert, records it in the audit log, and returns it. It is the alert
// engine's Blocker.
func (s *Service) StrikeAlert(ctx context.Context, ru storage.Rule, group string) string {
	if ru.BlockListID == nil {
		return ""
	}
	alertID, err := s.repo.OpenAlertID(ctx, ru.ID, group)
	if err != nil {
		s.log.Warn("block list: finding the alert failed", "rule", ru.Name, "err", err)
	}
	var out string
	ip, ok := ParseAddr(group)
	var res Result
	switch {
	case !ok:
		out = "Not blocked: " + group + " is not an IP address"
	default:
		res, err = s.Strike(ctx, *ru.BlockListID, ip, Strike{AlertID: alertID, RuleName: ru.Name, Severity: ru.Severity})
		var e *Error
		switch {
		case errors.As(err, &e) && e.Status == http.StatusNotFound:
			out = "Not blocked: the rule's block list no longer exists"
		case errors.As(err, &e):
			out = "Not blocked: " + e.Msg
		case err != nil:
			s.log.Warn("block list: strike failed", "rule", ru.Name, "ip", group, "err", err)
			out = "Not blocked: the block list couldn't be updated (see the server log)"
		default:
			out = res.Sentence()
		}
	}
	if alertID != 0 {
		if err := s.repo.SetAlertBlockOutcome(ctx, alertID, out); err != nil {
			s.log.Warn("block list: keeping the outcome with the alert failed", "alert", alertID, "err", err)
		}
	}
	if res.Blocked {
		s.record(ctx, audit.Entry{Action: "blocklist.strike", Severity: 3,
			Message: fmt.Sprintf("The alert rule %s struck %s on the block list %s: level %d, blocked until %s", ru.Name, res.IP, res.List, res.Level, When(res.Until)),
			Fields:  map[string]string{"target": res.IP, "list": res.List, "level": strconv.Itoa(res.Level), "rule": ru.Name, "alert_id": strconv.FormatInt(alertID, 10)}})
	} else if res.List != "" && strings.HasPrefix(res.Reason, "the list is full") {
		s.record(ctx, audit.Entry{Action: "blocklist.full", Severity: 4,
			Message: fmt.Sprintf("The block list %s is full: the alert rule %s couldn't block %s", res.List, ru.Name, res.IP),
			Fields:  map[string]string{"target": res.IP, "list": res.List, "rule": ru.Name}})
	}
	return out
}

// --- By hand ---

func (s *Service) dynamicEntry(ctx context.Context, listID int64, ip string) (*storage.BlockList, *storage.BlockEntry, error) {
	l, err := s.GetList(ctx, listID)
	if err != nil {
		return nil, nil, err
	}
	a, ok := ParseAddr(ip)
	if !ok {
		return l, nil, bad("That isn't an IP address.")
	}
	e, err := s.repo.GetBlockEntry(ctx, listID, a.String())
	if err != nil {
		return l, nil, err
	}
	if e == nil {
		return l, nil, notFound(a.String() + " isn't on " + l.Name + ".")
	}
	return l, e, nil
}

// Unblock ends an address's block now. Its level stays, so the next strike still escalates; the
// level decays from now.
func (s *Service) Unblock(ctx context.Context, listID int64, ip string) (*storage.BlockList, *storage.BlockEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, e, err := s.dynamicEntry(ctx, listID, ip)
	if err != nil {
		return l, nil, err
	}
	if l.Kind != storage.BlockDynamic {
		return l, nil, bad(l.Name + " is a manual list: remove the address instead.")
	}
	ok, err := s.repo.EndBlockNow(ctx, l.ID, e.Value, s.now().UnixMilli())
	if err != nil {
		return l, nil, err
	}
	if !ok {
		return l, nil, conflict(e.Value + " isn't blocked now.")
	}
	return l, e, nil
}

// Forget deletes an address from a dynamic list: its level is gone.
func (s *Service) Forget(ctx context.Context, listID int64, ip string) (*storage.BlockList, *storage.BlockEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, e, err := s.dynamicEntry(ctx, listID, ip)
	if err != nil {
		return l, nil, err
	}
	if l.Kind != storage.BlockDynamic {
		return l, nil, bad(l.Name + " is a manual list: remove the address instead.")
	}
	if _, err := s.repo.DeleteBlockEntry(ctx, l.ID, e.Value); err != nil {
		return l, nil, err
	}
	return l, e, nil
}

// checkManual checks values for a manual list: none may be (or, for a range, hold) an address that
// is never blocked, and the list must have room.
func (s *Service) checkManual(ctx context.Context, l *storage.BlockList, values []string) error {
	if l.Kind != storage.BlockManual {
		return bad(l.Name + " is a dynamic list: strike addresses on it instead.")
	}
	for _, v := range values {
		p, ok := prefixOf(v)
		if !ok {
			return bad(v + " isn't an IP address or range.")
		}
		why, err := s.refusal(ctx, p)
		if err != nil {
			return err
		}
		if why != "" {
			if p.Bits() != p.Addr().BitLen() {
				why = "it holds " + why
			}
			return bad(fmt.Sprintf("%s can't be blocked: %s. Nothing was added.", v, why))
		}
	}
	if l.Total+len(values) > l.MaxEntries {
		return bad(fmt.Sprintf("%s holds up to %d entries.", l.Name, l.MaxEntries))
	}
	return nil
}

// AddManual adds addresses and ranges (already parsed) to a manual list. Nothing is added if any
// may not be blocked. It returns how many were new.
func (s *Service) AddManual(ctx context.Context, listID int64, values []string, note, by string) (*storage.BlockList, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.GetList(ctx, listID)
	if err != nil {
		return nil, 0, err
	}
	if err := s.checkManual(ctx, l, values); err != nil {
		return l, 0, err
	}
	n, err := s.repo.AddManualBlocks(ctx, l.ID, values, note, by, s.now().UnixMilli())
	return l, n, err
}

// Remove takes a value off a manual list.
func (s *Service) Remove(ctx context.Context, listID int64, value string) (*storage.BlockList, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.GetList(ctx, listID)
	if err != nil {
		return nil, "", err
	}
	if l.Kind != storage.BlockManual {
		return l, "", bad(l.Name + " is a dynamic list: unblock or forget the address instead.")
	}
	v, ok := normalizeValue(strings.TrimSpace(value))
	if !ok {
		return l, "", bad("That isn't an IP address or range.")
	}
	found, err := s.repo.DeleteBlockEntry(ctx, l.ID, v)
	if err != nil {
		return l, "", err
	}
	if !found {
		return l, "", notFound(v + " isn't on " + l.Name + ".")
	}
	return l, v, nil
}

// Pin moves an address from a dynamic list to a manual list, where it stays until removed.
func (s *Service) Pin(ctx context.Context, fromID int64, ip string, toID int64, by string) (from, to *storage.BlockList, value string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	from, e, err := s.dynamicEntry(ctx, fromID, ip)
	if err != nil {
		return from, nil, "", err
	}
	if from.Kind != storage.BlockDynamic {
		return from, nil, "", bad(from.Name + " is a manual list already.")
	}
	to, err = s.GetList(ctx, toID)
	if err != nil {
		return from, nil, "", err
	}
	if err := s.checkManual(ctx, to, []string{e.Value}); err != nil {
		return from, to, "", err
	}
	note := "Pinned from " + from.Name
	if e.Note != "" {
		note += ": " + e.Note
	}
	if _, err := s.repo.AddManualBlocks(ctx, to.ID, []string{e.Value}, note, by, s.now().UnixMilli()); err != nil {
		return from, to, "", err
	}
	if _, err := s.repo.DeleteBlockEntry(ctx, from.ID, e.Value); err != nil {
		return from, to, "", err
	}
	return from, to, e.Value, nil
}

// --- Reading ---

// EntryView is an entry with what follows from it now.
type EntryView struct {
	storage.BlockEntry
	Active   bool  `json:"active"`              // blocked now
	ResetsAt int64 `json:"resets_at,omitempty"` // dynamic, not blocked: when its level is forgotten without another strike
}

func view(l *storage.BlockList, e storage.BlockEntry, now time.Time) EntryView {
	v := EntryView{BlockEntry: e}
	if l.Kind == storage.BlockManual {
		v.Active = true
		return v
	}
	st := State{Level: e.Level, Until: time.UnixMilli(e.BlockedUntil)}
	ladder := LadderFromSeconds(l.Ladder)
	v.Active = st.Active(now)
	v.ResetsAt = st.Until.Add(ladder.Grace(st.Level)).UnixMilli()
	return v
}

// Entries returns a page of a list's entries.
func (s *Service) Entries(ctx context.Context, listID int64, f storage.BlockEntryFilter) (*storage.BlockList, []EntryView, int, error) {
	l, err := s.GetList(ctx, listID)
	if err != nil {
		return nil, nil, 0, err
	}
	now := s.now()
	list, total, err := s.repo.ListBlockEntries(ctx, listID, f, now.UnixMilli())
	if err != nil {
		return nil, nil, 0, err
	}
	out := make([]EntryView, 0, len(list))
	for _, e := range list {
		out = append(out, view(l, e, now))
	}
	return l, out, total, nil
}

// IPStatus is where an address stands on one list.
type IPStatus struct {
	EntryView
	ListName string `json:"list_name"`
	Kind     string `json:"kind"`
}

// Status says where an address stands on every list that has it (a manual list's range included).
// Dynamic entries whose level has decayed are left out.
func (s *Service) Status(ctx context.Context, ip netip.Addr) ([]IPStatus, error) {
	ip = ip.Unmap().WithZone("")
	lists, err := s.repo.BlockLists(ctx, s.now().UnixMilli())
	if err != nil {
		return nil, err
	}
	byID := map[int64]*storage.BlockList{}
	for i := range lists {
		byID[lists[i].ID] = &lists[i]
	}
	exact, ranges, err := s.repo.BlockEntriesFor(ctx, ip.String())
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := []IPStatus{}
	add := func(e storage.BlockEntry) {
		l := byID[e.ListID]
		if l == nil {
			return
		}
		v := view(l, e, now)
		if l.Kind == storage.BlockDynamic && (State{Level: e.Level, Until: time.UnixMilli(e.BlockedUntil)}).Decayed(LadderFromSeconds(l.Ladder), now) {
			return
		}
		out = append(out, IPStatus{EntryView: v, ListName: l.Name, Kind: l.Kind})
	}
	for _, e := range exact {
		add(e)
	}
	for _, e := range ranges {
		if p, ok := prefixOf(e.Value); ok && p.Contains(ip) {
			add(e)
		}
	}
	return out, nil
}

// --- The sweep ---

// Sweep reports dynamic blocks that have ended (in the audit log) and forgets entries whose level
// has decayed. Run calls it every minute.
func (s *Service) Sweep(ctx context.Context) error {
	if err := s.savePeers(ctx); err != nil {
		s.log.Warn("block lists: keeping the admin and firewall addresses that are never blocked failed", "err", err)
	}
	now := s.now()
	for {
		ended, err := s.repo.NoteEndedBlocks(ctx, now.UnixMilli(), 500)
		if err != nil {
			return err
		}
		if len(ended) > 20 { // a burst: one event per list rather than hundreds
			byList := map[string][]string{}
			var names []string
			for _, b := range ended {
				if _, ok := byList[b.ListName]; !ok {
					names = append(names, b.ListName)
				}
				byList[b.ListName] = append(byList[b.ListName], b.Value)
			}
			for _, name := range names {
				vals := byList[name]
				sample := strings.Join(vals[:min(len(vals), 10)], ", ")
				if len(vals) > 10 {
					sample += ", …"
				}
				s.record(ctx, audit.Entry{Action: "blocklist.expire", Severity: 2,
					Message: fmt.Sprintf("%d blocks on %s ended: %s", len(vals), name, sample),
					Fields:  map[string]string{"list": name, "count": strconv.Itoa(len(vals))}})
			}
		} else {
			for _, b := range ended {
				s.record(ctx, audit.Entry{Action: "blocklist.expire", Severity: 2,
					Message: fmt.Sprintf("The block on %s for %s ended (level %d)", b.ListName, b.Value, b.Level),
					Fields:  map[string]string{"target": b.Value, "list": b.ListName, "level": strconv.Itoa(b.Level)}})
			}
		}
		if len(ended) < 500 {
			break
		}
	}
	lists, err := s.repo.BlockLists(ctx, now.UnixMilli())
	if err != nil {
		return err
	}
	for _, l := range lists {
		if l.Kind != storage.BlockDynamic {
			continue
		}
		ladder := LadderFromSeconds(l.Ladder)
		var forgot int64
		for level := 1; level <= MaxLevel; level++ {
			n, err := s.repo.DeleteDecayedBlocks(ctx, l.ID, level, ladder.Grace(level).Milliseconds(), now.UnixMilli())
			if err != nil {
				return err
			}
			forgot += n
		}
		if forgot > 0 {
			s.record(ctx, audit.Entry{Action: "blocklist.decay", Severity: 1,
				Message: fmt.Sprintf("%d %s on %s went long enough without a strike to be forgotten (their level reset)", forgot, plural(int(forgot), "address", "addresses"), l.Name),
				Fields:  map[string]string{"list": l.Name, "count": strconv.FormatInt(forgot, 10)}})
		}
	}
	return nil
}

// Run sweeps every minute until ctx is done.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("block list sweep failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
