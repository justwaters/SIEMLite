package storage

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

// The blocked=true search term finds events whose src_ip or dst_ip is blocked on a block list now.
// The blocked addresses live in the main database and events in the day files, so the set is read
// first (ActiveBlocks) and handed to each day's query: single addresses as one JSON array parameter
// (json_each, so 50,000 of them are one bound value), and manual lists' ranges through a function,
// siemlite_in_nets(ip, key), since an address in text can't be matched to a range with SQL alone.
// key names a set of ranges registered here; the sets are few (they change only when a range is
// added or removed) and the newest are kept.

// Conditions on whether an event's address is blocked now (Values: the JSON array of addresses,
// then the key of the ranges, "" for none). See BlockedCond.
const (
	CondBlocked    = "\x00blocked"
	CondNotBlocked = "\x00not_blocked"
)

// netSet is a set of ranges.
type netSet struct {
	v4, v6 []netip.Prefix
}

func (s *netSet) contains(a netip.Addr) bool {
	a = a.Unmap()
	list := s.v6
	if a.Is4() {
		list = s.v4
	}
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

const maxNetSets = 16

var netSets = struct {
	sync.Mutex
	m     map[string]*netSet
	order []string
}{m: map[string]*netSet{}}

func init() {
	if err := sqlite.RegisterDeterministicScalarFunction("siemlite_in_nets", 2, inNetsFunc); err != nil {
		panic(err)
	}
}

func inNetsFunc(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	var ip, key string
	switch v := args[0].(type) {
	case string:
		ip = v
	case []byte:
		ip = string(v)
	default:
		return int64(0), nil
	}
	if k, ok := args[1].(string); ok {
		key = k
	}
	netSets.Lock()
	set := netSets.m[key]
	netSets.Unlock()
	if set == nil {
		return int64(0), nil
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || !set.contains(a) {
		return int64(0), nil
	}
	return int64(1), nil
}

// registerNets keeps a set of ranges for siemlite_in_nets and returns its key ("" for no ranges).
func registerNets(nets []string) string {
	var set netSet
	var kept []string
	for _, n := range nets {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() {
			set.v4 = append(set.v4, p)
		} else {
			set.v6 = append(set.v6, p)
		}
		kept = append(kept, p.String())
	}
	if len(kept) == 0 {
		return ""
	}
	slices.Sort(kept)
	sum := sha256.Sum256([]byte(strings.Join(kept, ",")))
	key := hex.EncodeToString(sum[:12])
	netSets.Lock()
	defer netSets.Unlock()
	if _, ok := netSets.m[key]; ok {
		return key
	}
	netSets.m[key] = &set
	netSets.order = append(netSets.order, key)
	if len(netSets.order) > maxNetSets {
		delete(netSets.m, netSets.order[0])
		netSets.order = netSets.order[1:]
	}
	return key
}

// BlockedCond is the condition for blocked=true (want) or blocked=false: events whose src_ip or
// dst_ip is (or neither is) blocked at nowMs on any block list.
func (r *Repository) BlockedCond(ctx context.Context, want bool, nowMs int64) (Cond, error) {
	ips, nets, err := r.ActiveBlocks(ctx, nowMs)
	if err != nil {
		return Cond{}, err
	}
	if ips == nil {
		ips = []string{}
	}
	b, err := json.Marshal(ips)
	if err != nil {
		return Cond{}, err
	}
	field := CondBlocked
	if !want {
		field = CondNotBlocked
	}
	return Cond{Field: field, Values: []string{string(b), registerNets(nets)}}, nil
}

// blockedSQL is the condition that an event's src_ip or dst_ip is in the set c describes.
func blockedSQL(c Cond) (string, []any) {
	if len(c.Values) < 2 {
		return "0", nil
	}
	ips, key := c.Values[0], c.Values[1]
	in := "IN (SELECT value FROM json_each(?))"
	cond := "COALESCE(e.src_ip " + in + ", 0) OR COALESCE(e.dst_ip " + in + ", 0)"
	args := []any{ips, ips}
	if key != "" {
		cond += " OR COALESCE(siemlite_in_nets(e.src_ip, ?), 0) OR COALESCE(siemlite_in_nets(e.dst_ip, ?), 0)"
		args = append(args, key, key)
	}
	return "(" + cond + ")", args
}
