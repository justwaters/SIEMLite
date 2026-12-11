package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"siemlite/pkg/storage"
)

// LookupError is a lookup that failed for a reason to show as it is.
type LookupError struct {
	Status int
	Msg    string
}

func (e *LookupError) Error() string { return e.Msg }

type link struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

// NVDDetails is what is kept from NVD's record of a CVE.
type NVDDetails struct {
	URL          string   `json:"url"`
	Status       string   `json:"status,omitempty"`
	Published    string   `json:"published,omitempty"`
	LastModified string   `json:"last_modified,omitempty"`
	Description  string   `json:"description,omitempty"`
	CVSS         []score  `json:"cvss"`
	CWEs         []string `json:"cwes"`
	References   []link   `json:"references"`
	MoreRefs     int      `json:"more_references,omitempty"`
}

type score struct {
	Version  string  `json:"version"`
	Score    float64 `json:"score"`
	Severity string  `json:"severity,omitempty"`
	Vector   string  `json:"vector,omitempty"`
	Source   string  `json:"source,omitempty"`
}

// OSVDetails is what is kept from OSV's record of a CVE.
type OSVDetails struct {
	URL        string     `json:"url"`
	Summary    string     `json:"summary,omitempty"`
	Details    string     `json:"details,omitempty"`
	Published  string     `json:"published,omitempty"`
	Modified   string     `json:"modified,omitempty"`
	Aliases    []string   `json:"aliases"`
	Severity   []osvScore `json:"severity"`
	Affected   []affected `json:"affected"`
	References []link     `json:"references"`
	MoreRefs   int        `json:"more_references,omitempty"`
}

type osvScore struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type affected struct {
	Ecosystem string   `json:"ecosystem,omitempty"`
	Name      string   `json:"name,omitempty"`
	Fixed     []string `json:"fixed"`
}

const maxRefs = 25

// Lookup fetches a CVE's details from "nvd" or "osv", keeps them, and returns them.
func (s *Service) Lookup(ctx context.Context, id, source string) (storage.CVELookup, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !ID.MatchString(id) {
		return storage.CVELookup{}, &LookupError{http.StatusBadRequest, "That isn't a CVE id."}
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	var v any
	var err error
	switch source {
	case "nvd":
		v, err = s.lookupNVD(ctx, id)
	case "osv":
		v, err = s.lookupOSV(ctx, id)
	default:
		return storage.CVELookup{}, &LookupError{http.StatusBadRequest, "Choose nvd or osv."}
	}
	if err != nil {
		return storage.CVELookup{}, err
	}
	body, err := json.Marshal(v)
	if err != nil {
		return storage.CVELookup{}, err
	}
	at := time.Now().UnixMilli()
	if err := s.store.SaveCVELookup(ctx, id, source, body, at); err != nil {
		return storage.CVELookup{}, err
	}
	return storage.CVELookup{Body: body, FetchedAt: at}, nil
}

func (s *Service) fetchJSON(ctx context.Context, name, u string, out any) (int, error) {
	resp, err := s.get(ctx, u)
	if err != nil {
		return 0, &LookupError{http.StatusBadGateway, fmt.Sprintf("Couldn't reach %s: %v", name, err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	body := &io.LimitedReader{R: resp.Body, N: maxLookupBody + 1}
	if err := json.NewDecoder(body).Decode(out); err != nil {
		return 0, &LookupError{http.StatusBadGateway, fmt.Sprintf("%s sent an answer SIEMLite couldn't read.", name)}
	}
	return http.StatusOK, nil
}

func (s *Service) lookupNVD(ctx context.Context, id string) (*NVDDetails, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				Status       string `json:"vulnStatus"`
				Published    string `json:"published"`
				LastModified string `json:"lastModified"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics map[string][]struct {
					Source   string `json:"source"`
					Type     string `json:"type"`
					CVSSData struct {
						Version      string  `json:"version"`
						Vector       string  `json:"vectorString"`
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
					BaseSeverity string `json:"baseSeverity"` // CVSS v2 keeps it here
				} `json:"metrics"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
				References []link `json:"references"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	code, err := s.fetchJSON(ctx, "NVD", s.cfg.NVDURL+url.QueryEscape(id), &doc)
	if err != nil {
		return nil, err
	}
	switch {
	case code == http.StatusForbidden || code == http.StatusTooManyRequests:
		return nil, &LookupError{http.StatusTooManyRequests, "NVD is limiting requests (about 5 every 30 seconds without an API key). Try again in a minute."}
	case code == http.StatusNotFound:
		return nil, &LookupError{http.StatusNotFound, "NVD has no record of " + id + "."}
	case code != http.StatusOK:
		return nil, &LookupError{http.StatusBadGateway, fmt.Sprintf("NVD answered %d %s.", code, http.StatusText(code))}
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, &LookupError{http.StatusNotFound, "NVD has no record of " + id + "."}
	}
	c := doc.Vulnerabilities[0].CVE
	d := &NVDDetails{URL: "https://nvd.nist.gov/vuln/detail/" + id, Status: c.Status, Published: c.Published,
		LastModified: c.LastModified, CVSS: []score{}, CWEs: []string{}, References: []link{}}
	for _, desc := range c.Descriptions {
		if desc.Lang == "en" {
			d.Description = clip(desc.Value, 4000)
			break
		}
	}
	// Newest CVSS version first, the primary (NVD's own) score before others.
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		ms := c.Metrics[key]
		for pass := 0; pass < 2; pass++ {
			for _, m := range ms {
				if (m.Type == "Primary") != (pass == 0) {
					continue
				}
				sev := m.CVSSData.BaseSeverity
				if sev == "" {
					sev = m.BaseSeverity
				}
				d.CVSS = append(d.CVSS, score{Version: m.CVSSData.Version, Score: m.CVSSData.BaseScore, Severity: sev,
					Vector: clip(m.CVSSData.Vector, 200), Source: clip(m.Source, 100)})
			}
		}
	}
	if len(d.CVSS) > 6 {
		d.CVSS = d.CVSS[:6]
	}
	seen := map[string]bool{}
	for _, w := range c.Weaknesses {
		for _, v := range w.Description {
			if strings.HasPrefix(v.Value, "CWE-") && !seen[v.Value] {
				seen[v.Value] = true
				d.CWEs = append(d.CWEs, v.Value)
			}
		}
	}
	d.References, d.MoreRefs = refs(c.References)
	return d, nil
}

func (s *Service) lookupOSV(ctx context.Context, id string) (*OSVDetails, error) {
	var doc struct {
		Summary   string     `json:"summary"`
		Details   string     `json:"details"`
		Published string     `json:"published"`
		Modified  string     `json:"modified"`
		Aliases   []string   `json:"aliases"`
		Related   []string   `json:"related"`
		Severity  []osvScore `json:"severity"`
		Affected  []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
		References []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"references"`
	}
	code, err := s.fetchJSON(ctx, "OSV", s.cfg.OSVURL+url.PathEscape(id), &doc)
	if err != nil {
		return nil, err
	}
	switch {
	case code == http.StatusNotFound:
		return nil, &LookupError{http.StatusNotFound, "OSV has no record of " + id + ". OSV covers open-source packages, so many appliance and vendor CVEs aren't in it."}
	case code == http.StatusTooManyRequests:
		return nil, &LookupError{http.StatusTooManyRequests, "OSV is limiting requests. Try again in a minute."}
	case code != http.StatusOK:
		return nil, &LookupError{http.StatusBadGateway, fmt.Sprintf("OSV answered %d %s.", code, http.StatusText(code))}
	}
	d := &OSVDetails{URL: "https://osv.dev/vulnerability/" + id, Summary: clip(doc.Summary, 500), Details: clip(doc.Details, 4000),
		Published: doc.Published, Modified: doc.Modified, Aliases: []string{}, Severity: []osvScore{}, Affected: []affected{}, References: []link{}}
	for _, a := range append(doc.Aliases, doc.Related...) {
		if len(d.Aliases) < 30 {
			d.Aliases = append(d.Aliases, clip(a, 80))
		}
	}
	for _, sv := range doc.Severity {
		if len(d.Severity) < 4 {
			d.Severity = append(d.Severity, osvScore{clip(sv.Type, 20), clip(sv.Score, 200)})
		}
	}
	for _, a := range doc.Affected {
		if len(d.Affected) >= 30 {
			break
		}
		af := affected{Ecosystem: clip(a.Package.Ecosystem, 60), Name: clip(a.Package.Name, 200), Fixed: []string{}}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" && len(af.Fixed) < 10 {
					af.Fixed = append(af.Fixed, clip(f, 80))
				}
			}
		}
		if af.Name != "" || len(af.Fixed) > 0 {
			d.Affected = append(d.Affected, af)
		}
	}
	list := make([]link, 0, len(doc.References))
	for _, r := range doc.References {
		list = append(list, link{URL: r.URL, Tags: []string{strings.ToLower(r.Type)}})
	}
	d.References, d.MoreRefs = refs(list)
	return d, nil
}

// refs keeps up to maxRefs web links (http and https only), and how many more there were.
func refs(in []link) ([]link, int) {
	out := []link{}
	more := 0
	for _, r := range in {
		u, err := url.Parse(r.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(r.URL) > 2000 {
			continue
		}
		if len(out) >= maxRefs {
			more++
			continue
		}
		tags := []string{}
		for _, t := range r.Tags {
			if len(tags) < 5 && t != "" {
				tags = append(tags, clip(t, 40))
			}
		}
		out = append(out, link{URL: r.URL, Tags: tags})
	}
	return out, more
}
