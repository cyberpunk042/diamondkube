package guard

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sync"
	"time"
)

// The Known Exploited Vulnerabilities catalog: what attackers are known to use. The US agency CISA
// publishes it, also on GitHub, and it's in the public domain (CC0). DiamondKube ships a copy, and
// fetches newer ones. Nothing about your cluster is sent.

const (
	kevAddress = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
	// kevVar names another copy, for clusters without internet. "off" means only the built-in one.
	kevVar     = "DIAMONDKUBE_KEV_URL"
	kevRefresh = 12 * time.Hour
	kevRetry   = time.Hour
	kevOld     = 30 * 24 * time.Hour
	kevLimit   = 32 << 20
)

//go:embed kev.json.gz
var kevBuiltIn []byte

// Exploited is one entry of the list.
type Exploited struct {
	Name   string
	Added  string // the day it was put on the list, such as 2023-10-10
	Ransom bool   // ransomware gangs use it
}

// KEV is the list, as it was on a day.
type KEV struct {
	Released time.Time
	List     map[string]Exploited
}

var cveForm = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// parseKEV reads the list as CISA publishes it. One entry that doesn't look right makes it refuse all of it,
// because the numbers end up in policies and web addresses.
func parseKEV(r io.Reader) (*KEV, error) {
	var in struct {
		DateReleased    time.Time `json:"dateReleased"`
		Vulnerabilities []struct {
			CveID, DateAdded, VulnerabilityName, KnownRansomwareCampaignUse string
		} `json:"vulnerabilities"`
	}
	b, err := io.ReadAll(io.LimitReader(r, kevLimit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > kevLimit {
		return nil, errors.New("it's far larger than expected")
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	k := &KEV{Released: in.DateReleased, List: map[string]Exploited{}}
	for _, v := range in.Vulnerabilities {
		if _, err := time.Parse(dateOnly, v.DateAdded); err != nil || !cveForm.MatchString(v.CveID) {
			return nil, fmt.Errorf("it has an entry that doesn't look right: %q", v.CveID)
		}
		k.List[v.CveID] = Exploited{Name: v.VulnerabilityName, Added: v.DateAdded, Ransom: v.KnownRansomwareCampaignUse == "Known"}
	}
	if k.Released.IsZero() || len(k.List) == 0 {
		return nil, errors.New("it's empty")
	}
	return k, nil
}

var builtInKEV = sync.OnceValue(func() *KEV {
	z, err := gzip.NewReader(bytes.NewReader(kevBuiltIn))
	if err != nil {
		panic(err) // a test reads it, so a broken one is never released
	}
	k, err := parseKEV(z)
	if err != nil {
		panic(err)
	}
	return k
})

// kevSource keeps the newest list we've seen.
type kevSource struct {
	mu    sync.Mutex
	list  *KEV
	next  time.Time // when to fetch again
	why   string    // why the last fetch didn't work
	fetch func(ctx context.Context, address string) (io.ReadCloser, error)
}

var kev = &kevSource{fetch: func(ctx context.Context, address string) (io.ReadCloser, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	// No redirect: a mirror that answers elsewhere would fetch from
	// somewhere nobody agreed to. The client timeout is a backstop for
	// the caller's context.
	a, err := kevClient.Do(r)
	if err != nil {
		return nil, err
	}
	if a.StatusCode != http.StatusOK {
		a.Body.Close()
		return nil, fmt.Errorf("the server answered %d", a.StatusCode)
	}
	return a.Body, nil
}}

// kevClient never follows a redirect, and gives up on its own.
var kevClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errNoRedirect }}

var errNoRedirect = errors.New("the server sent us to another address, and DiamondKube doesn't follow")

// now returns the newest list there is. Without internet, that's the one built into the program.
// why says what went wrong with fetching a newer one.
func (s *kevSource) now(ctx context.Context) (list *KEV, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.list == nil {
		s.list = builtInKEV()
	}
	if time.Now().Before(s.next) {
		return s.list, s.why
	}
	address := os.Getenv(kevVar)
	if address == "off" {
		return s.list, ""
	}
	if address == "" {
		address = kevAddress
	}
	if err := checkKEVAddress(address); err != nil {
		// Don't retry a bad address every hour; the built-in list is
		// still there, and the operator sees why in the UI.
		s.next, s.why = time.Now().Add(kevRetry), err.Error()
		return s.list, s.why
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	k, err := s.get(ctx, address)
	if err != nil {
		s.next, s.why = time.Now().Add(kevRetry), scrubKEVWhy(err.Error())
		return s.list, s.why
	}
	s.next, s.why = time.Now().Add(kevRefresh), ""
	if k.Released.After(s.list.Released) {
		s.list = k
	}
	return s.list, ""
}

// checkKEVAddress refuses an address that could fetch from inside the
// network or over plain http, and one carrying a password. Only https
// is used, except for an address on this computer or its own network,
// where http is the usual way to reach a local mirror.
func checkKEVAddress(address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("the list address should look like https://example.com/known_exploited_vulnerabilities.json")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the list address should have no password, question mark or hash")
	}
	if u.Scheme == "http" && !nearHost(u.Hostname()) {
		return errors.New("the list address is http, so others could read it. Use https, or an address on this computer or your own network")
	}
	return nil
}

// nearHost is whether a host is this computer or on its own network.
// Hostnames other than localhost are not near: only an IP literal can
// be checked, so a name that happens to resolve into the network is
// refused, which fails safe.
func nearHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && (ip.IsLoopback() || ip.IsPrivate())
}

// scrubKEVWhy keeps the address out of a stored error. The address can
// carry a password in the environment, and the reason is shown in the
// UI, so the whole URL is replaced with its scheme and host only.
func scrubKEVWhy(why string) string {
	if u, err := url.Parse(why); err == nil && u.Scheme != "" && u.Host != "" {
		why = u.Scheme + "://" + u.Host + "/…"
	}
	return why
}

// scrubKEVAddress names an address without its password, question or hash.
func scrubKEVAddress(address string) string {
	if u, err := url.Parse(address); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host + "/…"
	}
	return address
}

// get downloads the list from one address, and refuses one that can't be right.
func (s *kevSource) get(ctx context.Context, address string) (*KEV, error) {
	body, err := s.fetch(ctx, address)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	k, err := parseKEV(body)
	if err != nil {
		return nil, fmt.Errorf("the list from %s can't be used: %w", scrubKEVAddress(address), err)
	}
	// Entries are hardly ever removed. A much shorter list is a mistake, or someone hiding something.
	if have := len(s.list.List); len(k.List)*10 < have*9 {
		return nil, fmt.Errorf("the list from %s has only %d entries, and ours has %d. So we didn't use it", scrubKEVAddress(address), len(k.List), have)
	}
	return k, nil
}
