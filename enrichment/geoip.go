// Package enrichment provides GeoIP tagging using MaxMind's GeoLite2 databases.
//
// Usage:
//
//	geo, err := enrichment.NewGeoIP("GeoLite2-Country.mmdb", "GeoLite2-ASN.mmdb")
//	if err != nil { ... }
//	defer geo.Close()
//
//	info := geo.Lookup("1.2.3.4")
//	fmt.Println(info.Tag())  // "US/AS15169"
package enrichment

import (
	"net"
	"sync"

	"github.com/oschwald/geoip2-golang"
)

// GeoInfo holds the enriched geographic and network data for an IP address.
type GeoInfo struct {
	IP          string
	CountryCode string // ISO 3166-1 alpha-2, e.g. "US", "RU"
	CountryName string
	ASN         uint   // Autonomous System Number
	ASOrg       string // e.g. "Google LLC"
}

// Tag returns a compact string suitable for alert messages,
// e.g. "RU/AS12345" or "US/AS15169 (Google LLC)".
// Returns "??/AS0" if no data is available.
func (g GeoInfo) Tag() string {
	cc := g.CountryCode
	if cc == "" {
		cc = "??"
	}
	if g.ASN == 0 {
		if g.CountryCode == "" {
			return "??/AS?"
		}
		return cc + "/AS?"
	}
	s := cc + "/AS" + uitoa(g.ASN)
	if g.ASOrg != "" {
		s += " (" + truncate(g.ASOrg, 24) + ")"
	}
	return s
}

// IsPrivate reports whether the IP is RFC1918/loopback/link-local.
func (g GeoInfo) IsPrivate() bool {
	return g.CountryCode == "" && g.ASN == 0
}

// ─────────────────────────────────────────────────────────────────────────────
// GeoIP reader
// ─────────────────────────────────────────────────────────────────────────────

// GeoIP wraps two MaxMind mmdb readers (Country + ASN) with an LRU-style
// in-memory cache to avoid re-parsing the same IP repeatedly.
type GeoIP struct {
	countryDB *geoip2.Reader
	asnDB     *geoip2.Reader

	mu    sync.RWMutex
	cache map[string]GeoInfo
}

// NewGeoIP opens the two GeoLite2 .mmdb files and returns a ready GeoIP.
// Either path may be empty string — that database will be skipped gracefully.
func NewGeoIP(countryPath, asnPath string) (*GeoIP, error) {
	g := &GeoIP{
		cache: make(map[string]GeoInfo, 4096),
	}

	if countryPath != "" {
		r, err := geoip2.Open(countryPath)
		if err != nil {
			return nil, err
		}
		g.countryDB = r
	}

	if asnPath != "" {
		r, err := geoip2.Open(asnPath)
		if err != nil {
			if g.countryDB != nil {
				g.countryDB.Close()
			}
			return nil, err
		}
		g.asnDB = r
	}

	return g, nil
}

// NewGeoIPBestEffort is like NewGeoIP but never returns an error.
// Missing or unparseable databases are silently ignored — Lookup will
// return empty GeoInfo for those fields.
func NewGeoIPBestEffort(countryPath, asnPath string) *GeoIP {
	g := &GeoIP{
		cache: make(map[string]GeoInfo, 4096),
	}
	if countryPath != "" {
		if r, err := geoip2.Open(countryPath); err == nil {
			g.countryDB = r
		}
	}
	if asnPath != "" {
		if r, err := geoip2.Open(asnPath); err == nil {
			g.asnDB = r
		}
	}
	return g
}

// Lookup returns geo information for an IP string.
// Private/loopback IPs return an empty GeoInfo (IsPrivate() == true).
// Results are cached indefinitely for the lifetime of this GeoIP instance.
func (g *GeoIP) Lookup(ipStr string) GeoInfo {
	// Fast path: cache hit
	g.mu.RLock()
	if info, ok := g.cache[ipStr]; ok {
		g.mu.RUnlock()
		return info
	}
	g.mu.RUnlock()

	info := g.resolve(ipStr)

	// Write to cache
	g.mu.Lock()
	g.cache[ipStr] = info
	g.mu.Unlock()

	return info
}

func (g *GeoIP) resolve(ipStr string) GeoInfo {
	info := GeoInfo{IP: ipStr}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return info
	}

	// Skip RFC1918 / loopback / link-local — they'll never be in the DB
	if isPrivateIP(ip) {
		return info
	}

	if g.countryDB != nil {
		if rec, err := g.countryDB.Country(ip); err == nil {
			info.CountryCode = rec.Country.IsoCode
			if name, ok := rec.Country.Names["en"]; ok {
				info.CountryName = name
			}
		}
	}

	if g.asnDB != nil {
		if rec, err := g.asnDB.ASN(ip); err == nil {
			info.ASN = uint(rec.AutonomousSystemNumber)
			info.ASOrg = rec.AutonomousSystemOrganization
		}
	}

	return info
}

// Close releases both database file handles.
func (g *GeoIP) Close() {
	if g.countryDB != nil {
		g.countryDB.Close()
	}
	if g.asnDB != nil {
		g.asnDB.Close()
	}
}

// Available returns true if at least one database is loaded.
func (g *GeoIP) Available() bool {
	return g.countryDB != nil || g.asnDB != nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

var privateRanges = []net.IPNet{
	parseCIDR("10.0.0.0/8"),
	parseCIDR("172.16.0.0/12"),
	parseCIDR("192.168.0.0/16"),
	parseCIDR("127.0.0.0/8"),
	parseCIDR("169.254.0.0/16"),
	parseCIDR("::1/128"),
	parseCIDR("fc00::/7"),
	parseCIDR("fe80::/10"),
}

func parseCIDR(s string) net.IPNet {
	_, n, _ := net.ParseCIDR(s)
	return *n
}

func isPrivateIP(ip net.IP) bool {
	for _, r := range privateRanges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// uitoa converts uint to decimal string without importing strconv.
func uitoa(n uint) string {
	if n == 0 {
		return "0"
	}
	buf := [20]byte{}
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[pos:])
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-1]) + "…"
}
