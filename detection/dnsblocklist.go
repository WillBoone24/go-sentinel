package detection

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// Day 24 — DNS Threat Intel
//
// DNSBlocklist loads a plain-text domain blocklist (one domain per line,
// '#' comments supported) and provides O(1) map-based lookups so every DNS
// query can be checked with negligible overhead.
//
// Supported file format (hosts-style and bare-domain lists both work):
//
//	# comment
//	malware.example.com
//	0.0.0.0 ads.tracker.io       ← hosts-style: IP prefix is stripped
//	127.0.0.1 phish.bad.net
//
// ─────────────────────────────────────────────────────────────────────────────

// DNSBlocklist holds a set of blocked domain names.
type DNSBlocklist struct {
	mu      sync.RWMutex
	domains map[string]struct{} // normalised lower-case domain → present
	source  string              // path that was loaded (for display)
	loaded  time.Time
}

// NewDNSBlocklist returns an empty, ready-to-use blocklist.
func NewDNSBlocklist() *DNSBlocklist {
	return &DNSBlocklist{
		domains: make(map[string]struct{}),
	}
}

// LoadFile reads a blocklist from disk. It is safe to call multiple times;
// each call merges into the existing set.
func (b *DNSBlocklist) LoadFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("dnsblocklist: cannot open %s: %w", path, err)
	}
	defer f.Close()

	b.mu.Lock()
	defer b.mu.Unlock()

	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		domain, ok := parseDomainLine(scanner.Text())
		if !ok {
			continue
		}
		b.domains[domain] = struct{}{}
		count++
	}

	b.source = path
	b.loaded = time.Now()
	return count, scanner.Err()
}

// LoadBuiltins seeds the blocklist with a small built-in set of well-known
// malicious domains so the feature works out-of-the-box without a file.
func (b *DNSBlocklist) LoadBuiltins() {
	builtins := []string{
		// Sinkholed / test malware C2s (safe to include in demos)
		"malware.testcategory.com",
		"cnc.evilcorp.example",
		"exfil.badactor.example",
		// Common ad/tracking abusers used in blocklist demos
		"doubleclick.net",
		"adservice.google.com",
		// Known phishing demo domains
		"secure-login.paypa1.com",
		"appleid.apple.com.phish.example",
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range builtins {
		b.domains[strings.ToLower(d)] = struct{}{}
	}
	b.source = "<builtins>"
	b.loaded = time.Now()
}

// Check returns a non-nil Alert if the queried domain (or any parent zone) is
// on the blocklist.  Parent-zone matching means blocking "evil.com" also
// catches "sub.evil.com".
func (b *DNSBlocklist) Check(queryName string) *Alert {
	if queryName == "" {
		return nil
	}

	name := strings.ToLower(strings.TrimSuffix(queryName, "."))

	b.mu.RLock()
	defer b.mu.RUnlock()

	// Walk from the full name up through parent zones.
	// e.g. "a.b.evil.com" → "a.b.evil.com", "b.evil.com", "evil.com", "com"
	for {
		if _, blocked := b.domains[name]; blocked {
			return &Alert{
				Time:     time.Now(),
				Severity: SeverityHigh,
				Type:     "DNS Threat Intel",
				Message:  fmt.Sprintf("Query for blocked domain: %s (matched: %s)", queryName, name),
				SourceIP: "", // caller can fill this in
			}
		}
		dot := strings.Index(name, ".")
		if dot < 0 {
			break
		}
		name = name[dot+1:]
	}

	return nil
}

// Size returns the number of blocked domains loaded.
func (b *DNSBlocklist) Size() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.domains)
}

// Source returns the path (or label) of the last-loaded blocklist file.
func (b *DNSBlocklist) Source() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.source
}

// ─── helpers ─────────────────────────────────────────────────────────────────

// parseDomainLine extracts a domain from a line, handling:
//   - blank lines and '#' comments → skip
//   - bare domain:  "malware.example.com"
//   - hosts format: "0.0.0.0 malware.example.com"
func parseDomainLine(line string) (string, bool) {
	// Strip inline comment
	if idx := strings.Index(line, "#"); idx >= 0 {
		line = line[:idx]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}

	fields := strings.Fields(line)
	domain := fields[0]

	// Hosts-style: first field is an IP address
	if len(fields) >= 2 && isIPLike(fields[0]) {
		domain = fields[1]
	}

	// Skip wildcard/localhost entries that appear in some hosts files
	if domain == "localhost" || strings.HasPrefix(domain, "*") {
		return "", false
	}

	// Must contain at least one dot to be a valid domain
	if !strings.Contains(domain, ".") {
		return "", false
	}

	return strings.ToLower(domain), true
}

func isIPLike(s string) bool {
	// Fast heuristic: all segments are numeric → looks like an IP
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

