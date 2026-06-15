package detection

import (
	"bufio"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ─────────────────────────────────────────────
// ThreatIntel holds a blocklist of known-bad IPs
// and checks every connection against it.
// ─────────────────────────────────────────────

// Public blocklist URLs — these are free, no auth required.
var defaultFeedURLs = []string{
	"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
	"https://cinsscore.com/list/ci-badguys.txt",
}

type ThreatIntel struct {
	mu        sync.RWMutex
	blocklist map[string]string // IP → source feed name
	lastUpdate time.Time
}

// NewThreatIntel creates an empty intel store.
func NewThreatIntel() *ThreatIntel {
	return &ThreatIntel{
		blocklist: make(map[string]string),
	}
}

// LoadFromURLs downloads and parses each feed URL.
// Lines starting with # are comments and are skipped.
// Each remaining non-empty line is treated as an IP address.
func (t *ThreatIntel) LoadFromURLs(urls []string) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	total := 0
	for _, url := range urls {
		count, err := t.fetchFeed(url)
		if err != nil {
			fmt.Printf("[ThreatIntel] Warning: could not load %s: %v\n", url, err)
			continue
		}
		total += count
	}

	t.lastUpdate = time.Now()
	fmt.Printf("[ThreatIntel] Loaded %d blocked IPs from %d feeds\n", total, len(urls))
	return nil
}

// LoadDefaults loads the built-in public feed URLs.
func (t *ThreatIntel) LoadDefaults() error {
	return t.LoadFromURLs(defaultFeedURLs)
}

// fetchFeed downloads one feed and parses IPs into the blocklist.
// Returns the number of IPs loaded.
func (t *ThreatIntel) fetchFeed(url string) (int, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return 0, fmt.Errorf("fetch error: %w", err)
	}
	defer resp.Body.Close()

	feedName := feedLabel(url)
	count := 0

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Some feeds include CIDR or tabs — take the first field
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ip := fields[0]
		// Basic sanity: must contain a dot
		if !strings.Contains(ip, ".") {
			continue
		}
		t.blocklist[ip] = feedName
		count++
	}

	return count, scanner.Err()
}

// Check returns a non-nil Alert if the IP is on the blocklist.
func (t *ThreatIntel) Check(ip string) *Alert {
	if ip == "" {
		return nil
	}

	t.mu.RLock()
	feed, blocked := t.blocklist[ip]
	t.mu.RUnlock()

	if !blocked {
		return nil
	}

	return &Alert{
		Time:     time.Now(),
		Severity: SeverityHigh,
		Type:     "Threat Intelligence",
		Message:  fmt.Sprintf("Connection from known-bad IP %s (feed: %s)", ip, feed),
		SourceIP: ip,
	}
}

// Contains returns true if the IP is in the blocklist.
func (t *ThreatIntel) Contains(ip string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.blocklist[ip]
	return ok
}

// Size returns the number of blocked IPs loaded.
func (t *ThreatIntel) Size() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.blocklist)
}

// LastUpdate returns when the blocklist was last refreshed.
func (t *ThreatIntel) LastUpdate() time.Time {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.lastUpdate
}

func feedLabel(url string) string {
	parts := strings.Split(url, "/")
	if len(parts) > 2 {
		return parts[2] // use the domain as the label
	}
	return url
}
