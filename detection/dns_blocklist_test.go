package detection

import (
	"os"
	"path/filepath"
	"testing"
)

// ─── DNSBlocklist.Check ───────────────────────────────────────────────────────

func TestDNSBlocklist_BlockedDomain_Exact(t *testing.T) {
	b := NewDNSBlocklist()
	b.LoadBuiltins()

	alert := b.Check("malware.testcategory.com")
	if alert == nil {
		t.Fatal("expected alert for known-blocked domain, got nil")
	}
	if alert.Type != "DNS Threat Intel" {
		t.Errorf("expected type 'DNS Threat Intel', got: %s", alert.Type)
	}
	if alert.Severity != SeverityHigh {
		t.Errorf("expected severity HIGH, got: %s", alert.Severity)
	}
	t.Logf("Alert: %s", alert.Message)
}

func TestDNSBlocklist_AllowedDomain(t *testing.T) {
	b := NewDNSBlocklist()
	b.LoadBuiltins()

	alert := b.Check("google.com")
	if alert != nil {
		t.Errorf("expected no alert for clean domain, got: %s", alert.Message)
	}
}

func TestDNSBlocklist_Empty(t *testing.T) {
	b := NewDNSBlocklist()
	// No entries loaded at all
	alert := b.Check("anything.example.com")
	if alert != nil {
		t.Errorf("expected no alert on empty blocklist, got: %s", alert.Message)
	}
}

func TestDNSBlocklist_EmptyQuery(t *testing.T) {
	b := NewDNSBlocklist()
	b.LoadBuiltins()
	alert := b.Check("")
	if alert != nil {
		t.Errorf("expected no alert for empty query, got: %s", alert.Message)
	}
}

// ─── Parent-zone matching ─────────────────────────────────────────────────────

func TestDNSBlocklist_Subdomain_MatchesParent(t *testing.T) {
	b := NewDNSBlocklist()
	// Block the parent zone only
	b.domains["evil.com"] = struct{}{}

	cases := []string{
		"evil.com",
		"sub.evil.com",
		"deep.sub.evil.com",
		"download.malware.evil.com",
	}
	for _, name := range cases {
		if alert := b.Check(name); alert == nil {
			t.Errorf("expected block for %q (parent zone evil.com), got nil", name)
		}
	}
}

func TestDNSBlocklist_Subdomain_DoesNotMatchUnrelatedDomain(t *testing.T) {
	b := NewDNSBlocklist()
	b.domains["evil.com"] = struct{}{}

	clean := []string{"notevil.com", "evil.com.safe.org", "totallylegit.net"}
	for _, name := range clean {
		if alert := b.Check(name); alert != nil {
			t.Errorf("unexpected block for %q: %s", name, alert.Message)
		}
	}
}

// ─── Case insensitivity ───────────────────────────────────────────────────────

func TestDNSBlocklist_CaseInsensitive(t *testing.T) {
	b := NewDNSBlocklist()
	b.domains["malware.example.com"] = struct{}{}

	variants := []string{
		"MALWARE.EXAMPLE.COM",
		"Malware.Example.Com",
		"malware.example.com",
	}
	for _, v := range variants {
		if alert := b.Check(v); alert == nil {
			t.Errorf("expected block for %q (case variant), got nil", v)
		}
	}
}

// ─── Trailing-dot (FQDN) handling ────────────────────────────────────────────

func TestDNSBlocklist_TrailingDot(t *testing.T) {
	b := NewDNSBlocklist()
	b.domains["malware.example.com"] = struct{}{}

	// DNS wire format often includes a trailing dot
	if alert := b.Check("malware.example.com."); alert == nil {
		t.Error("expected block for FQDN with trailing dot, got nil")
	}
}

// ─── LoadFile ────────────────────────────────────────────────────────────────

func TestDNSBlocklist_LoadFile_BareDomain(t *testing.T) {
	f := writeTempBlocklist(t, "bad.example.com\ngood.example.com\n")
	b := NewDNSBlocklist()
	n, err := b.LoadFile(f)
	if err != nil {
		t.Fatalf("LoadFile error: %v", err)
	}
	if n != 2 {
		t.Errorf("expected 2 entries loaded, got %d", n)
	}
	if b.Check("bad.example.com") == nil {
		t.Error("expected block for bare domain entry")
	}
}

func TestDNSBlocklist_LoadFile_HostsStyle(t *testing.T) {
	content := "0.0.0.0 malware.hosts.example\n127.0.0.1 phish.hosts.example\n"
	f := writeTempBlocklist(t, content)
	b := NewDNSBlocklist()
	n, err := b.LoadFile(f)
	if err != nil {
		t.Fatalf("LoadFile error: %v", err)
	}
	if n != 2 {
		t.Errorf("expected 2 entries, got %d", n)
	}
	for _, domain := range []string{"malware.hosts.example", "phish.hosts.example"} {
		if b.Check(domain) == nil {
			t.Errorf("expected block for hosts-style entry %q", domain)
		}
	}
}

func TestDNSBlocklist_LoadFile_CommentsAndBlanks(t *testing.T) {
	content := `
# this is a comment
  
  # another comment
real.bad.domain

  # inline comment test
also.bad.domain # comment after domain
`
	f := writeTempBlocklist(t, content)
	b := NewDNSBlocklist()
	n, err := b.LoadFile(f)
	if err != nil {
		t.Fatalf("LoadFile error: %v", err)
	}
	// "also.bad.domain # comment after domain" — inline comment strips the suffix
	// so we should get 2 valid entries
	if n != 2 {
		t.Errorf("expected 2 entries (comments/blanks skipped), got %d", n)
	}
}

func TestDNSBlocklist_LoadFile_MissingFile(t *testing.T) {
	b := NewDNSBlocklist()
	_, err := b.LoadFile("/nonexistent/path/blocklist.txt")
	if err == nil {
		t.Error("expected error for missing file, got nil")
	}
}

func TestDNSBlocklist_LoadFile_MergesWithExisting(t *testing.T) {
	b := NewDNSBlocklist()
	b.domains["preloaded.example.com"] = struct{}{}

	f := writeTempBlocklist(t, "fromfile.example.com\n")
	b.LoadFile(f)

	if b.Check("preloaded.example.com") == nil {
		t.Error("pre-loaded entry should survive LoadFile merge")
	}
	if b.Check("fromfile.example.com") == nil {
		t.Error("file entry should be present after LoadFile")
	}
}

// ─── Size / Source ────────────────────────────────────────────────────────────

func TestDNSBlocklist_SizeReflectsEntries(t *testing.T) {
	b := NewDNSBlocklist()
	if b.Size() != 0 {
		t.Errorf("expected size 0 on fresh blocklist, got %d", b.Size())
	}
	b.LoadBuiltins()
	if b.Size() == 0 {
		t.Error("expected non-zero size after LoadBuiltins")
	}
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func writeTempBlocklist(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("could not write temp blocklist: %v", err)
	}
	return path
}
