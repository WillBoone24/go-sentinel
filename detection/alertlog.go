package detection

import (
	"fmt"
	"sync"
	"time"
)

// ─────────────────────────────────────────────
// Severity constants
// ─────────────────────────────────────────────

const (
	SeverityInfo     = "INFO"
	SeverityLow      = "LOW"
	SeverityMedium   = "MEDIUM"
	SeverityHigh     = "HIGH"
	SeverityCritical = "CRITICAL"
)

// severityRank maps severity to a numeric rank for comparison.
var severityRank = map[string]int{
	SeverityInfo:     0,
	SeverityLow:      1,
	SeverityMedium:   2,
	SeverityHigh:     3,
	SeverityCritical: 4,
}

// SeverityColor returns an ANSI color code for terminal output.
func SeverityColor(severity string) string {
	switch severity {
	case SeverityCritical:
		return "\033[35m" // magenta
	case SeverityHigh:
		return "\033[31m" // red
	case SeverityMedium:
		return "\033[33m" // yellow
	case SeverityLow:
		return "\033[36m" // cyan
	default:
		return "\033[37m" // white
	}
}

const colorReset = "\033[0m"

// ─────────────────────────────────────────────
// AlertLog — in-memory alert store with
// deduplication and cooldown enforcement.
// ─────────────────────────────────────────────

type alertKey struct {
	alertType string
	sourceIP  string
	message   string
}

type cooldownEntry struct {
	lastFired time.Time
	count     uint64
}

// AlertLog stores all alerts and enforces deduplication.
type AlertLog struct {
	mu       sync.Mutex
	alerts   []*Alert
	cooldown map[alertKey]*cooldownEntry

	// How long to suppress a duplicate alert after it fires.
	CooldownPeriod time.Duration

	// Maximum alerts to keep in memory.
	MaxAlerts int
}

// NewAlertLog creates an AlertLog with sensible defaults.
func NewAlertLog() *AlertLog {
	return &AlertLog{
		cooldown:       make(map[alertKey]*cooldownEntry),
		CooldownPeriod: 30 * time.Second,
		MaxAlerts:      10000,
	}
}

// Submit attempts to add an alert to the log.
// Returns the alert if it was accepted, nil if suppressed by cooldown.
func (l *AlertLog) Submit(a *Alert) *Alert {
	if a == nil {
		return nil
	}

	a.Time = time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	key := alertKey{
		alertType: a.Type,
		sourceIP:  a.SourceIP,
		message:   a.Message,
	}

	entry, exists := l.cooldown[key]
	if exists && time.Since(entry.lastFired) < l.CooldownPeriod {
		// Suppressed — increment count but don't fire again
		entry.count++
		return nil
	}

	// Accept the alert
	if !exists {
		l.cooldown[key] = &cooldownEntry{lastFired: time.Now(), count: 1}
	} else {
		entry.lastFired = time.Now()
		entry.count++
	}

	// Trim log if over capacity
	if len(l.alerts) >= l.MaxAlerts {
		l.alerts = l.alerts[1:]
	}

	l.alerts = append(l.alerts, a)
	return a
}

// All returns a copy of all stored alerts.
func (l *AlertLog) All() []*Alert {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*Alert, len(l.alerts))
	copy(out, l.alerts)
	return out
}

// Count returns the total number of stored alerts.
func (l *AlertLog) Count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.alerts)
}

// CountBySeverity returns a map of severity → count.
func (l *AlertLog) CountBySeverity() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := make(map[string]int)
	for _, a := range l.alerts {
		counts[a.Severity]++
	}
	return counts
}

// Summary prints a human-readable alert summary to stdout.
func (l *AlertLog) Summary() {
	counts := l.CountBySeverity()
	total := l.Count()
	fmt.Printf("\n── Alert Summary ──────────────────────────\n")
	fmt.Printf("  Total alerts: %d\n", total)
	for _, sev := range []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo} {
		if n, ok := counts[sev]; ok && n > 0 {
			color := SeverityColor(sev)
			fmt.Printf("  %s%-8s%s %d\n", color, sev, colorReset, n)
		}
	}
	fmt.Printf("───────────────────────────────────────────\n\n")
}

// FormatAlert returns a colorized, formatted alert string for terminal output.
func FormatAlert(a *Alert) string {
	color := SeverityColor(a.Severity)
	icon := alertIcon(a.Severity)
	return fmt.Sprintf("%s%s ALERT [%s] %s — %s%s",
		color, icon, a.Severity, a.Type, a.Message, colorReset,
	)
}

func alertIcon(severity string) string {
	switch severity {
	case SeverityCritical:
		return "🔴"
	case SeverityHigh:
		return "🚨"
	case SeverityMedium:
		return "⚠️ "
	case SeverityLow:
		return "🔵"
	default:
		return "ℹ️ "
	}
}

// RankOf returns the numeric rank of a severity string.
func RankOf(severity string) int {
	if r, ok := severityRank[severity]; ok {
		return r
	}
	return -1
}
