package detection

import (
	"fmt"
	"os"
	"strings"

	"gosentinel/parser"
)

// ─────────────────────────────────────────────
// Rule DSL
// Each rule has a name, severity, and a set of
// field conditions that must ALL match (AND logic).
// ─────────────────────────────────────────────

type Rule struct {
	Name       string
	Severity   string
	Conditions []Condition
}

type Condition struct {
	Field string
	Value string
}

// ─────────────────────────────────────────────
// RuleEngine holds loaded rules and evaluates
// them against every parsed packet.
// ─────────────────────────────────────────────

type RuleEngine struct {
	Rules []Rule
}

// NewRuleEngine returns an empty engine.
func NewRuleEngine() *RuleEngine {
	return &RuleEngine{}
}

// LoadRules parses a simple plain-text rules file.
//
// File format (one rule block per blank-line-separated section):
//
//	name: Metasploit default port
//	severity: HIGH
//	src_port: 4444
//	protocol: TCP
//
//	name: DNS over non-standard port
//	severity: MEDIUM
//	dst_port: 5353
//	protocol: UDP
func (e *RuleEngine) LoadRules(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("rules: cannot open %s: %w", path, err)
	}

	blocks := strings.Split(strings.TrimSpace(string(data)), "\n\n")

	for _, block := range blocks {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}

		var rule Rule
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])

			switch key {
			case "name":
				rule.Name = val
			case "severity":
				rule.Severity = strings.ToUpper(val)
			default:
				rule.Conditions = append(rule.Conditions, Condition{
					Field: key,
					Value: val,
				})
			}
		}

		if rule.Name != "" {
			e.Rules = append(e.Rules, rule)
		}
	}

	return nil
}

// Evaluate checks a parsed packet against all loaded rules.
// Returns the first matching alert, or nil if no rule fires.
func (e *RuleEngine) Evaluate(pkt *parser.Packet) *Alert {
	if pkt == nil {
		return nil
	}

	for _, rule := range e.Rules {
		if matchesAll(rule.Conditions, pkt) {
			srcIP := ""
			if pkt.IPv4 != nil {
				srcIP = pkt.IPv4.SrcIP
			}
			return &Alert{
				Severity: rule.Severity,
				Type:     "Signature Match",
				Message:  fmt.Sprintf("Rule matched: %s", rule.Name),
				SourceIP: srcIP,
			}
		}
	}

	return nil
}

// matchesAll returns true only if every condition in the rule matches the packet.
func matchesAll(conditions []Condition, pkt *parser.Packet) bool {
	for _, c := range conditions {
		if !matchCondition(c, pkt) {
			return false
		}
	}
	return true
}

func matchCondition(c Condition, pkt *parser.Packet) bool {
	switch c.Field {
	case "protocol":
		proto := strings.ToUpper(c.Value)
		switch proto {
		case "TCP":
			return pkt.TCP != nil
		case "UDP":
			return pkt.UDP != nil
		case "ICMP":
			return pkt.IPv4 != nil && pkt.IPv4.Protocol == 1
		case "ARP":
			return false // ARP handled separately
		}

	case "src_port":
		port := parsePort(c.Value)
		if pkt.TCP != nil {
			return pkt.TCP.SrcPort == port
		}
		if pkt.UDP != nil {
			return pkt.UDP.SrcPort == port
		}

	case "dst_port":
		port := parsePort(c.Value)
		if pkt.TCP != nil {
			return pkt.TCP.DstPort == port
		}
		if pkt.UDP != nil {
			return pkt.UDP.DstPort == port
		}

	case "src_ip":
		if pkt.IPv4 != nil {
			return pkt.IPv4.SrcIP == c.Value
		}

	case "dst_ip":
		if pkt.IPv4 != nil {
			return pkt.IPv4.DstIP == c.Value
		}

	case "tcp_flag":
		if pkt.TCP == nil {
			return false
		}
		switch strings.ToUpper(c.Value) {
		case "SYN":
			return pkt.TCP.SYN
		case "ACK":
			return pkt.TCP.ACK
		case "FIN":
			return pkt.TCP.FIN
		case "RST":
			return pkt.TCP.RST
		case "PSH":
			return pkt.TCP.PSH
		}
	}

	return false
}

func parsePort(s string) uint16 {
	var port uint16
	fmt.Sscanf(s, "%d", &port)
	return port
}
