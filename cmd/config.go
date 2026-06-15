package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config holds all runtime configuration for go-sentinel.
// Values are populated by: defaults → config file → CLI flags (highest wins).
type Config struct {
	Interface     string        // -interface
	Filter        string        // -filter
	Replay        string        // -replay  (path to .pcap; empty = live capture)
	Output        string        // -output  (path to write captured packets as .pcap)
	ConfigFile    string        // -config  (path to sentinel.conf)
	PProfAddr     string        // -pprof   (e.g. "localhost:6060"; empty = disabled)
	LearnDuration time.Duration // baseline learning window
	RulesFile     string        // -rules
	BlocklistFile string        // -blocklist
}

// defaults returns a Config with safe out-of-the-box values.
func defaults() Config {
	return Config{
		Interface:     "eth0",
		Filter:        "tcp or udp or icmp or arp",
		Output:        "",
		PProfAddr:     "",
		LearnDuration: 60 * time.Second,
		RulesFile:     "rules.txt",
		BlocklistFile: "blocklist.txt",
	}
}

// loadFile reads a simple key = value config file and overlays values onto cfg.
// Lines starting with # are comments. Unknown keys are silently ignored.
//
// Example sentinel.conf:
//
//	interface = eth2
//	filter    = tcp or udp
//	pprof     = localhost:6060
//	output    = capture.pcap
//	learn     = 120s
//	rules     = rules.txt
//	blocklist = blocklist.txt
func loadFile(path string, cfg *Config) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("config: open %q: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return fmt.Errorf("config: %s line %d: expected key = value", path, lineNo)
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		switch key {
		case "interface":
			cfg.Interface = val
		case "filter":
			cfg.Filter = val
		case "replay":
			cfg.Replay = val
		case "output":
			cfg.Output = val
		case "pprof":
			cfg.PProfAddr = val
		case "learn":
			d, err := time.ParseDuration(val)
			if err != nil {
				return fmt.Errorf("config: %s line %d: invalid duration %q: %w", path, lineNo, val, err)
			}
			cfg.LearnDuration = d
		case "rules":
			cfg.RulesFile = val
		case "blocklist":
			cfg.BlocklistFile = val
		}
	}
	return sc.Err()
}
