package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof" // registers /debug/pprof handlers
	"os"
	"os/signal"
	"runtime/pprof"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/tcpassembly"

	"gosentinel/capture"
	"gosentinel/detection"
	"gosentinel/enrichment"
	"gosentinel/parser"
	"gosentinel/replay"
	"gosentinel/tui"
)

func main() {
	// ── Route all log output to stderr so it never corrupts the TUI alt screen ─
	log.SetFlags(log.Ltime | log.Lshortfile)
	log.SetOutput(os.Stderr)

	// ── Build config: defaults → file → flags ────────────────────────────────
	cfg := defaults()

	// First pass: check for -config so we can load the file before other flags.
	cfgFile := flag.String("config", "", "path to sentinel.conf (key = value format)")
	iface := flag.String("interface", "", "network interface to capture on (e.g. eth2)")
	filter := flag.String("filter", "", `BPF filter string (e.g. "tcp or udp or icmp")`)
	replayFile := flag.String("replay", "", "path to a .pcap file to replay instead of live capture")
	replaySpeed := flag.Float64("speed", 1.0, "replay speed multiplier (1.0 = real-time, 0 = max)")
	outputFile := flag.String("output", "", "write captured packets to this .pcap file")
	pprofAddr := flag.String("pprof", "", "start pprof HTTP server on this address (e.g. localhost:6060)")
	cpuProfile := flag.String("cpuprofile", "", "write CPU profile to this file on exit")
	learnStr := flag.String("learn", "", "baseline learning window duration (e.g. 60s, 2m)")
	rulesFile := flag.String("rules", "", "path to signature rules file")
	blocklistFile := flag.String("blocklist", "", "path to DNS blocklist file")

	flag.Usage = usage
	flag.Parse()

	// Load config file first (lowest precedence after defaults).
	if *cfgFile != "" {
		cfg.ConfigFile = *cfgFile
		if err := loadFile(*cfgFile, &cfg); err != nil {
			log.Fatalf("[config] %v", err)
		}
		log.Printf("[config] loaded %q", *cfgFile)
	} else {
		// Try sentinel.conf in cwd as a convenience default.
		if _, err := os.Stat("sentinel.conf"); err == nil {
			if err := loadFile("sentinel.conf", &cfg); err != nil {
				log.Printf("[config] warning reading sentinel.conf: %v", err)
			} else {
				log.Println("[config] loaded sentinel.conf")
			}
		}
	}

	// CLI flags override config file values.
	if *iface != "" {
		cfg.Interface = *iface
	}
	if *filter != "" {
		cfg.Filter = *filter
	}
	if *replayFile != "" {
		cfg.Replay = *replayFile
	}
	if *outputFile != "" {
		cfg.Output = *outputFile
	}
	if *pprofAddr != "" {
		cfg.PProfAddr = *pprofAddr
	}
	if *learnStr != "" {
		d, err := time.ParseDuration(*learnStr)
		if err != nil {
			log.Fatalf("[config] invalid -learn duration %q: %v", *learnStr, err)
		}
		cfg.LearnDuration = d
	}
	if *rulesFile != "" {
		cfg.RulesFile = *rulesFile
	}
	if *blocklistFile != "" {
		cfg.BlocklistFile = *blocklistFile
	}

	// ── CPU profiling (day 33) ────────────────────────────────────────────────
	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			log.Fatalf("[pprof] cannot create cpu profile %q: %v", *cpuProfile, err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			log.Fatalf("[pprof] StartCPUProfile: %v", err)
		}
		defer func() {
			pprof.StopCPUProfile()
			f.Close()
			log.Printf("[pprof] CPU profile written to %q", *cpuProfile)
		}()
	}

	// ── pprof HTTP server (day 33) ────────────────────────────────────────────
	if cfg.PProfAddr != "" {
		go func() {
			log.Printf("[pprof] listening on http://%s/debug/pprof/", cfg.PProfAddr)
			if err := http.ListenAndServe(cfg.PProfAddr, nil); err != nil {
				log.Printf("[pprof] server error: %v", err)
			}
		}()
	}

	// ── GeoIP ─────────────────────────────────────────────────────────────────
	geo := enrichment.NewGeoIPBestEffort("GeoLite2-Country.mmdb", "GeoLite2-ASN.mmdb")
	defer geo.Close()
	if geo.Available() {
		log.Println("[GeoIP] databases loaded")
	} else {
		log.Println("[GeoIP] no .mmdb files found — geo tags will be empty")
		log.Println("        Download from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data")
	}

	// ── Packet source: live capture or pcap replay ────────────────────────────
	var packetSource <-chan gopacket.Packet

	if cfg.Replay != "" {
		log.Printf("[replay] file: %q  speed: %.1fx", cfg.Replay, *replaySpeed)
		rs := &replay.Source{Path: cfg.Replay, Speed: *replaySpeed}
		packetSource = rs.Packets()
	} else {
		devices, err := pcap.FindAllDevs()
		if err != nil {
			log.Fatalf("[capture] cannot enumerate interfaces: %v", err)
		}
		log.Println("[capture] interfaces found:")
		for _, dev := range devices {
			log.Println("  -", dev.Name)
		}

		log.Printf("[capture] interface: %s  filter: %q", cfg.Interface, cfg.Filter)
		handle, err := pcap.OpenLive(cfg.Interface, 65535, true, pcap.BlockForever)
		if err != nil {
			log.Fatalf("[capture] cannot open interface %q: %v", cfg.Interface, err)
		}
		defer handle.Close()

		if cfg.Filter != "" {
			if err := handle.SetBPFFilter(cfg.Filter); err != nil {
				log.Fatalf("[capture] invalid BPF filter %q: %v", cfg.Filter, err)
			}
		}

		gs := gopacket.NewPacketSource(handle, handle.LinkType())
		gs.DecodeOptions.Lazy = true
		gs.DecodeOptions.NoCopy = true
		packetSource = gs.Packets()
	}

	// ── Optional pcap output (day 32 / day 27) ───────────────────────────────
	var pcapOut *capture.PCAPWriter
	if cfg.Output != "" {
		w, err := capture.OpenPCAP(cfg.Output)
		if err != nil {
			log.Fatalf("[output] %v", err)
		}
		pcapOut = w
		defer func() {
			pcapOut.Close()
			log.Printf("[output] wrote %d packets to %q", pcapOut.Written(), cfg.Output)
		}()
		log.Printf("[output] writing packets to %q", cfg.Output)
	}

	// ── Detection engines ─────────────────────────────────────────────────────
	streamFactory := &parser.TCPStreamFactory{}
	streamPool := tcpassembly.NewStreamPool(streamFactory)
	assembler := tcpassembly.NewAssembler(streamPool)

	flowTracker := parser.NewFlowTracker()
	scanTracker := parser.NewScanTracker()
	arpDetector := detection.NewARPSpoofDetector()
	dnsDetector := detection.NewDNSPoisonDetector()

	ruleEngine := detection.NewRuleEngine()
	if err := ruleEngine.LoadRules(cfg.RulesFile); err != nil {
		log.Printf("[rules] warning: could not load %q: %v", cfg.RulesFile, err)
	} else {
		log.Printf("[rules] loaded %d signature rules from %q", len(ruleEngine.Rules), cfg.RulesFile)
	}

	alertLog := detection.NewAlertLog()

	threatIntel := detection.NewThreatIntel()
	log.Println("[threatintel] loading feeds...")
	if err := threatIntel.LoadDefaults(); err != nil {
		log.Printf("[threatintel] warning: %v", err)
	}

	dnsBlocklist := detection.NewDNSBlocklist()
	dnsBlocklist.LoadBuiltins()
	if n, err := dnsBlocklist.LoadFile(cfg.BlocklistFile); err == nil {
		log.Printf("[dnsblocklist] loaded %d domains from %q", n, cfg.BlocklistFile)
	} else {
		log.Printf("[dnsblocklist] using %d built-in entries", dnsBlocklist.Size())
	}

	baseline := detection.NewBaseline()
	baseline.LearnDuration = cfg.LearnDuration
	baseline.TopN = 10
	log.Printf("[baseline] learning window: %s", baseline.LearnDuration)

	// ── TUI ───────────────────────────────────────────────────────────────────
	state := tui.NewState(geo)
	prog := tea.NewProgram(tui.New(state), tea.WithAltScreen())

	go func() {
		if _, err := prog.Run(); err != nil {
			log.Printf("[tui] error: %v", err)
		}
		os.Exit(0)
	}()

	// ── Graceful shutdown ─────────────────────────────────────────────────────
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		prog.Quit()
		alertLog.Summary()
		if snap := baseline.ForceFreeze(); snap != nil {
			fmt.Fprintln(os.Stderr, snap)
		}
		os.Exit(0)
	}()

	// ── Packet loop ───────────────────────────────────────────────────────────
	fire := func(a *detection.Alert) {
		if accepted := alertLog.Submit(a); accepted != nil {
			state.Mu.Lock()
			state.AddAlert(accepted)
			state.Mu.Unlock()
		}
	}

	writeOut := func(data []byte, ts time.Time) {
		if pcapOut != nil {
			if err := pcapOut.WritePacket(data, ts, 0); err != nil {
				log.Printf("[output] write error: %v", err)
			}
		}
	}

	for packetData := range packetSource {
		pktTime := packetData.Metadata().Timestamp
		writeOut(packetData.Data(), pktTime)

		// ── ARP ───────────────────────────────────────────────────────────────
		if arpLayer := packetData.Layer(layers.LayerTypeARP); arpLayer != nil {
			raw := arpLayer.LayerContents()
			arp, err := parser.ParseARP(raw)
			if err == nil {
				if alert := arpDetector.Process(arp); alert != nil {
					fire(alert)
				}
				pkt := &parser.Packet{ARP: arp}
				state.Mu.Lock()
				state.AddPacket(pkt, pktTime)
				state.Mu.Unlock()
			}
			baseline.ObserveARP(pktTime)
			continue
		}

		// ── TCP ───────────────────────────────────────────────────────────────
		if tcpLayer := packetData.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp := tcpLayer.(*layers.TCP)
			if ipLayer := packetData.NetworkLayer(); ipLayer != nil {
				assembler.AssembleWithTimestamp(ipLayer.NetworkFlow(), tcp, pktTime)
			}
			pkt, err := parser.ParsePacket(packetData.Data())
			if err != nil || pkt.TCP == nil || pkt.IPv4 == nil {
				continue
			}
			flowTracker.ProcessPacket(pkt, pktTime)
			if a := scanTracker.ProcessPacket(pkt, pktTime); a != nil {
				fire(&detection.Alert{
					Time:     a.Time,
					Severity: a.Severity,
					Type:     a.Type,
					Message:  a.Message,
					SourceIP: a.SourceIP,
				})
			}
			baseline.ObservePacket(pkt, pktTime)
			if alert := threatIntel.Check(pkt.IPv4.SrcIP); alert != nil {
				fire(alert)
			}
			if alert := ruleEngine.Evaluate(pkt); alert != nil {
				fire(alert)
			}
			state.Mu.Lock()
			state.AddPacket(pkt, pktTime)
			state.Mu.Unlock()
			continue
		}

		// ── DNS / UDP / ICMP ──────────────────────────────────────────────────
		pkt, err := parser.ParsePacket(packetData.Data())
		if err != nil {
			continue
		}

		if pkt.DNS != nil {
			srcIP := ""
			if pkt.IPv4 != nil {
				srcIP = pkt.IPv4.SrcIP
			}
			if alert := dnsBlocklist.Check(pkt.DNS.QueryName); alert != nil {
				alert.SourceIP = srcIP
				fire(alert)
			}
			if alert := dnsDetector.Process(pkt.DNS, srcIP); alert != nil {
				fire(alert)
			}
			baseline.ObservePacket(pkt, pktTime)
			state.Mu.Lock()
			state.AddPacket(pkt, pktTime)
			state.Mu.Unlock()
			continue
		}

		if pkt.UDP != nil && pkt.IPv4 != nil {
			if alert := threatIntel.Check(pkt.IPv4.SrcIP); alert != nil {
				fire(alert)
			}
			baseline.ObservePacket(pkt, pktTime)
			state.Mu.Lock()
			state.AddPacket(pkt, pktTime)
			state.Mu.Unlock()
			continue
		}

		if pkt.IPv4 != nil && pkt.IPv4.Protocol == 1 {
			baseline.ObservePacket(pkt, pktTime)
			state.Mu.Lock()
			state.AddPacket(pkt, pktTime)
			state.Mu.Unlock()
		}
	}

	// Replay finished — keep TUI alive until user quits.
	if cfg.Replay != "" {
		log.Println("[replay] file exhausted — press q to quit")
		select {}
	}
}

// ── usage ─────────────────────────────────────────────────────────────────────

func usage() {
	w := flag.CommandLine.Output()
	fmt.Fprintln(w, `
go-sentinel — network security monitor

USAGE
  sudo ./sentinel [flags]

FLAGS`)
	flag.PrintDefaults()
	fmt.Fprintln(w, `
EXAMPLES
  # Live capture on eth2, all protocols
  sudo ./sentinel -interface eth2 -filter "tcp or udp or icmp or arp"

  # Replay a pcap at 2× speed
  sudo ./sentinel -replay telnet.pcap -speed 2.0

  # Load config file (overrides defaults, CLI flags override config)
  sudo ./sentinel -config sentinel.conf -interface eth2

  # Write captured packets to disk + expose pprof
  sudo ./sentinel -interface eth2 -output capture.pcap -pprof localhost:6060

  # CPU profiling run
  sudo ./sentinel -interface eth2 -cpuprofile cpu.prof

CONFIG FILE (sentinel.conf)
  interface = eth2
  filter    = tcp or udp or icmp
  output    = capture.pcap
  pprof     = localhost:6060
  learn     = 120s
  rules     = rules.txt
  blocklist = blocklist.txt
`)}