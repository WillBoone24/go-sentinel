# GoSentinel

GoSentinel is a network security monitor written in Go from the ground up — raw packet capture, hand-rolled protocol parsers, stateful attack detection, threat intelligence enrichment, and a live terminal dashboard. No web framework, no ORM, no shortcuts on the packet parsing.

It was built as a 35-day systems programming project (May 27 – June 30, 2026), and v1.0.0 marks the completion of that roadmap.

## Features

- **Live packet capture** on any network interface via `libpcap`, with full BPF filter support (`-filter "tcp or udp or icmp or arp"`)
- **PCAP replay** — feed a `.pcap` file through the detection pipeline at original speed or as fast as possible
- **Hand-written protocol parsers** for Ethernet, IPv4, TCP, UDP, ARP, and DNS — every field parsed byte-by-byte, no library shortcuts
- **TCP stream reassembly** using `gopacket/tcpassembly`
- **Attack detection engines:**
  - Port scan detection (distinct destination ports per source IP in a rolling window)
  - SYN flood detection (SYN-to-completion ratio per source IP)
  - ARP spoofing detection (IP → MAC mapping changes)
  - DNS poisoning / anomaly detection (unsolicited responses, answer-IP changes, repeated queries)
- **Signature rule engine** — a small DSL loaded from `rules.txt` that matches packets on protocol, port, IP, and TCP flags
- **Threat intelligence** — checks every connection's source IP against public IP blocklists (ipsum, CINS)
- **DNS threat intel** — checks every DNS query against a domain blocklist (built-in + file-based)
- **Traffic baselining & statistical anomaly detection** — learns normal protocol mix and packet rate, then flags rate spikes and protocol shifts
- **GeoIP enrichment** — tags source IPs with country and ASN using MaxMind GeoLite2
- **PCAP export** — write captured (or filtered) traffic to disk in standard pcap format for Wireshark
- **Alert system** — severity levels (Info/Low/Medium/High/Critical), deduplication, and cooldown periods
- **Live TUI dashboard** built with `bubbletea` and `lipgloss`: packet feed, alert feed, protocol breakdown, and top talkers
- **Profiling support** — CPU profiling via `-cpuprofile` and a live `pprof` HTTP server via `-pprof`

## Requirements

- Go 1.24+
- `libpcap` (and root / `CAP_NET_RAW` for live capture)
- MaxMind GeoLite2 `.mmdb` files (optional — GeoIP enrichment degrades gracefully if absent)

## Building

```bash
go build -o sentinel ./cmd
```

## Usage

```bash
# Live capture on an interface, all supported protocols
sudo ./sentinel -interface eth0 -filter "tcp or udp or icmp or arp"

# Replay a pcap file at 2x speed
sudo ./sentinel -replay telnet.pcap -speed 2.0

# Load a config file (CLI flags override config values)
sudo ./sentinel -config sentinel.conf -interface eth0

# Capture, write to disk, and expose pprof for profiling
sudo ./sentinel -interface eth0 -output capture.pcap -pprof localhost:6060
```

### Flags

| Flag | Description |
|---|---|
| `-interface` | Network interface to capture on (e.g. `eth0`) |
| `-filter` | BPF filter expression (e.g. `"tcp or udp or icmp or arp"`) |
| `-replay` | Path to a `.pcap` file to replay instead of live capture |
| `-speed` | Replay speed multiplier (`1.0` = real-time, `0` = as fast as possible) |
| `-output` | Write captured packets to this `.pcap` file |
| `-config` | Path to a `sentinel.conf` key=value config file |
| `-rules` | Path to the signature rules file (default `rules.txt`) |
| `-blocklist` | Path to a DNS domain blocklist file |
| `-learn` | Baseline learning window duration (e.g. `60s`, `2m`) |
| `-pprof` | Start a pprof HTTP server on this address |
| `-cpuprofile` | Write a CPU profile to this file on exit |

### Config file (`sentinel.conf`)

```
interface = eth0
filter    = tcp or udp or icmp
output    = capture.pcap
pprof     = localhost:6060
learn     = 120s
rules     = rules.txt
blocklist = blocklist.txt
```

### Signature rules (`rules.txt`)

Rules are simple `key: value` blocks separated by blank lines. All conditions in a block must match (AND logic):

```
name: Metasploit default port
severity: HIGH
protocol: TCP
dst_port: 4444
```

Supported fields: `protocol`, `src_port`, `dst_port`, `src_ip`, `dst_ip`, `tcp_flag`.

## Testing the detection engine

GoSentinel is designed to be tested in an isolated lab rather than against live traffic:

```bash
# Create an isolated Docker network with a victim container
docker network create --subnet=172.20.0.0/24 sentinellab
docker run -d --name victim --net sentinellab --ip 172.20.0.10 alpine sleep 3600

# Run sentinel on the bridge interface Docker creates
sudo ./sentinel -interface br-xxxxxxxxxxxx -filter "tcp or udp or icmp or arp"

# In another terminal, generate attack traffic
sudo nmap -sS 172.20.0.10                 # port scan
sudo hping3 --flood --syn 172.20.0.10     # SYN flood
sudo arpspoof -i br-xxxxxxxxxxxx -t 172.20.0.10 172.20.0.1  # ARP spoofing
```

Unit tests cover the rule engine, ARP spoof detector, DNS poison detector, DNS blocklist, baseline, and anomaly detector:

```bash
go test ./...
```

## Project layout

See [ARCHITECTURE.md](ARCHITECTURE.md) for a full breakdown of each package and how packets flow through the system.

## Status

v1.0.0 — feature-complete per the 35-day roadmap (foundation/capture, protocol dissection, attack detection, threat intel/anomaly detection, and TUI/polish).
