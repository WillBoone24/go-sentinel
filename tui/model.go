package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"gosentinel/detection"
)

// ─────────────────────────────────────────────────────────────────────────────
// Tick message — drives the refresh rate
// ─────────────────────────────────────────────────────────────────────────────

type tickMsg time.Time

func tick() tea.Cmd {
	return tea.Tick(250*time.Millisecond, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// Panel focus enum
// ─────────────────────────────────────────────────────────────────────────────

type panel int

const (
	panelPackets panel = iota
	panelAlerts
	panelProto
	panelTalkers
	panelSpark
	panelCount
)

var panelNames = [panelCount]string{
	"Packets", "Alerts", "Proto", "Talkers", "Spark",
}

// computeLayout returns lipgloss INNER heights (what you pass to .Height()).
// Outer terminal rows per panel = inner + 2 (top + bottom border).
// Totals must satisfy: (topInner+2) + (midInner+2) + (sparkInner+2) + statusH == m.height
const (
	minTopInner   = 6 // => 8 terminal rows min
	minMidInner   = 5 // => 7 terminal rows min
	minSparkInner = 3 // => 5 terminal rows min (title + pkts/s + bytes/s)
	statusH       = 1 // status bar: always 1 terminal row
)

// ─────────────────────────────────────────────────────────────────────────────
// Styles
// ─────────────────────────────────────────────────────────────────────────────

var (
	panelStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("62")).
			Padding(0, 1)

	focusedPanelStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(lipgloss.Color("86")).
				Padding(0, 1)

	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("86"))

	focusedTitleStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("214"))

	critStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("201"))
	highStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	medStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	lowStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	infoStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))

	protoTCP  = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	protoUDP  = lipgloss.NewStyle().Foreground(lipgloss.Color("220"))
	protoDNS  = lipgloss.NewStyle().Foreground(lipgloss.Color("148"))
	protoARP  = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	protoICMP = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))

	geoStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("141"))
	dimStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	headerStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	barStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("62"))
)

// ─────────────────────────────────────────────────────────────────────────────
// Model
// ─────────────────────────────────────────────────────────────────────────────

type Model struct {
	state *State

	width  int
	height int

	// Per-panel scroll offsets
	packetScroll int
	alertScroll  int
	protoScroll  int
	talkerScroll int
	sparkScroll  int

	// Which panel has keyboard focus
	focused panel

	// Vertical pan of the rendered output (in lines).
	// Clamped to [0, contentLines - height] in View().
	viewOffset int
}

func New(s *State) Model {
	return Model{state: s, width: 200, height: 50}
}

// ─────────────────────────────────────────────────────────────────────────────
// Init
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) Init() tea.Cmd {
	return tick()
}

// ─────────────────────────────────────────────────────────────────────────────
// Update
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {

	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit

		case "c":
			m.state.Mu.Lock()
			m.state.Reset()
			m.state.Mu.Unlock()
			m.packetScroll = 0
			m.alertScroll = 0
			m.protoScroll = 0
			m.talkerScroll = 0
			m.sparkScroll = 0
			m.viewOffset = 0

		case "tab":
			m.focused = (m.focused + 1) % panelCount
		case "shift+tab":
			m.focused = (m.focused - 1 + panelCount) % panelCount

		case "up", "k":
			m.scrollFocused(-1)
		case "down", "j":
			m.scrollFocused(1)

		case "pgup":
			m.scrollFocused(-5)
		case "pgdown":
			m.scrollFocused(5)

		// Global vertical pan — scroll the whole rendered view up/down.
		// Useful when the terminal is too short to show all sections.
		case "[":
			if m.viewOffset > 0 {
				m.viewOffset--
			}
		case "]":
			m.viewOffset++
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		// Clamp viewOffset so we don't end up stranded past the bottom
		// (the exact max is computed in View, but a rough reset is safe).
		m.viewOffset = 0

	case tickMsg:
		return m, tick()
	}

	return m, nil
}

// scrollFocused adjusts the scroll offset of the currently focused panel.
func (m *Model) scrollFocused(delta int) {
	switch m.focused {
	case panelPackets:
		m.packetScroll = max(0, m.packetScroll+delta)
	case panelAlerts:
		m.alertScroll = max(0, m.alertScroll+delta)
	case panelProto:
		m.protoScroll = max(0, m.protoScroll+delta)
	case panelTalkers:
		m.talkerScroll = max(0, m.talkerScroll+delta)
	case panelSpark:
		m.sparkScroll = max(0, m.sparkScroll+delta)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Layout helpers
// ─────────────────────────────────────────────────────────────────────────────

// computeLayout returns lipgloss INNER heights for the three panel rows.
// Each panel renders as (inner + 2) terminal rows (border top + bottom).
// Together with the 1-row status bar the total must equal m.height:
//   (topInner+2) + (midInner+2) + (sparkInner+2) + 1 == m.height
// => topInner + midInner + sparkInner == m.height - 7
func (m Model) computeLayout() (topInner, midInner, sparkInner int) {
	// Terminal rows available for inner content across all three panels.
	// Subtract 6 for the three pairs of border rows, 1 for the status bar.
	available := m.height - 6 - statusH
	if available < minTopInner+minMidInner+minSparkInner {
		available = minTopInner + minMidInner + minSparkInner
	}

	// Ideal proportions: top 40%, mid 40%, spark 20%
	topInner   = available * 2 / 5
	midInner   = available * 2 / 5
	sparkInner = available - topInner - midInner

	// Enforce minimums, borrowing from larger sections first.
	if sparkInner < minSparkInner {
		deficit := minSparkInner - sparkInner
		midInner -= deficit
		sparkInner = minSparkInner
	}
	if midInner < minMidInner {
		deficit := minMidInner - midInner
		topInner -= deficit
		midInner = minMidInner
	}
	if topInner < minTopInner {
		topInner = minTopInner
	}
	return
}

// ─────────────────────────────────────────────────────────────────────────────
// View
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) View() string {
	m.state.Mu.RLock()
	defer m.state.Mu.RUnlock()

	halfW := m.width/2 - 2
	topInner, midInner, sparkInner := m.computeLayout()

	topLeft := m.packetPanel(halfW, topInner)
	topRight := m.alertPanel(halfW, topInner)
	botLeft := m.protoPanel(halfW, midInner)
	botRight := m.talkerPanel(halfW, midInner)
	sparkRow := m.sparkPanel(m.width-4, sparkInner)
	status := m.statusBar()

	top := lipgloss.JoinHorizontal(lipgloss.Top, topLeft, topRight)
	bot := lipgloss.JoinHorizontal(lipgloss.Top, botLeft, botRight)
	full := lipgloss.JoinVertical(lipgloss.Left, top, bot, sparkRow, status)

	// Viewport: slice the rendered output to exactly m.height lines,
	// starting at viewOffset. viewOffset is clamped so we never show
	// blank space at the bottom.
	lines := strings.Split(full, "\n")
	contentH := len(lines)

	maxOffset := contentH - m.height
	if maxOffset < 0 {
		maxOffset = 0
	}
	if m.viewOffset > maxOffset {
		// Clamp without mutating — Update() will reset on next resize anyway.
		m.viewOffset = maxOffset
	}

	start := m.viewOffset
	end := start + m.height
	if end > contentH {
		end = contentH
	}
	visible := lines[start:end]

	// Pad if content is shorter than terminal (small terminal with minimums)
	for len(visible) < m.height {
		visible = append(visible, "")
	}

	return strings.Join(visible, "\n")
}

// ─────────────────────────────────────────────────────────────────────────────
// panelBorder / titleFor helpers
// ─────────────────────────────────────────────────────────────────────────────

// panelBorder returns a styled border sized to the given lipgloss INNER height.
// The caller passes inner heights from computeLayout directly.
func (m Model) panelBorder(p panel, w, inner int) lipgloss.Style {
	if inner < 1 {
		inner = 1
	}
	if m.focused == p {
		return focusedPanelStyle.Width(w).Height(inner)
	}
	return panelStyle.Width(w).Height(inner)
}

func (m Model) titleFor(p panel, label string) string {
	if m.focused == p {
		return focusedTitleStyle.Render("▶ " + label)
	}
	return titleStyle.Render(label)
}

// ─────────────────────────────────────────────────────────────────────────────
// Panel: Live Packet Feed
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) packetPanel(w, h int) string {
	innerW := w - 4
	contentH := h - 1 // h is lipgloss inner height; subtract 1 for the title row

	title := m.titleFor(panelPackets, "📡 Live Packet Feed")
	lines := make([]string, 0, contentH)

	pkts := m.state.Packets
	start := len(pkts) - 1 - m.packetScroll
	for i := start; i >= 0 && len(lines) < contentH; i-- {
		lines = append(lines, formatPacketLine(pkts[i], innerW))
	}

	content := title + "\n" + strings.Join(lines, "\n")
	return m.panelBorder(panelPackets, w, h).Render(content)
}

func formatPacketLine(p PacketEntry, maxW int) string {
	ts := dimStyle.Render(p.Time.Format("15:04:05.000"))

	var protoRend string
	switch p.Proto {
	case "TCP":
		protoRend = protoTCP.Render(fmt.Sprintf("%-4s", p.Proto))
	case "UDP":
		protoRend = protoUDP.Render(fmt.Sprintf("%-4s", p.Proto))
	case "DNS":
		protoRend = protoDNS.Render(fmt.Sprintf("%-4s", p.Proto))
	case "ARP":
		protoRend = protoARP.Render(fmt.Sprintf("%-4s", p.Proto))
	default:
		protoRend = protoICMP.Render(fmt.Sprintf("%-4s", p.Proto))
	}

	src := fmt.Sprintf("%s:%d", p.SrcIP, p.SrcPort)
	dst := fmt.Sprintf("%s:%d", p.DstIP, p.DstPort)
	if p.SrcPort == 0 {
		src = p.SrcIP
	}
	if p.DstPort == 0 {
		dst = p.DstIP
	}

	flow := fmt.Sprintf("%-21s → %-21s", src, dst)
	flags := dimStyle.Render(fmt.Sprintf("[%-3s]", p.Flags))
	geo := ""
	if p.GeoTag != "" {
		geo = " " + geoStyle.Render(p.GeoTag)
	}

	line := fmt.Sprintf("%s %s %s %s%s", ts, protoRend, flow, flags, geo)
	return truncateLine(line, maxW)
}

// ─────────────────────────────────────────────────────────────────────────────
// Panel: Alert Feed
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) alertPanel(w, h int) string {
	contentH := h - 1 // h is lipgloss inner height; subtract 1 for the title row

	title := m.titleFor(panelAlerts, "🚨 Alert Feed")
	lines := make([]string, 0, contentH)

	alerts := m.state.Alerts
	start := len(alerts) - 1 - m.alertScroll
	for i := start; i >= 0 && len(lines) < contentH; i-- {
		lines = append(lines, formatAlertLine(alerts[i], w-4))
	}
	if len(lines) == 0 {
		lines = append(lines, infoStyle.Render("  No alerts yet"))
	}

	content := title + "\n" + strings.Join(lines, "\n")
	return m.panelBorder(panelAlerts, w, h).Render(content)
}

func formatAlertLine(a *detection.Alert, maxW int) string {
	ts := dimStyle.Render(a.Time.Format("15:04:05"))

	var sevStyle lipgloss.Style
	var icon string
	switch a.Severity {
	case "CRITICAL":
		sevStyle, icon = critStyle, "🔴"
	case "HIGH":
		sevStyle, icon = highStyle, "🚨"
	case "MEDIUM":
		sevStyle, icon = medStyle, "⚠️ "
	case "LOW":
		sevStyle, icon = lowStyle, "🔵"
	default:
		sevStyle, icon = infoStyle, "ℹ️ "
	}

	sev := sevStyle.Render(fmt.Sprintf("%-8s", a.Severity))
	src := ""
	if a.SourceIP != "" {
		src = dimStyle.Render(" [" + a.SourceIP + "]")
	}

	line := fmt.Sprintf("%s %s %s %s%s%s", ts, icon, sev, a.Type, src, " "+a.Message)
	return truncateLine(line, maxW)
}

// ─────────────────────────────────────────────────────────────────────────────
// Panel: Protocol Breakdown
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) protoPanel(w, h int) string {
	title := m.titleFor(panelProto, "📊 Protocol Breakdown")

	pc := m.state.Proto
	total := pc.Total()
	if total == 0 {
		total = 1
	}

	barW := w - 20

	rows := []struct {
		label string
		count uint64
		style lipgloss.Style
	}{
		{"TCP ", pc.TCP, protoTCP},
		{"UDP ", pc.UDP, protoUDP},
		{"DNS ", pc.DNS, protoDNS},
		{"ARP ", pc.ARP, protoARP},
		{"ICMP", pc.ICMP, protoICMP},
	}

	allRows := []string{title}
	for _, r := range rows {
		pct := float64(r.count) / float64(total)
		filled := int(pct * float64(barW))
		bar := strings.Repeat("█", filled) + strings.Repeat("░", barW-filled)
		label := r.style.Render(r.label)
		countStr := dimStyle.Render(fmt.Sprintf("%7d  %5.1f%%", r.count, pct*100))
		allRows = append(allRows, fmt.Sprintf("%s %s %s", label, barStyle.Render(bar), countStr))
	}
	allRows = append(allRows, "")
	allRows = append(allRows, dimStyle.Render(fmt.Sprintf("Total: %d packets", pc.Total())))

	// h is lipgloss inner height; all rows including title fit within h
	start := m.protoScroll
	if start >= len(allRows) {
		start = max(0, len(allRows)-1)
	}
	visible := allRows[start:]
	if len(visible) > h {
		visible = visible[:h]
	}

	return m.panelBorder(panelProto, w, h).Render(strings.Join(visible, "\n"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Panel: Top Talkers
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) talkerPanel(w, h int) string {
	title := m.titleFor(panelTalkers, "🔥 Top Talkers")

	talkers := m.state.TopTalkers(MaxTalkers)

	header := headerStyle.Render(fmt.Sprintf("  %-18s %-8s %-10s  %s", "IP", "Packets", "Bytes", "Geo"))
	allRows := []string{title, header, strings.Repeat("─", w-6)}

	for i, t := range talkers {
		geo := ""
		if t.GeoTag != "" {
			geo = geoStyle.Render(t.GeoTag)
		} else {
			geo = dimStyle.Render("private/local")
		}

		line := fmt.Sprintf("%s %s %s %s  %s",
			dimStyle.Render(fmt.Sprintf("%2d", i+1)),
			headerStyle.Render(fmt.Sprintf("%-18s", t.IP)),
			dimStyle.Render(fmt.Sprintf("%-8d", t.Packets)),
			dimStyle.Render(fmt.Sprintf("%-10s", humanBytes(t.Bytes))),
			geo,
		)
		allRows = append(allRows, line)
	}
	if len(talkers) == 0 {
		allRows = append(allRows, infoStyle.Render("  Waiting for traffic…"))
	}

	// h is lipgloss inner height; all rows including title fit within h
	start := m.talkerScroll
	if start >= len(allRows) {
		start = max(0, len(allRows)-1)
	}
	visible := allRows[start:]
	if len(visible) > h {
		visible = visible[:h]
	}

	return m.panelBorder(panelTalkers, w, h).Render(strings.Join(visible, "\n"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Panel: Sparkline
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) sparkPanel(w, h int) string {
	title := m.titleFor(panelSpark, "📈 Traffic Rate  (each column = 1 second)")
	innerW := w - 4
	samples := m.state.Spark

	cols := innerW
	if cols > MaxSparkSample {
		cols = MaxSparkSample
	}

	start := 0
	if len(samples) > cols {
		start = len(samples) - cols
	}
	window := samples[start:]

	var maxPkts, maxBytes uint64
	for _, s := range window {
		if s.Packets > maxPkts {
			maxPkts = s.Packets
		}
		if s.Bytes > maxBytes {
			maxBytes = s.Bytes
		}
	}
	if maxPkts == 0 {
		maxPkts = 1
	}
	if maxBytes == 0 {
		maxBytes = 1
	}

	sparks := []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

	buildLine := func(vals []uint64, maxVal uint64, style lipgloss.Style) string {
		var sb strings.Builder
		for i := len(vals); i < cols; i++ {
			sb.WriteRune(' ')
		}
		for _, v := range vals {
			idx := int(float64(v) / float64(maxVal) * float64(len(sparks)-1))
			if idx >= len(sparks) {
				idx = len(sparks) - 1
			}
			sb.WriteRune(sparks[idx])
		}
		return style.Render(sb.String())
	}

	pktVals := make([]uint64, len(window))
	byteVals := make([]uint64, len(window))
	for i, s := range window {
		pktVals[i] = s.Packets
		byteVals[i] = s.Bytes
	}

	lines := []string{
		title,
		dimStyle.Render(fmt.Sprintf("pkts/s  peak:%-6d ", maxPkts)) + buildLine(pktVals, maxPkts, protoTCP),
		dimStyle.Render(fmt.Sprintf("bytes/s peak:%-6s ", humanBytes(maxBytes))) + buildLine(byteVals, maxBytes, protoUDP),
	}

	return m.panelBorder(panelSpark, w, h).Render(strings.Join(lines, "\n"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Status bar
// ─────────────────────────────────────────────────────────────────────────────

func (m Model) statusBar() string {
	uptime := time.Since(m.state.StartTime).Round(time.Second)
	focusLabel := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214")).
		Render(fmt.Sprintf("[%s]", panelNames[m.focused]))

	left := fmt.Sprintf("  go-sentinel  uptime:%s  pkts:%d  alerts:%d  focus:%s",
		uptime, len(m.state.Packets), len(m.state.Alerts), focusLabel)
	right := "  q:quit  tab:focus  ↑↓/jk:scroll  pgup/dn:×5  []:pan  c:clear  "

	gap := m.width - lipgloss.Width(left) - len(right)
	if gap < 0 {
		gap = 0
	}

	return lipgloss.NewStyle().
		Background(lipgloss.Color("62")).
		Foreground(lipgloss.Color("230")).
		Width(m.width).
		Render(left + strings.Repeat(" ", gap) + right)
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

func humanBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fGB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func truncateLine(s string, maxW int) string {
	if len(s) > maxW*4 {
		return s[:maxW*4]
	}
	return s
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}