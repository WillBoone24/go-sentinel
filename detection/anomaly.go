package detection

import (
	"fmt"
	"sync"
	"time"

	"gosentinel/parser"
)

type AnomalyConfig struct {
	SigmaThreshold      float64
	ProtoShiftThreshold float64
	EvalWindow          time.Duration
}

func DefaultAnomalyConfig() AnomalyConfig {
	return AnomalyConfig{
		SigmaThreshold:      3.0,
		ProtoShiftThreshold: 0.20,
		EvalWindow:          5 * time.Second,
	}
}

type AnomalyDetector struct {
	mu       sync.Mutex
	baseline *BaselineSnapshot
	cfg      AnomalyConfig

	windowBuckets map[time.Time]protoBucket

	// Prevent repeated alerts for the same newly-seen protocol.
	alertedProtocols map[string]bool
}

type protoBucket struct {
	total  uint64
	protos map[string]uint64
}

func NewAnomalyDetector(
	snap *BaselineSnapshot,
	cfg AnomalyConfig,
) *AnomalyDetector {

	return &AnomalyDetector{
		baseline:         snap,
		cfg:              cfg,
		windowBuckets:    make(map[time.Time]protoBucket),
		alertedProtocols: make(map[string]bool),
	}
}

func (d *AnomalyDetector) ObservePacket(
	pkt *parser.Packet,
	ts time.Time,
) {
	d.mu.Lock()
	defer d.mu.Unlock()

	sec := ts.Truncate(time.Second)

	b := d.windowBuckets[sec]

	if b.protos == nil {
		b.protos = make(map[string]uint64)
	}

	b.total++
	b.protos[classifyProto(pkt)]++

	d.windowBuckets[sec] = b
}

func (d *AnomalyDetector) ObserveARP(ts time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	sec := ts.Truncate(time.Second)

	b := d.windowBuckets[sec]

	if b.protos == nil {
		b.protos = make(map[string]uint64)
	}

	b.total++
	b.protos[ProtoARP]++

	d.windowBuckets[sec] = b
}

func (d *AnomalyDetector) Evaluate(now time.Time) []*Alert {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Prevent nil pointer panics.
	if d.baseline == nil {
		return nil
	}

	cutoff := now.Add(-d.cfg.EvalWindow).Truncate(time.Second)

	var windowTotal uint64

	protoTotals := make(map[string]uint64)

	for sec, b := range d.windowBuckets {

		if sec.Before(cutoff) {
			delete(d.windowBuckets, sec)
			continue
		}

		windowTotal += b.total

		for proto, count := range b.protos {
			protoTotals[proto] += count
		}
	}

	if windowTotal == 0 {
		return nil
	}

	var alerts []*Alert

	// ---------------------------------------------------------
	// Packet Rate Spike Detection
	// ---------------------------------------------------------

	windowSeconds := d.cfg.EvalWindow.Seconds()

	currentPPS := float64(windowTotal) / windowSeconds

	upperBound :=
		d.baseline.MeanPPS +
			d.cfg.SigmaThreshold*d.baseline.StddevPPS

	if d.baseline.MeanPPS > 0 &&
		currentPPS > upperBound {

		alerts = append(alerts, &Alert{
			Severity: SeverityHigh,
			Type:     "ANOMALY_RATE_SPIKE",
			Message: fmt.Sprintf(
				"packet rate %.1f pps exceeds baseline mean %.1f + %.0fσ (upper=%.1f pps)",
				currentPPS,
				d.baseline.MeanPPS,
				d.cfg.SigmaThreshold,
				upperBound,
			),
		})
	}

	// ---------------------------------------------------------
	// Protocol Shift / New Protocol Detection
	// ---------------------------------------------------------

	for proto, count := range protoTotals {

		liveShare := float64(count) / float64(windowTotal)

		baseShare, inBaseline :=
			d.baseline.ProtocolShare[proto]

		// New protocol
		if !inBaseline {

			if !d.alertedProtocols[proto] {

				alerts = append(alerts, &Alert{
					Severity: SeverityHigh,
					Type:     "ANOMALY_NEW_PROTOCOL",
					Message: fmt.Sprintf(
						"protocol %s not present in baseline (%.1f%% of current window)",
						proto,
						liveShare*100,
					),
				})

				d.alertedProtocols[proto] = true
			}

			continue
		}

		shift := liveShare - baseShare

		if shift < 0 {
			shift = -shift
		}

		if shift >= d.cfg.ProtoShiftThreshold {

			severity := SeverityMedium

			if shift >= 0.40 {
				severity = SeverityHigh
			}

			alerts = append(alerts, &Alert{
				Severity: severity,
				Type:     "ANOMALY_PROTO_SHIFT",
				Message: fmt.Sprintf(
					"protocol %s share shifted %.1f pp (baseline=%.1f%% live=%.1f%%)",
					proto,
					shift*100,
					baseShare*100,
					liveShare*100,
				),
			})
		}
	}

	return alerts
}
