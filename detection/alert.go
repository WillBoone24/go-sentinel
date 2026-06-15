package detection

import "time"

type Alert struct {
	Time     time.Time
	Severity string
	Type     string
	Message  string
	SourceIP string
}
