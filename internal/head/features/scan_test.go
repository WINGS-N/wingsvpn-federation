package features

import (
	"testing"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
)

func TestPortDiversityNeedsEvidenceOfScanning(t *testing.T) {
	cases := []struct {
		name string
		v    Vector
		want bool
	}{
		{"reported false positive", Vector{Window: 10 * time.Minute, Requests: 4933, PortsTouched: 33,
			BytesPerRequest: 377793.564, LongLivedShare: 0.60896, SpreadHours: 43.6236}, false},
		{"normal traffic in a short window", Vector{Window: 10 * time.Minute, Requests: 4933, PortsTouched: 33,
			BytesPerRequest: 377793.564, LongLivedShare: 0.60896}, false},
		{"small long-lived sessions", Vector{Window: 10 * time.Minute, Requests: 100, PortsTouched: 33,
			BytesPerRequest: 500, LongLivedShare: 0.5}, false},
		{"tiny exchanges across days", Vector{Window: 10 * time.Minute, Requests: 100, PortsTouched: 33,
			BytesPerRequest: 500, SpreadHours: 43}, false},
		{"unbounded window", Vector{Requests: 100, PortsTouched: 33, BytesPerRequest: 500}, false},
		{"port scan burst", Vector{Window: 10 * time.Minute, Requests: 100, PortsTouched: 33,
			BytesPerRequest: 500, SpreadHours: 0.1}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := kinds(Judge(tc.v))[fedpb.AbuseKind_ABUSE_KIND_PORT_SCAN]; got != tc.want {
				t.Fatalf("scan=%v, want %v", got, tc.want)
			}
		})
	}
}
