package domainrules

import (
	"errors"
	"testing"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
)

type snapshotRecorder struct {
	err error
}

func (s snapshotRecorder) PutSnapshot(string, time.Time, string, map[string]float64, int16, string) (uint64, error) {
	return 123, s.err
}

func TestPeriodicTrafficDoesNotProveMalware(t *testing.T) {
	for _, domain := range []string{"ping.archlinux.org", "www.internet.apps.samsung.com", "status.unknown.example"} {
		t.Run(domain, func(t *testing.T) {
			now := time.Now().UTC()
			s := &windowSource{t: t, from: now.Add(-Every), until: now, domains: []Sighting{{
				SubjectID: "test", Domain: domain, Count: 60, UpBytes: 6000, DownBytes: 6000,
				FirstSeen: now.Add(-Every), LastSeen: now,
			}}}
			l := NewLoop(s, func(*fedpb.AbuseSignal, string) { t.Fatal("routine requests were penalized") }, nil)
			l.mark = s.from
			l.now = func() time.Time { return now }
			l.Once()
		})
	}
	for _, domain := range []string{"ping.archlinux.org", "www.internet.apps.samsung.com"} {
		if !IsSystemNoise(domain) || IsSystemNoise(domain+".evil.example") {
			t.Fatalf("unsafe service exception for %s", domain)
		}
	}
}

func TestFindingsKeepTheSnapshotThatProducedThem(t *testing.T) {
	for _, fail := range []bool{false, true} {
		now := time.Now().UTC()
		s := &windowSource{t: t, from: now.Add(-Every), until: now, domains: []Sighting{{
			SubjectID: "test", Domain: "best-cvvshop.example", Count: 1, LastSeen: now,
		}}}
		l := NewLoop(s, func(*fedpb.AbuseSignal, string) { t.Fatal("snapshot correlation was discarded") }, nil)
		l.mark = s.from
		l.now = func() time.Time { return now }
		r := snapshotRecorder{}
		if fail {
			r.err = errors.New("database unavailable")
		}
		l.SetRecorder(r)
		accused := false
		l.SetSnapshotAccuser(func(signal *fedpb.AbuseSignal, id uint64) {
			if id != 123 || signal.Kind != fedpb.AbuseKind_ABUSE_KIND_MALWARE {
				t.Fatal("wrong evidence link")
			}
			accused = true
		})
		l.Once()
		if accused == fail {
			t.Fatalf("accused=%v after recording error=%v", accused, fail)
		}
	}
}
