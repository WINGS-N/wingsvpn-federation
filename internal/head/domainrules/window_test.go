package domainrules

import (
	"errors"
	"testing"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
	"wingsnet.org/federation/internal/head/features"
)

type windowSource struct {
	t           *testing.T
	from, until time.Time
	domains     []Sighting
	ports       []SubjectPorts
	err         error
	reads       int
}

func (s *windowSource) check(from, until time.Time) {
	s.t.Helper()
	if !from.Equal(s.from) || !until.Equal(s.until) {
		s.t.Fatalf("unexpected window %v..%v, want %v..%v", from, until, s.from, s.until)
	}
	s.reads++
}

func (s *windowSource) Fresh(from, until time.Time, _ int) ([]Sighting, error) {
	s.check(from, until)
	return s.domains, nil
}

func (s *windowSource) FreshPorts(from, until time.Time, _ int) ([]SubjectPorts, error) {
	s.check(from, until)
	return s.ports, s.err
}

func (s *windowSource) FreshPrints(from, until time.Time, _ int) ([]SubjectPrint, error) {
	s.check(from, until)
	return nil, nil
}

func TestWindowIncludesBarePortsWithoutDomains(t *testing.T) {
	now := time.Now().UTC()
	s := &windowSource{t: t, from: now.Add(-Every), until: now}
	for port := uint32(20000); port < 20033; port++ {
		s.ports = append(s.ports, SubjectPorts{SubjectID: "test", Hit: features.PortHit{Port: port, Count: 3, UpBytes: 30}})
	}
	accused := 0
	l := NewLoop(s, func(signal *fedpb.AbuseSignal, _ string) {
		if signal.Kind == fedpb.AbuseKind_ABUSE_KIND_PORT_SCAN {
			accused++
		}
	}, nil)
	l.mark = now.Add(-48 * time.Hour)
	l.now = func() time.Time { return now }
	l.Once()
	if s.reads != 3 || accused != 1 || !l.mark.Equal(now) {
		t.Fatalf("reads=%d, accusations=%d, mark=%v", s.reads, accused, l.mark)
	}
}

func TestWindowRejectsPartialEvidence(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		now := time.Now().UTC()
		s := &windowSource{t: t, from: now.Add(-Every), until: now}
		if truncated {
			s.domains = make([]Sighting, batchLimit+1)
		} else {
			s.err = errors.New("ports unavailable")
		}
		l := NewLoop(s, func(*fedpb.AbuseSignal, string) { t.Fatal("partial evidence produced an accusation") }, nil)
		l.mark = s.from
		l.now = func() time.Time { return now }
		l.Once()
		if !truncated && !l.mark.Equal(s.from) {
			t.Fatal("failed read consumed the window")
		}
	}
}
