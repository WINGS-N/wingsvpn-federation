package oracle

import (
	"errors"
	"testing"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
)

type amnestySink struct {
	forgetfulSink
	rows []Amnesty
	err  error
}

func (s *amnestySink) Amnesties(time.Time) ([]Amnesty, error) { return s.rows, s.err }

func TestOperatorAmnestyOnlyCancelsItsClassAndInterval(t *testing.T) {
	now := time.Now().UTC()
	a := Amnesty{ID: "case-1", SubjectID: "user-a", Kind: fedpb.AbuseKind_ABUSE_KIND_PORT_SCAN,
		From: now.Add(-time.Hour), To: now.Add(-time.Minute), Actor: "operator", Reason: "false positive"}
	sink := &amnestySink{rows: []Amnesty{a}}
	j := NewJudge(NewRulesScorer())
	j.SetSink(sink)
	inside := Signal{ClientID: "user-a", Kind: a.Kind, Count: 33, Observed: now.Add(-30 * time.Minute)}
	j.Observe(inside)
	j.Observe(Signal{ClientID: "user-a", Kind: fedpb.AbuseKind_ABUSE_KIND_UPLOAD_HEAVY, Count: 1, Observed: inside.Observed})
	j.Observe(Signal{ClientID: "user-b", Kind: a.Kind, Count: 33, Observed: inside.Observed})
	if err := j.SyncAmnesties(); err != nil {
		t.Fatal(err)
	}
	if len(j.Features("user-a")) != 1 || len(j.Features("user-b")) != 1 {
		t.Fatal("amnesty affected unrelated evidence")
	}
	j.Observe(inside)
	if len(j.Features("user-a")) != 1 {
		t.Fatal("replayed signal revived a forgiven penalty")
	}
	j.Observe(Signal{ClientID: "user-a", Kind: a.Kind, Count: 1, Observed: now})
	if len(j.Features("user-a")) != 2 {
		t.Fatal("amnesty granted immunity to future violations")
	}
	sink.err = errors.New("database unavailable")
	if err := j.SyncAmnesties(); err == nil {
		t.Fatal("failed refresh reported success")
	}
	j.Observe(inside)
	if len(j.Features("user-a")) != 2 {
		t.Fatal("failed refresh discarded the durable amnesty")
	}
}

func TestAmnestyRejectsFutureImmunity(t *testing.T) {
	now := time.Now()
	a := Amnesty{ID: "test", SubjectID: "user", Kind: fedpb.AbuseKind_ABUSE_KIND_PORT_SCAN,
		From: now.Add(-time.Hour), To: now.Add(time.Hour), Actor: "operator", Reason: "reason"}
	if a.Validate(now) == nil {
		t.Fatal("future immunity accepted")
	}
}
