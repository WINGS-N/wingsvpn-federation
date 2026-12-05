package pgstore

import (
	"testing"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
	"wingsnet.org/federation/internal/head/oracle"
)

func TestAmnestySurvivesRestoreWithoutDeletingEvidence(t *testing.T) {
	db := testDB(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	store := NewOracleStore(db.gdb)
	a := oracle.Amnesty{ID: t.Name(), SubjectID: "amnesty-test", Kind: fedpb.AbuseKind_ABUSE_KIND_PORT_SCAN,
		From: now.Add(-time.Hour), To: now.Add(-time.Minute), Actor: "test-operator", Reason: "false positive"}
	t.Cleanup(func() {
		db.gdb.Where("id = ?", a.ID).Delete(&OracleAmnesty{})
		db.gdb.Where("profile_id IN ?", []string{a.SubjectID, "amnesty-other"}).Delete(&AbuseSignal{})
		db.gdb.Where("subject_id = ?", a.SubjectID).Delete(&FeatureSnapshot{})
	})
	for _, s := range []oracle.Signal{
		{ClientID: a.SubjectID, Kind: a.Kind, Count: 33, Observed: now.Add(-30 * time.Minute)},
		{ClientID: "amnesty-other", Kind: a.Kind, Count: 33, Observed: now.Add(-30 * time.Minute)},
		{ClientID: a.SubjectID, Kind: fedpb.AbuseKind_ABUSE_KIND_UPLOAD_HEAVY, Count: 1, Observed: now.Add(-30 * time.Minute)},
		{ClientID: a.SubjectID, Kind: a.Kind, Count: 1, Observed: now},
	} {
		if err := store.Signal(s); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := FeatureSnapshot{At: now.Add(-30 * time.Minute), SubjectID: a.SubjectID, Payload: []byte{}, Label: 1, LabelBy: "rules"}
	if err := db.gdb.Create(&snapshot).Error; err != nil {
		t.Fatal(err)
	}
	row, err := store.GrantAmnesty(a)
	if err != nil {
		t.Fatal(err)
	}
	if row.Signals != 1 || row.InvalidatedLabels != 1 {
		t.Fatalf("unexpected audit: %+v", row)
	}
	if err := db.gdb.First(&snapshot, snapshot.ID).Error; err != nil {
		t.Fatal(err)
	}
	if snapshot.Label != -1 || snapshot.LabelBy != "amnesty" || snapshot.LabelWhy != a.Reason {
		t.Fatalf("training label not invalidated: %+v", snapshot)
	}
	if err := NewMLStore(db.gdb).SetLabelWhy(map[uint64]string{snapshot.ID: "automatic retry"}, 1, "llm"); err != nil {
		t.Fatal(err)
	}
	if err := db.gdb.First(&snapshot, snapshot.ID).Error; err != nil || snapshot.Label != -1 {
		t.Fatal("automatic labelling revived the invalidated example")
	}
	if _, err := store.GrantAmnesty(a); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	a.Reason = "different request"
	if _, err := store.GrantAmnesty(a); err == nil {
		t.Fatal("audit id reused with different scope")
	}
	var evidence int64
	if err := db.gdb.Model(&AbuseSignal{}).Where("profile_id = ?", a.SubjectID).Count(&evidence).Error; err != nil {
		t.Fatal(err)
	}
	if evidence != 3 {
		t.Fatal("raw evidence was deleted")
	}
	j := oracle.NewJudge(oracle.NewRulesScorer())
	j.SetSink(store)
	if err := j.SyncAmnesties(); err != nil {
		t.Fatal(err)
	}
	if err := j.Restore(now.Add(-2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(j.Features(a.SubjectID)) != 2 || len(j.Features("amnesty-other")) != 1 {
		t.Fatal("restore did not preserve amnesty scope")
	}
}

func TestObservationQueriesShareBoundedWindow(t *testing.T) {
	db := testDB(t)
	subject := "bounded-window-test"
	t.Cleanup(func() {
		db.gdb.Where("subject_id = ?", subject).Delete(&DomainSighting{})
		db.gdb.Where("subject_id = ?", subject).Delete(&PortSighting{})
		db.gdb.Where("subject_id = ?", subject).Delete(&PrintSighting{})
	})
	from := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	until := from.Add(10 * time.Minute)
	for _, at := range []time.Time{from, from.Add(time.Minute), until, until.Add(time.Second)} {
		if err := db.gdb.Create(&DomainSighting{At: at, SubjectID: subject, Domain: "example.com", Port: 443}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.gdb.Create(&PortSighting{At: at, SubjectID: subject, Port: 443}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.gdb.Create(&PrintSighting{At: at, SubjectID: subject, JA4: "test"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	store := NewDomainStore(db.gdb, nil)
	domains, err := store.Since(from, until, 100)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := store.PortsSince(from, until, 100)
	if err != nil {
		t.Fatal(err)
	}
	prints, err := store.PrintsSince(from, until, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 2 || len(ports) != 2 || len(prints) != 2 {
		t.Fatalf("window bounds differ: domains=%d ports=%d prints=%d", len(domains), len(ports), len(prints))
	}
}
