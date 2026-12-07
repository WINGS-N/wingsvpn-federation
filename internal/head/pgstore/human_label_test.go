package pgstore

import (
	"testing"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
	"wingsnet.org/federation/internal/head/oracle"
)

func TestCleanReviewCancelsOnlyItsSnapshotAndLegacyFindings(t *testing.T) {
	db := testDB(t)
	store := NewMLStore(db.gdb)
	judgeStore := NewOracleStore(db.gdb)
	subject := "human-review-test"
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	id, err := store.PutSnapshot(subject, at, "test", nil, 1, "rules")
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.PutSnapshot(subject, at.Add(time.Minute), "test", nil, 1, "rules")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.gdb.Where("subject_id = ?", subject).Delete(&FeatureSnapshot{})
		db.gdb.Where("subject_id = ?", subject).Delete(&OracleAmnesty{})
		db.gdb.Where("profile_id = ?", subject).Delete(&AbuseSignal{})
	})
	malware := fedpb.AbuseKind_ABUSE_KIND_MALWARE
	for _, s := range []oracle.Signal{
		{ClientID: subject, Kind: malware, Count: 25, Observed: at.Add(time.Millisecond), SnapshotID: id},
		{ClientID: subject, Kind: malware, Count: 25, Observed: at.Add(time.Millisecond), SnapshotID: other},
		{ClientID: subject, Kind: malware, Count: 16, Observed: at.Add(2 * time.Millisecond)},
		{ClientID: subject, Kind: malware, Count: 16, Observed: at.Add(2 * time.Millisecond), NodeID: "node"},
		{ClientID: subject, Kind: fedpb.AbuseKind_ABUSE_KIND_NO_DEVICE_ID, Count: 1, Observed: at.Add(2 * time.Millisecond)},
		{ClientID: subject, Kind: malware, Count: 16, Observed: at.Add(2 * time.Second)},
	} {
		if err := judgeStore.Signal(s); err != nil {
			t.Fatal(err)
		}
	}
	j := oracle.NewJudge(oracle.NewRulesScorer())
	j.SetSink(judgeStore)
	if err := j.Restore(at.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.JudgeLabel(id, 0); err != nil {
		t.Fatal(err)
	}
	if err := store.JudgeLabel(id, 0); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if err := j.SyncAmnesties(); err != nil {
		t.Fatal(err)
	}
	if len(j.Features(subject)) != 4 {
		t.Fatalf("review affected unrelated findings: %+v", j.Features(subject))
	}
	// An accusation can arrive after the owner has reviewed its snapshot
	late := oracle.Signal{ClientID: subject, Kind: malware, Count: 25, Observed: at.Add(3 * time.Second), SnapshotID: id}
	j.Observe(late)
	if len(j.Features(subject)) != 4 {
		t.Fatal("late finding revived the cleared snapshot")
	}
	loaded, err := judgeStore.Load(at.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, s := range loaded {
		if s.ClientID == subject {
			count++
		}
	}
	if count != 4 {
		t.Fatalf("restart revived cancelled evidence: %d", count)
	}
	var untouched FeatureSnapshot
	if err := db.gdb.First(&untouched, other).Error; err != nil || untouched.Label != 1 || untouched.LabelBy != "rules" {
		t.Fatal("review erased another training label")
	}
	var reviewed FeatureSnapshot
	if err := db.gdb.First(&reviewed, id).Error; err != nil || reviewed.Label != 0 || reviewed.LabelBy != "human" {
		t.Fatal("human decision was overwritten")
	}
}

func TestHumanLabelFailureIsAtomic(t *testing.T) {
	db := testDB(t)
	store := NewMLStore(db.gdb)
	id, err := store.PutSnapshot("invalid-review", time.Now().Add(time.Hour), "test", nil, 1, "rules")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.gdb.Delete(&FeatureSnapshot{}, id) })
	if err := store.JudgeLabel(id, 0); err == nil {
		t.Fatal("invalid amnesty committed")
	}
	var row FeatureSnapshot
	if err := db.gdb.First(&row, id).Error; err != nil || row.Label != 1 || row.LabelBy != "rules" {
		t.Fatal("failed amnesty left a partial review")
	}
}
