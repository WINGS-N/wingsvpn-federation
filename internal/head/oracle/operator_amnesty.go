package oracle

import (
	"context"
	"fmt"
	"strings"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
)

type Amnesty struct {
	LegacyHeadOnly bool
	SnapshotID     uint64
	ID             string
	SubjectID      string
	Kind           fedpb.AbuseKind
	From           time.Time
	To             time.Time
	Actor          string
	Reason         string
}

func (a Amnesty) Validate(now time.Time) error {
	if strings.TrimSpace(a.ID) == "" || len(a.ID) > 128 || strings.TrimSpace(a.SubjectID) == "" ||
		strings.TrimSpace(a.Actor) == "" || strings.TrimSpace(a.Reason) == "" {
		return fmt.Errorf("amnesty requires id, subject, actor and reason")
	}
	if _, ok := fedpb.AbuseKind_name[int32(a.Kind)]; !ok || (a.Kind == fedpb.AbuseKind_ABUSE_KIND_UNSPECIFIED && a.SnapshotID == 0) {
		return fmt.Errorf("amnesty requires a known signal class")
	}
	if a.SnapshotID != 0 && (a.Kind != fedpb.AbuseKind_ABUSE_KIND_UNSPECIFIED || a.LegacyHeadOnly) {
		return fmt.Errorf("snapshot amnesty cannot select a signal class or legacy signals")
	}
	if a.From.IsZero() || !a.To.After(a.From) || a.To.After(now) {
		return fmt.Errorf("amnesty requires a nonempty past interval")
	}
	return nil
}

func (a Amnesty) covers(s Signal) bool {
	if a.SnapshotID != 0 {
		return a.SubjectID == s.ClientID && a.SnapshotID == s.SnapshotID
	}
	if a.LegacyHeadOnly && (s.NodeID != "" || s.SnapshotID != 0) {
		return false
	}
	return a.SubjectID == s.ClientID && a.Kind == s.Kind && !s.Observed.Before(a.From) && !s.Observed.After(a.To)
}

type AmnestySource interface {
	Amnesties(since time.Time) ([]Amnesty, error)
}

// SyncAmnesties also runs on standby, so a role change cannot revive a penalty
func (j *Judge) SyncAmnesties() error {
	j.mu.Lock()
	source, ok := j.sink.(AmnestySource)
	since := j.now().Add(-j.retain)
	j.mu.Unlock()
	if !ok {
		return nil
	}
	rows, err := source.Amnesties(since)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.amnesties = make(map[string][]Amnesty)
	for _, a := range rows {
		j.amnesties[a.SubjectID] = append(j.amnesties[a.SubjectID], a)
	}
	for subject, signals := range j.signals {
		kept := signals[:0]
		for _, s := range signals {
			if !j.forgivenLocked(s) {
				kept = append(kept, s)
			}
		}
		j.signals[subject] = kept
	}
	return nil
}

func (j *Judge) forgivenLocked(s Signal) bool {
	for _, a := range j.amnesties[s.ClientID] {
		if a.covers(s) {
			return true
		}
	}
	return false
}

func (j *Judge) RunAmnesties(ctx context.Context, log func(string, ...any)) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if err := j.SyncAmnesties(); err != nil && log != nil {
			log("oracle: could not refresh amnesties: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
