package pgstore

import (
	"time"

	"gorm.io/gorm"

	fedpb "wingsnet.org/federation/gen/fedpb"
	"wingsnet.org/federation/internal/head/oracle"
)

// OracleStore пишет наблюдения и решения судьи
type OracleStore struct {
	gdb *gorm.DB
}

// NewOracleStore оборачивает хендл gorm
func NewOracleStore(gdb *gorm.DB) *OracleStore { return &OracleStore{gdb: gdb} }

// Signal сохраняет одно наблюдение
func (o *OracleStore) Signal(s oracle.Signal) error {
	at := s.Observed
	if at.IsZero() {
		at = time.Now()
	}
	return o.gdb.Create(&AbuseSignal{
		SnapshotID: s.SnapshotID,
		At:         at,
		ProfileID:  s.ClientID,
		NodeID:     s.NodeID,
		Class:      s.Kind.String(),
		Count:      int64(s.Count),
	}).Error
}

// Decision сохраняет вердикт вместе со скорером, который его вынес
func (o *OracleStore) Decision(v oracle.Verdict) error {
	at := v.At
	if at.IsZero() {
		at = time.Now()
	}
	return o.gdb.Create(&OracleDecision{
		At:            at,
		SubjectID:     v.ClientID,
		Verdict:       v.Band.String(),
		Confidence:    int32(v.Confidence),
		ScorerVersion: v.Scorer,
	}).Error
}

// Load поднимает сигналы, накопленные с момента since
func (o *OracleStore) Load(since time.Time) ([]oracle.Signal, error) {
	var rows []AbuseSignal
	if err := o.gdb.Where("at >= ?", since).
		Where(`NOT EXISTS (SELECT 1 FROM oracle_amnesties a WHERE a.subject_id = abuse_signals.profile_id AND
            ((a.snapshot_id > 0 AND a.snapshot_id = abuse_signals.snapshot_id) OR
            (a.snapshot_id = 0 AND a.class = abuse_signals.class AND abuse_signals.at >= a."from" AND abuse_signals.at <= a."to"
            AND (NOT a.legacy_head_only OR (abuse_signals.node_id = '' AND abuse_signals.snapshot_id = 0)))))`).
		Order("at ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]oracle.Signal, 0, len(rows))
	for _, r := range rows {
		kind, ok := fedpb.AbuseKind_value[r.Class]
		if !ok {
			continue
		}
		out = append(out, oracle.Signal{
			SnapshotID: r.SnapshotID,
			ClientID:   r.ProfileID,
			NodeID:     r.NodeID,
			Kind:       fedpb.AbuseKind(kind),
			Count:      uint32(r.Count),
			Observed:   r.At,
		})
	}
	return out, nil
}

// ForgetSignals снимает наблюдения одного вида за окно.
//
// Нужно для амнистии: расписка, доехавшая из очереди, закрывает период, за
// молчание в котором участника уже наказали
func (o *OracleStore) ForgetSignals(clientID string, kind fedpb.AbuseKind, from, to time.Time) error {
	return o.gdb.
		Where("profile_id = ? AND class = ? AND at >= ? AND at <= ?", clientID, kind.String(), from, to).
		Delete(&AbuseSignal{}).Error
}
