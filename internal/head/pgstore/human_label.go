package pgstore

import (
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	fedpb "wingsnet.org/federation/gen/fedpb"
	"wingsnet.org/federation/internal/head/oracle"
)

func (m *MLStore) judgeLabel(id uint64, label int16) error {
	if label < -1 || label > 1 || id == 0 {
		return fmt.Errorf("a valid snapshot id and label are required")
	}
	return m.gdb.Transaction(func(tx *gorm.DB) error {
		var snapshot FeatureSnapshot
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&snapshot, id).Error; err != nil {
			return err
		}
		if err := tx.Model(&snapshot).Updates(map[string]any{"label": label, "label_by": LabelByHuman}).Error; err != nil {
			return err
		}
		if label != 0 {
			return nil
		}
		store := NewOracleStore(tx)
		reason := fmt.Sprintf("Owner marked snapshot %d clean", id)
		caseID := fmt.Sprintf("human-clean-%d", id)
		// A snapshot can be reviewed before its last signal has been recorded
		var existing OracleAmnesty
		if err := tx.Where("id = ?", caseID).Find(&existing).Error; err != nil {
			return err
		}
		if existing.ID == "" {
			if _, err := store.GrantAmnesty(oracle.Amnesty{
				ID: caseID, SubjectID: snapshot.SubjectID, SnapshotID: id,
				From: snapshot.At, To: time.Now().UTC(), Actor: "owner-console", Reason: reason,
			}); err != nil {
				return err
			}
		}
		// Older signals have no snapshot id; only head findings immediately after
		// this snapshot are eligible, never node reports or neighbouring rounds
		var legacy []AbuseSignal
		classes := []string{
			fedpb.AbuseKind_ABUSE_KIND_MALWARE.String(), fedpb.AbuseKind_ABUSE_KIND_PORT_SCAN.String(),
			fedpb.AbuseKind_ABUSE_KIND_TORRENT.String(), fedpb.AbuseKind_ABUSE_KIND_MAIL_PORT.String(),
			fedpb.AbuseKind_ABUSE_KIND_UPLOAD_HEAVY.String(), fedpb.AbuseKind_ABUSE_KIND_CLIENT_SPREAD.String(),
			fedpb.AbuseKind_ABUSE_KIND_HIGH_FANOUT.String(),
		}
		if err := tx.Where("profile_id = ? AND snapshot_id = 0 AND node_id = '' AND at >= ? AND at < ?",
			snapshot.SubjectID, snapshot.At, snapshot.At.Add(time.Second)).Where("class IN ?", classes).Find(&legacy).Error; err != nil {
			return err
		}
		for _, signal := range legacy {
			kind, ok := fedpb.AbuseKind_value[signal.Class]
			if !ok || kind == 0 {
				return fmt.Errorf("unknown legacy signal class %q", signal.Class)
			}
			if _, err := store.GrantAmnesty(oracle.Amnesty{
				ID: fmt.Sprintf("%s-signal-%d", caseID, signal.ID), SubjectID: snapshot.SubjectID,
				LegacyHeadOnly: true,
				Kind:           fedpb.AbuseKind(kind), From: signal.At.Add(-time.Microsecond), To: signal.At.Add(time.Microsecond),
				Actor: "owner-console", Reason: reason,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
