package pgstore

import (
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	fedpb "wingsnet.org/federation/gen/fedpb"
	"wingsnet.org/federation/internal/head/oracle"
)

type OracleAmnesty struct {
	LegacyHeadOnly    bool      `gorm:"not null;default:false"`
	SnapshotID        uint64    `gorm:"not null;default:0;index"`
	ID                string    `gorm:"primaryKey"`
	At                time.Time `gorm:"not null"`
	SubjectID         string    `gorm:"not null;index"`
	Class             string    `gorm:"not null"`
	From              time.Time `gorm:"not null"`
	To                time.Time `gorm:"not null;index"`
	Actor             string    `gorm:"not null"`
	Reason            string    `gorm:"not null"`
	Signals           int64     `gorm:"not null"`
	InvalidatedLabels int64     `gorm:"not null"`
}

// GrantAmnesty keeps the evidence and audit together in a single transaction
func (o *OracleStore) GrantAmnesty(a oracle.Amnesty) (*OracleAmnesty, error) {
	a.From = a.From.UTC().Truncate(time.Microsecond)
	a.To = a.To.UTC().Truncate(time.Microsecond)
	if err := a.Validate(time.Now()); err != nil {
		return nil, err
	}
	row := OracleAmnesty{ID: a.ID, At: time.Now().UTC(), SubjectID: a.SubjectID, Class: a.Kind.String(),
		From: a.From.UTC(), To: a.To.UTC(), Actor: a.Actor, Reason: a.Reason, SnapshotID: a.SnapshotID, LegacyHeadOnly: a.LegacyHeadOnly}
	err := o.gdb.Transaction(func(tx *gorm.DB) error {
		insert := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		if insert.Error != nil {
			return insert.Error
		}
		if insert.RowsAffected == 0 {
			if err := tx.First(&row, "id = ?", a.ID).Error; err != nil {
				return err
			}
			if row.LegacyHeadOnly != a.LegacyHeadOnly || row.SnapshotID != a.SnapshotID || row.SubjectID != a.SubjectID || row.Class != a.Kind.String() || !row.From.Equal(a.From) ||
				!row.To.Equal(a.To) || row.Actor != a.Actor || row.Reason != a.Reason {
				return fmt.Errorf("amnesty id already belongs to a different request")
			}
			return nil
		}
		signals := tx.Model(&AbuseSignal{}).Where("profile_id = ?", a.SubjectID)
		if a.SnapshotID != 0 {
			signals = signals.Where("snapshot_id = ?", a.SnapshotID)
		} else {
			signals = signals.Where("class = ? AND at >= ? AND at <= ?", a.Kind.String(), a.From, a.To)
			if a.LegacyHeadOnly {
				signals = signals.Where("node_id = '' AND snapshot_id = 0")
			}
		}
		if err := signals.Count(&row.Signals).Error; err != nil {
			return err
		}
		// A cancelled accusation is not a trustworthy positive training example
		if !a.LegacyHeadOnly {
			labels := tx.Model(&FeatureSnapshot{}).Where("subject_id = ? AND label_by = ?", a.SubjectID, "rules")
			if a.SnapshotID != 0 {
				labels = labels.Where("id = ?", a.SnapshotID)
			} else {
				labels = labels.Where("at >= ? AND at <= ?", a.From, a.To)
			}
			labels = labels.Updates(map[string]any{"label": -1, "label_by": "amnesty", "label_why": a.Reason})
			if labels.Error != nil {
				return labels.Error
			}
			row.InvalidatedLabels = labels.RowsAffected
		}
		return tx.Model(&OracleAmnesty{}).Where("id = ?", row.ID).
			Updates(map[string]any{"signals": row.Signals, "invalidated_labels": row.InvalidatedLabels}).Error
	})
	return &row, err
}

func (o *OracleStore) Amnesties(since time.Time) ([]oracle.Amnesty, error) {
	var rows []OracleAmnesty
	if err := o.gdb.Where("\"to\" >= ?", since).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]oracle.Amnesty, 0, len(rows))
	for _, row := range rows {
		kind, ok := fedpb.AbuseKind_value[row.Class]
		if !ok {
			return nil, fmt.Errorf("unknown amnesty class %q", row.Class)
		}
		out = append(out, oracle.Amnesty{ID: row.ID, SubjectID: row.SubjectID, Kind: fedpb.AbuseKind(kind), SnapshotID: row.SnapshotID, LegacyHeadOnly: row.LegacyHeadOnly,
			From: row.From, To: row.To, Actor: row.Actor, Reason: row.Reason})
	}
	return out, nil
}
