package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	fedpb "wingsnet.org/federation/gen/fedpb"
	"wingsnet.org/federation/internal/head/oracle"
	"wingsnet.org/federation/internal/head/pgstore"
)

func runAmnesty(args []string) error {
	fs := newFlagSet("amnesty")
	dsn := fs.String("dsn", os.Getenv("WINGSV_FED_DSN"), "postgres dsn, defaults to WINGSV_FED_DSN")
	id := fs.String("id", "", "unique audit id, safe to retry")
	subject := fs.String("subject", "", "subject receiving amnesty")
	kind := fs.String("kind", "", "signal class, for example PORT_SCAN")
	from := fs.String("from", "", "inclusive start in RFC3339")
	to := fs.String("to", "", "inclusive end in RFC3339")
	actor := fs.String("actor", "", "operator granting amnesty")
	reason := fs.String("reason", "", "reason for cancelling the accusations")
	if err := fs.Parse(args); err != nil {
		return err
	}
	start, err := time.Parse(time.RFC3339Nano, *from)
	if err != nil {
		return fmt.Errorf("invalid -from: %w", err)
	}
	end, err := time.Parse(time.RFC3339Nano, *to)
	if err != nil {
		return fmt.Errorf("invalid -to: %w", err)
	}
	class, ok := fedpb.AbuseKind_value["ABUSE_KIND_"+strings.TrimPrefix(*kind, "ABUSE_KIND_")]
	if !ok {
		return fmt.Errorf("unknown signal class %q", *kind)
	}
	a := oracle.Amnesty{ID: *id, SubjectID: *subject, Kind: fedpb.AbuseKind(class),
		From: start, To: end, Actor: *actor, Reason: *reason}
	if err := a.Validate(time.Now()); err != nil {
		return err
	}
	if *dsn == "" {
		return fmt.Errorf("amnesty requires -dsn or WINGSV_FED_DSN")
	}
	db, err := pgstore.Open(*dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	granted, err := pgstore.NewOracleStore(db.Gorm()).GrantAmnesty(a)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(granted)
}
