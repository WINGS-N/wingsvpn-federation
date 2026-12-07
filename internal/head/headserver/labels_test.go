package headserver

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	headpb "wingsnet.org/federation/gen/headpb"
)

type testLabels struct{ judged bool }

func (*testLabels) Page(int, int, bool) ([]LabelRow, int, error) { return nil, 0, nil }
func (*testLabels) Counts() (int, int, error)                    { return 0, 0, nil }
func (l *testLabels) Judge(uint64, int16) error                  { l.judged = true; return nil }

func TestLabelValidationCannotWrapToClean(t *testing.T) {
	for _, value := range []int32{65536, -65536, 65537, -65537} {
		store := &testLabels{}
		s := &Server{}
		s.SetLabels(store)
		_, err := s.SetOracleLabel(context.Background(), &headpb.SetOracleLabelRequest{Id: 1, Label: value})
		if status.Code(err) != codes.InvalidArgument || store.judged {
			t.Fatalf("label %d reached the review store: %v", value, err)
		}
	}
}
