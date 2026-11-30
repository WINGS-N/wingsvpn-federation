package main

import (
	"io"
	"net/http"
	"testing"
	"time"

	"wingsnet.org/federation/internal/head/leader"
)

func TestStandbyKeepsReadinessButRefusesSubscriptions(t *testing.T) {
	fence := leader.NewConnections(false)
	srv, err := startSubscriptions("127.0.0.1:0", nil, "", "", nil, nil, nil, nil, fence)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client := &http.Client{Timeout: time.Second}
	t.Cleanup(client.CloseIdleConnections)
	check := func(path string, want int) {
		t.Helper()
		res, err := client.Get("http://" + srv.Addr + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s returned %d, want %d", path, res.StatusCode, want)
		}
	}
	check("/readyz", http.StatusOK)
	check("/sub/test", http.StatusServiceUnavailable)
	fence.SetLeading(true)
	check("/fed/join.sh", http.StatusOK)
	fence.SetLeading(false)
	check("/fed/join.sh", http.StatusServiceUnavailable)
	check("/readyz", http.StatusOK)
}
