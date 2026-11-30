package leader

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func TestConnectionsFenceExistingAndNewRPCs(t *testing.T) {
	fence := NewConnections(false)
	var clients []healthpb.HealthClient
	for range 2 {
		ln, err := fence.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := grpc.NewServer()
		healthpb.RegisterHealthServer(srv, health.NewServer())
		t.Cleanup(srv.Stop)
		go func() { _ = srv.Serve(ln) }()
		conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		clients = append(clients, healthpb.NewHealthClient(conn))
	}
	check := func(client healthpb.HealthClient, timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_, err := client.Check(ctx, &healthpb.HealthCheckRequest{}, grpc.WaitForReady(true))
		return err
	}
	if err := check(clients[0], 100*time.Millisecond); err == nil {
		t.Fatal("standby served an RPC before promotion")
	}
	fence.SetLeading(true)
	for _, client := range clients {
		if err := check(client, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := clients[0].Watch(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	fence.SetLeading(false)
	if _, err := stream.Recv(); err == nil {
		t.Fatal("former leader kept its stream open")
	}
	for _, client := range clients {
		if err := check(client, 100*time.Millisecond); err == nil {
			t.Fatal("former leader still served an RPC")
		}
	}
	fence.SetLeading(true)
	for _, client := range clients {
		if err := check(client, 5*time.Second); err != nil {
			t.Fatalf("connection did not recover after promotion: %v", err)
		}
	}
}
