package main

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc"
)

type fakeWorkloadAPIBundleServer struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	initialCRLs [][]byte
	updates     chan [][]byte
}

func (server *fakeWorkloadAPIBundleServer) FetchX509Bundles(
	_ *workload.X509BundlesRequest,
	stream grpc.ServerStreamingServer[workload.X509BundlesResponse],
) error {
	incoming, ok := metadata.FromIncomingContext(stream.Context())
	values := incoming.Get("workload.spiffe.io")
	if !ok || len(values) != 1 || values[0] != "true" {
		return status.Error(codes.PermissionDenied, "missing required workload.spiffe.io metadata")
	}
	if err := stream.Send(&workload.X509BundlesResponse{Crl: server.initialCRLs}); err != nil {
		return err
	}
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case update, ok := <-server.updates:
			if !ok {
				return nil
			}
			if err := stream.Send(&workload.X509BundlesResponse{Crl: update}); err != nil {
				return err
			}
		}
	}
}

func waitForCRLState(t *testing.T, cache *peerCRLCache, wantNumber string, wantError bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		crls, err := cache.snapshot()
		if wantError {
			if err != nil {
				return
			}
		} else if err == nil && len(crls) == 1 && crls[0].Number.String() == wantNumber {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	crls, err := cache.snapshot()
	t.Fatalf("CRL cache did not reach expected state number=%q error=%v; got count=%d err=%v",
		wantNumber, wantError, len(crls), err)
}

func TestNativeWorkloadAPIStreamUpdatesAndInvalidatesCRLs(t *testing.T) {
	fixture := newPeerCRLFixture(t)
	first := fixture.makeCRL(t, 10)
	second := fixture.makeCRL(t, 11)
	updates := make(chan [][]byte, 2)
	service := &fakeWorkloadAPIBundleServer{
		initialCRLs: [][]byte{first.Raw},
		updates:     updates,
	}

	socketPath := filepath.Join(t.TempDir(), "workload-api.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(server, service)
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	defer func() {
		server.Stop()
		_ = listener.Close()
		select {
		case <-serverDone:
		case <-time.After(time.Second):
			t.Error("fake Workload API gRPC server did not stop")
		}
	}()

	cache, stop, err := startWorkloadAPICRLStream(context.Background(), socketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("native Workload API source did not accept initial CRLs: %v", err)
	}
	defer stop()
	waitForCRLState(t, cache, "10", false)

	updates <- [][]byte{second.Raw}
	waitForCRLState(t, cache, "11", false)

	// An empty Workload API update is an explicit revocation-data outage.
	// It must clear the prior snapshot, not leave the last clean CRLs cached.
	updates <- nil
	waitForCRLState(t, cache, "", true)
	if _, err := cache.snapshot(); err == nil {
		t.Fatal("empty Workload API update left a stale CRL snapshot available")
	}

	// A later valid update restores readiness; a malformed update clears it
	// again rather than preserving the previous usable snapshot.
	updates <- [][]byte{first.Raw}
	waitForCRLState(t, cache, "10", false)
	updates <- [][]byte{[]byte("not a DER CRL")}
	waitForCRLState(t, cache, "", true)

	// A stream disconnect is also an immediate fail-closed state transition.
	updates <- [][]byte{second.Raw}
	waitForCRLState(t, cache, "11", false)
	server.Stop()
	_ = listener.Close()
	waitForCRLState(t, cache, "", true)
}

func TestNativeWorkloadAPIStreamFailsStartupWithoutInitialCRLs(t *testing.T) {
	updates := make(chan [][]byte)
	service := &fakeWorkloadAPIBundleServer{updates: updates}
	socketPath := filepath.Join(t.TempDir(), "workload-api-empty.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(server, service)
	go func() { _ = server.Serve(listener) }()
	defer func() {
		server.Stop()
		_ = listener.Close()
	}()

	_, stop, err := startWorkloadAPICRLStream(context.Background(), socketPath, 2*time.Second)
	if stop != nil {
		stop()
	}
	if err == nil {
		t.Fatal("native Workload API CRL source started without an initial CRL set")
	}
}
