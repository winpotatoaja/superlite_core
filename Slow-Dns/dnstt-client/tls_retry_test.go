package main

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLSPacketConnRetriesInitialDialFailures(t *testing.T) {
	var attempts atomic.Int32
	remoteConn := make(chan net.Conn, 1)

	pc, err := NewTLSPacketConn("resolver.example:853", func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" {
			t.Fatalf("dial network = %q, want tcp", network)
		}
		if addr != "resolver.example:853" {
			t.Fatalf("dial address = %q", addr)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if attempts.Add(1) < 3 {
			return nil, errors.New("temporary initial dial failure")
		}
		client, server := net.Pipe()
		remoteConn <- server
		return client, nil
	})
	if err != nil {
		t.Fatalf("NewTLSPacketConn did not recover from transient initial failures: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("initial dial attempts = %d, want 3", got)
	}

	remote := <-remoteConn
	defer remote.Close()
	if err := pc.Close(); err != nil {
		t.Fatalf("close DoT packet connection: %v", err)
	}
}

func TestDoTDialRetryStopsWhenContextIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()

	started := time.Now()
	_, err := dialWithRetry(ctx, func(context.Context) (net.Conn, error) {
		return nil, errors.New("resolver unavailable")
	}, "test DoT dial")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dialWithRetry error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 400*time.Millisecond {
		t.Fatalf("canceled retry took %s; want it to stop before the 500ms backoff", elapsed)
	}
}
