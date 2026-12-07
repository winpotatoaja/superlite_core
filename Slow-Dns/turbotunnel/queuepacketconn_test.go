package turbotunnel

import (
	"testing"
	"time"
)

func TestQueuePacketConnDoneClosesOnClose(t *testing.T) {
	conn := NewQueuePacketConn(DummyAddr{}, 0)
	done := conn.Done()
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-done:
	default:
		t.Fatal("Done channel was not closed")
	}
}


func TestRemoteMapCloseStopsExpiryWorker(t *testing.T) {
	m := NewRemoteMap(time.Millisecond)
	done := m.done
	m.Close()
	m.Close() // Close must be idempotent.

	select {
	case <-done:
	default:
		t.Fatal("RemoteMap expiry worker stop channel was not closed")
	}
}

func TestQueuePacketConnCloseStopsRemoteMapWorker(t *testing.T) {
	conn := NewQueuePacketConn(DummyAddr{}, time.Millisecond)
	done := conn.remotes.done
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-done:
	default:
		t.Fatal("QueuePacketConn.Close did not stop the RemoteMap expiry worker")
	}
}
