package turbotunnel

import "testing"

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
