package noise

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestReadKeyAcceptsWindowsCRLF(t *testing.T) {
	input := strings.Repeat("01", KeyLen) + "\r\n"
	key, err := ReadKey(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ReadKey rejected a CRLF-terminated key: %v", err)
	}
	if len(key) != KeyLen {
		t.Fatalf("key length = %d, want %d", len(key), KeyLen)
	}
	for i, value := range key {
		if value != 1 {
			t.Fatalf("key byte %d = %02x, want 01", i, value)
		}
	}
}


func TestSocketCloseUnblocksReceiveWorker(t *testing.T) {
	serverPrivkey, err := GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}

	clientRaw, serverRaw := net.Pipe()
	type handshakeResult struct {
		conn io.ReadWriteCloser
		err  error
	}
	serverResult := make(chan handshakeResult, 1)
	go func() {
		conn, err := NewServer(serverRaw, serverPrivkey)
		serverResult <- handshakeResult{conn: conn, err: err}
	}()

	clientConn, err := NewClient(clientRaw, PubkeyFromPrivkey(serverPrivkey))
	if err != nil {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		t.Fatalf("Noise client handshake: %v", err)
	}
	clientSocket, ok := clientConn.(*socket)
	if !ok {
		t.Fatal("Noise client did not return a socket")
	}

	var serverConn io.ReadWriteCloser
	select {
	case result := <-serverResult:
		if result.err != nil {
			_ = clientConn.Close()
			t.Fatalf("Noise server handshake: %v", result.err)
		}
		serverConn = result.conn
	case <-time.After(2 * time.Second):
		_ = clientConn.Close()
		_ = serverRaw.Close()
		t.Fatal("Noise server handshake did not finish")
	}
	defer serverConn.Close()

	writeDone := make(chan error, 1)
	go func() {
		_, err := serverConn.Write([]byte("pending plaintext"))
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write Noise payload: %v", err)
		}
	case <-time.After(2 * time.Second):
		_ = clientConn.Close()
		t.Fatal("Noise receive worker did not consume the encrypted frame")
	}

	// No call to clientConn.Read has consumed the plaintext. The background
	// worker may therefore be blocked in PipeWriter.Write when Close begins.
	if err := clientConn.Close(); err != nil {
		t.Fatalf("close Noise socket: %v", err)
	}

	select {
	case <-clientSocket.recvDone:
	case <-time.After(time.Second):
		t.Fatal("Noise receive worker remained blocked after Close")
	}

	if _, err := clientConn.Read(make([]byte, 1)); err == nil {
		t.Fatal("Read after Close unexpectedly succeeded")
	}
}
