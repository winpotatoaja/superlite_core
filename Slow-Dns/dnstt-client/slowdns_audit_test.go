package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

func makeTestKCPPush(conv, sn, ts uint32, payload []byte) []byte {
	packet := make([]byte, 24+len(payload))
	binary.LittleEndian.PutUint32(packet[0:4], conv)
	packet[4] = 81 // KCP PUSH
	binary.LittleEndian.PutUint32(packet[8:12], ts)
	binary.LittleEndian.PutUint32(packet[12:16], sn)
	binary.LittleEndian.PutUint32(packet[20:24], uint32(len(payload)))
	copy(packet[24:], payload)
	return packet
}

func TestSampleUTLSDistributionRejectsZeroTotalWeight(t *testing.T) {
	if _, err := sampleUTLSDistribution("0*Chrome"); err == nil {
		t.Fatal("expected zero-total-weight TLS distribution to return an error")
	}
}

func TestParseWeightedListTrailingBackslashReturnsError(t *testing.T) {
	_, _, err := parseWeightedList("Chrome\\")
	if err == nil {
		t.Fatal("expected an error for a trailing backslash")
	}
}

func TestHTTPcustomKCPPushKeyIgnoresRetransmissionTimestamp(t *testing.T) {
	const conv = uint32(0x12345678)
	payload := []byte("handshake")
	first := makeTestKCPPush(conv, 7, 100, payload)
	retransmission := makeTestKCPPush(conv, 7, 900, payload)

	firstKey, ok := httpCustomKCPPushKey(first, conv)
	if !ok {
		t.Fatal("first packet was not recognized as KCP PUSH")
	}
	retryKey, ok := httpCustomKCPPushKey(retransmission, conv)
	if !ok {
		t.Fatal("retransmission was not recognized as KCP PUSH")
	}
	if firstKey != retryKey {
		t.Fatalf("retransmission key changed with timestamp: %q != %q", firstKey, retryKey)
	}

	differentSequence := makeTestKCPPush(conv, 8, 900, payload)
	differentKey, ok := httpCustomKCPPushKey(differentSequence, conv)
	if !ok {
		t.Fatal("different sequence packet was not recognized as KCP PUSH")
	}
	if firstKey == differentKey {
		t.Fatal("different KCP sequence numbers must have different keys")
	}
}

func TestHTTPcustomNameCarrierRejectsNamePastRData(t *testing.T) {
	domain, err := dns.ParseName("example.com")
	if err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 64)
	rdata := []byte{5, 'x'} // Claims a 5-byte label but RDLENGTH is only 2.
	copy(wire[12:], rdata)
	rr := dns.RR{Data: rdata, RDataOffset: 12}

	if _, err := decodeHTTPcustomNameCarrier(wire, rr, httpCustomQTypeNS, domain); err == nil {
		t.Fatal("expected an error when the encoded name crosses the RDATA boundary")
	}
}

func TestHTTPcustomNameCarrierRejectsUnexpectedDomainSuffix(t *testing.T) {
	domain, err := dns.ParseName("example.com")
	if err != nil {
		t.Fatal(err)
	}
	rdata := []byte{
		8, 'M', 'F', 'R', 'G', 'G', 'Z', 'D', 'F',
		5, 'o', 't', 'h', 'e', 'r',
		3, 'n', 'e', 't',
		0,
	}
	wire := make([]byte, 12+len(rdata))
	copy(wire[12:], rdata)
	rr := dns.RR{Data: rdata, RDataOffset: 12}

	if _, err := decodeHTTPcustomNameCarrier(wire, rr, httpCustomQTypeNS, domain); err == nil {
		t.Fatal("expected an error for a target outside the configured domain")
	}
}

func TestHTTPcustomNameCarrierAllowsCompressedNameWithinRDataBounds(t *testing.T) {
	domain, err := dns.ParseName("example.com")
	if err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 64)
	// Encode a preceding question name so the compression pointer follows
	// a real earlier DNS name rather than arbitrary bytes.
	wire[5] = 1 // QDCOUNT
	questionName := []byte{
		8, 'M', 'F', 'R', 'G', 'G', 'Z', 'D', 'F',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
	}
	copy(wire[12:], questionName)
	rdataOffset := 12 + len(questionName) + 4 // QTYPE + QCLASS
	wire[rdataOffset] = 0xc0
	wire[rdataOffset+1] = 12
	rr := dns.RR{Data: []byte{0xc0, 12}, RDataOffset: rdataOffset}

	decoded, err := decodeHTTPcustomNameCarrier(wire, rr, httpCustomQTypeNS, domain)
	if err != nil {
		t.Fatalf("valid compressed name was rejected: %v", err)
	}
	if string(decoded) != "abcde" {
		t.Fatalf("decoded payload = %q, want %q", decoded, "abcde")
	}
}

func TestDNSMessageContentTypeAllowsParameters(t *testing.T) {
	for _, value := range []string{
		"application/dns-message",
		"application/dns-message; charset=utf-8",
		"Application/DNS-Message; CHARSET=UTF-8",
	} {
		if !isDNSMessageContentType(value) {
			t.Errorf("Content-Type %q should be accepted", value)
		}
	}
	for _, value := range []string{"text/plain", "application/json", "application/dns-message-invalid"} {
		if isDNSMessageContentType(value) {
			t.Errorf("Content-Type %q should be rejected", value)
		}
	}
}

func TestUDPListenNetworkForAddressFamilies(t *testing.T) {
	if got := udpListenNetwork(&net.UDPAddr{IP: net.ParseIP("192.0.2.1")}); got != "udp4" {
		t.Fatalf("IPv4 network = %q", got)
	}
	if got := udpListenNetwork(&net.UDPAddr{IP: net.ParseIP("2001:db8::1")}); got != "udp6" {
		t.Fatalf("IPv6 network = %q", got)
	}
}


func TestHandlePreservesResponseAfterLocalHalfClose(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	app, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	local, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()

	clientTransport, serverTransport := net.Pipe()
	clientConfig := smux.DefaultConfig()
	clientConfig.Version = 2
	serverConfig := smux.DefaultConfig()
	serverConfig.Version = 2

	clientSession, err := smux.Client(clientTransport, clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()

	serverSession, err := smux.Server(serverTransport, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()

	deadline := time.Now().Add(5 * time.Second)
	if err := app.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	handleDone := make(chan error, 1)
	go func() {
		handleDone <- handle(local, clientSession, 0x12345678)
	}()

	remoteStream, err := serverSession.AcceptStream()
	if err != nil {
		t.Fatalf("accept remote stream: %v", err)
	}
	defer remoteStream.Close()
	if err := remoteStream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	if _, err := app.Write([]byte("request")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if err := app.CloseWrite(); err != nil {
		t.Fatalf("half-close local TCP write side: %v", err)
	}

	request, err := io.ReadAll(remoteStream)
	if err != nil {
		t.Fatalf("read request until stream EOF: %v", err)
	}
	if string(request) != "request" {
		t.Fatalf("remote request = %q, want %q", request, "request")
	}

	if _, err := remoteStream.Write([]byte("response")); err != nil {
		t.Fatalf("write remote response after receiving EOF: %v", err)
	}
	if err := remoteStream.CloseWrite(); err != nil {
		t.Fatalf("half-close remote stream write side: %v", err)
	}

	response, err := io.ReadAll(app)
	if err != nil {
		t.Fatalf("read local response after half-close: %v", err)
	}
	if string(response) != "response" {
		t.Fatalf("local response = %q, want %q", response, "response")
	}

	select {
	case err := <-handleDone:
		if err != nil {
			t.Fatalf("handle: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handle did not finish after both TCP directions closed")
	}
}


func TestHTTP2UTLSDialContextPropagatesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	called := false
	dial := makeHTTP2UTLSDialContext(func(got context.Context, network, addr string) (net.Conn, error) {
		called = true
		if network != "tcp" || addr != "resolver.example:443" {
			t.Fatalf("dial target = %s %s", network, addr)
		}
		return nil, got.Err()
	})

	_, err := dial(ctx, "tcp", "resolver.example:443", nil)
	if !called {
		t.Fatal("HTTP/2 adapter did not invoke the uTLS dialer")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dial error = %v, want context.Canceled", err)
	}
}

func TestUTLSDialContextCancelsStalledHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = utlsDialContext(
		ctx,
		"tcp",
		listener.Addr().String(),
		&utls.Config{InsecureSkipVerify: true},
		&utls.HelloChrome_Auto,
	)
	if err != context.DeadlineExceeded {
		t.Fatalf("uTLS handshake error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("canceled uTLS handshake took %s; want under 1s", elapsed)
	}

	select {
	case conn := <-accepted:
		_ = conn.Close()
	case err := <-acceptErr:
		t.Fatalf("accept stalled-handshake connection: %v", err)
	case <-time.After(time.Second):
		t.Fatal("server did not accept the TCP connection")
	}
}

func TestTLSPacketConnRetriesTransientRedialFailures(t *testing.T) {
	initialClient, initialServer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	pc := &TLSPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0),
		ctx:             ctx,
		cancel:          cancel,
		conn:            initialClient,
	}

	var attempts atomic.Int32
	redialReady := make(chan struct{}, 1)
	remoteConn := make(chan net.Conn, 1)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		pc.run(func(context.Context) (net.Conn, error) {
			if attempts.Add(1) < 3 {
				return nil, errors.New("temporary dial failure")
			}
			client, server := net.Pipe()
			remoteConn <- server
			redialReady <- struct{}{}
			return client, nil
		})
	}()

	_ = initialServer.Close()
	select {
	case <-redialReady:
	case <-time.After(5 * time.Second):
		_ = pc.Close()
		t.Fatal("DoT transport did not retry after transient redial failures")
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("redial attempts = %d, want 3", got)
	}

	select {
	case remote := <-remoteConn:
		defer remote.Close()
	case <-time.After(time.Second):
		t.Fatal("successful redial did not provide a live remote connection")
	}

	_ = pc.Close()
	select {
	case <-runDone:
	case <-time.After(time.Second):
		t.Fatal("DoT transport run loop did not stop after Close")
	}
}

type blockingHTTPRoundTripper struct {
	started chan struct{}
}

func (rt *blockingHTTPRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	close(rt.started)
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestHTTPPacketConnCloseWaitsForSenderWorkers(t *testing.T) {
	rt := &blockingHTTPRoundTripper{started: make(chan struct{})}
	pc, err := NewHTTPPacketConn(rt, "https://resolver.invalid/dns-query", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo([]byte("dns-query"), turbotunnel.DummyAddr{}); err != nil {
		t.Fatalf("queue DoH request: %v", err)
	}

	select {
	case <-rt.started:
	case <-time.After(time.Second):
		_ = pc.Close()
		t.Fatal("DoH sender did not start the request")
	}

	closed := make(chan struct{})
	go func() {
		_ = pc.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("HTTPPacketConn.Close did not cancel and join its sender worker")
	}
}
