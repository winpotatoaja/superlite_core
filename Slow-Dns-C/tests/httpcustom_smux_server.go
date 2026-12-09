package main

import (
    "encoding/base32"
    "errors"
    "fmt"
    "io"
    "net"
    "strings"
    "sync"
    "time"

    kcp "github.com/xtaci/kcp-go/v5"
    "github.com/xtaci/smux"
    dnsttdns "www.bamsoftware.com/git/dnstt.git/dns"
    dnoise "www.bamsoftware.com/git/dnstt.git/noise"
)

const zone = "ns-ten.duduls.my.id"
const dnsIncomingQueueCapacity = 1 << 14
const dnsTokenQueueCapacity = 1 << 18
const streamCount = 3
const requestSize = (1 << 20) + 123
const responseSize = (3 << 19) + 77

type dnsToken struct { request *dnsttdns.Message; peer *net.UDPAddr }
type kcpDatagram struct { data []byte; peer *net.UDPAddr }
type dnsKCPPacketConn struct {
    conn *net.UDPConn
    incoming chan kcpDatagram
    tokens chan dnsToken
    firstPeer chan *net.UDPAddr
    closed chan struct{}
    once sync.Once
    tokenDrops uint64
    incomingDrops uint64
}
func split63(s string) []string {
    var out []string
    for len(s) > 0 { n := 63; if len(s) < n { n = len(s) }; out = append(out, s[:n]); s = s[n:] }
    return out
}
func wireName(labels []string) []byte {
    var out []byte
    for _, label := range labels { out = append(out, byte(len(label))); out = append(out, []byte(label)...) }
    return append(out, 0)
}
func (c *dnsKCPPacketConn) Close() error {
    var err error
    c.once.Do(func() { close(c.closed); err = c.conn.Close() })
    return err
}
func (c *dnsKCPPacketConn) LocalAddr() net.Addr { return c.conn.LocalAddr() }
func (c *dnsKCPPacketConn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }
func (c *dnsKCPPacketConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }
func (c *dnsKCPPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
func (c *dnsKCPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
    select {
    case item := <-c.incoming:
        if len(item.data) > len(p) { return 0, nil, io.ErrShortBuffer }
        return copy(p, item.data), item.peer, nil
    case <-c.closed: return 0, nil, net.ErrClosed
    }
}
func (c *dnsKCPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
    var token dnsToken
    select { case token = <-c.tokens: case <-c.closed: return 0, net.ErrClosed }
    if addr != nil && token.peer.String() != addr.String() {
        return 0, fmt.Errorf("DNS token peer %s does not match KCP destination %s", token.peer, addr)
    }
    if len(p) > 65535 { return 0, errors.New("KCP datagram too large for DNS response carrier") }
    framed := []byte{byte(len(p) >> 8), byte(len(p))}
    framed = append(framed, p...)
    encoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(framed))
    labels := append(split63(encoded), "dnstt", "invalid")
    response := &dnsttdns.Message{
        ID: token.request.ID, Flags: 0x8180, Question: token.request.Question,
        Answer: []dnsttdns.RR{{Name: token.request.Question[0].Name, Type: 2, Class: dnsttdns.ClassIN, TTL: 60, Data: wireName(labels)}},
    }
    wire, err := response.WireFormat()
    if err != nil { return 0, err }
    if _, err = c.conn.WriteToUDP(wire, token.peer); err != nil { return 0, err }
    return len(p), nil
}
func (c *dnsKCPPacketConn) readDNS() {
    buf := make([]byte, 4096)
    zoneLabels := strings.Split(zone, ".")
    first := true
    for {
        n, peer, err := c.conn.ReadFromUDP(buf)
        if err != nil { select { case <-c.closed: return; default: return } }
        request, err := dnsttdns.MessageFromWireFormat(buf[:n])
        if err != nil || len(request.Question) != 1 || request.Question[0].Type != 2 { continue }
        qname := request.Question[0].Name
        if len(qname) <= len(zoneLabels) { continue }
        matched := true
        for i, label := range zoneLabels {
            if !strings.EqualFold(string(qname[len(qname)-len(zoneLabels)+i]), label) { matched = false; break }
        }
        if !matched { continue }
        var carrier []byte
        for _, label := range qname[:len(qname)-len(zoneLabels)] { carrier = append(carrier, label...) }
        frame, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(string(carrier)))
        if err != nil || len(frame) < 9 { continue }
        token := dnsToken{request: &request, peer: peer}
        marker := frame[8]
        select {
        case c.tokens <- token:
        case <-c.closed: return
        default:
            c.tokenDrops++
            if c.tokenDrops <= 8 {
                fmt.Printf("DNS token queue full: dropped=%d queued=%d capacity=%d marker=0x%02x\n",
                    c.tokenDrops, len(c.tokens), cap(c.tokens), marker)
            }
            continue
        }
        if marker != 0xE3 { continue }
        if len(frame) < 13 { continue }
        packetLen := int(frame[12])
        if packetLen <= 0 || packetLen > len(frame)-13 { continue }
        item := kcpDatagram{data: append([]byte(nil), frame[13:13+packetLen]...), peer: peer}
        if first { first = false; select { case c.firstPeer <- peer: case <-c.closed: return } }
        select {
        case c.incoming <- item:
        case <-c.closed: return
        default:
            c.incomingDrops++
            if c.incomingDrops <= 8 {
                fmt.Printf("DNS KCP input queue full: dropped=%d queued=%d capacity=%d\n",
                    c.incomingDrops, len(c.incoming), cap(c.incoming))
            }
        }
    }
}
func newDNSKCPPacketConn(conn *net.UDPConn) *dnsKCPPacketConn {
    c := &dnsKCPPacketConn{
        conn: conn,
        incoming: make(chan kcpDatagram, dnsIncomingQueueCapacity),
        tokens: make(chan dnsToken, dnsTokenQueueCapacity),
        firstPeer: make(chan *net.UDPAddr, 1),
        closed: make(chan struct{}),
    }
    go c.readDNS()
    return c
}
func patternByte(i int, stream int) byte {
    return byte((i*31 + i/7 + 0x5a + stream*17) & 0xff)
}
func handleClientStream(stream *smux.Stream, index int, wg *sync.WaitGroup) {
    defer wg.Done()
    request := make([]byte, requestSize)
    if _, err := io.ReadFull(stream, request); err != nil { panic(fmt.Sprintf("stream %d request read: %v", index, err)) }
    for i, value := range request {
        if value != patternByte(i, index) { panic(fmt.Sprintf("stream %d request mismatch at byte %d", index, i)) }
    }
    response := make([]byte, responseSize)
    for i := range response { response[i] = patternByte(i, index) }
    sent := 0
    for len(response) > 0 {
        n, err := stream.Write(response)
        if err != nil { panic(fmt.Sprintf("stream %d response write after %d bytes: %v", index, sent, err)) }
        if n <= 0 { panic(io.ErrShortWrite) }
        sent += n
        response = response[n:]
    }
    if err := stream.CloseWrite(); err != nil { panic(fmt.Sprintf("stream %d close write: %v", index, err)) }
    if _, err := io.Copy(io.Discard, stream); err != nil { panic(fmt.Sprintf("stream %d wait client FIN: %v", index, err)) }
    fmt.Printf("client stream %d verified: request=%d response=%d\n", index, requestSize, responseSize)
}
func handleServerStream(stream *smux.Stream, message string, expectedACK string, wg *sync.WaitGroup) {
    defer wg.Done()
    if _, err := stream.Write([]byte(message)); err != nil { panic(err) }
    if err := stream.CloseWrite(); err != nil { panic(err) }
    ack := make([]byte, len(expectedACK))
    if _, err := io.ReadFull(stream, ack); err != nil { panic(fmt.Sprintf("server stream ACK: %v", err)) }
    if string(ack) != expectedACK { panic("server stream ACK mismatch") }
    if _, err := io.Copy(io.Discard, stream); err != nil { panic(err) }
    fmt.Printf("server-created even stream %d verified\\n", stream.ID())
}
func main() {
    priv := make([]byte, dnoise.KeyLen)
    for i := range priv { priv[i] = byte(i + 1) }
    pub := dnoise.PubkeyFromPrivkey(priv)
    addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
    if err != nil { panic(err) }
    udp, err := net.ListenUDP("udp4", addr)
    if err != nil { panic(err) }
    packetConn := newDNSKCPPacketConn(udp)
    defer packetConn.Close()
    fmt.Printf("READY %s %x\n", udp.LocalAddr().String(), pub)
    peer := <-packetConn.firstPeer
    sess, err := kcp.NewConn3(0x12345678, peer, nil, 0, 0, packetConn)
    if err != nil { panic(err) }
    defer sess.Close()
    sess.SetStreamMode(true)
    sess.SetNoDelay(1, 20, 2, 1)
    sess.SetACKNoDelay(true)
    sess.SetWriteDelay(false)
    sess.SetWindowSize(512, 512)
    if !sess.SetMtu(130) { panic("KCP MTU 130 rejected") }
    fmt.Println("Go KCP session accepted")
    rw, err := dnoise.NewServer(sess, priv)
    if err != nil { panic(err) }
    fmt.Println("Go Noise NK handshake complete")

    cfg := smux.DefaultConfig()
    cfg.Version = 2
    cfg.MaxStreamBuffer = 1 << 20
    sm, err := smux.Server(rw, cfg)
    if err != nil { panic(err) }
    defer sm.Close()

    /*
     * The C client opens odd stream IDs 1, 3, and 5. The Go peer also opens
     * stream ID 2 to verify server-initiated even stream acceptance in C.
     */
    var clientStreams [streamCount]*smux.Stream
    for i := 0; i < streamCount; i++ {
        clientStreams[i], err = sm.AcceptStream()
        if err != nil { panic(fmt.Sprintf("accept client stream %d: %v", i, err)) }
    }
    serverStream2, err := sm.OpenStream()
    if err != nil { panic(fmt.Sprintf("open first server stream: %v", err)) }
    serverStream4, err := sm.OpenStream()
    if err != nil { panic(fmt.Sprintf("open second server stream: %v", err)) }

    time.Sleep(300 * time.Millisecond)
    var wg sync.WaitGroup
    wg.Add(2)
    go handleServerStream(serverStream2, "server-even-stream-2", "client-even-ack-2", &wg)
    go handleServerStream(serverStream4, "server-even-stream-4", "client-even-ack-4", &wg)
    for i, stream := range clientStreams {
        wg.Add(1)
        go handleClientStream(stream, i, &wg)
    }
    wg.Wait()

    /*
     * The C RX loop is deliberately required to handle >4 MiB across streams.
     * Keep the peer alive while clients drain queued responses and retransmits.
     */
    time.Sleep(2 * time.Second)
}
