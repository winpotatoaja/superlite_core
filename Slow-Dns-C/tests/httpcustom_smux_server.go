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
    dnsttdns "www.bamsoftware.com/git/dnstt.git/dns"
    dnoise "www.bamsoftware.com/git/dnstt.git/noise"
    "github.com/xtaci/smux"
)
const zone = "ns-ten.duduls.my.id"
const dnsIncomingQueueCapacity = 1 << 14
const dnsTokenQueueCapacity = 1 << 18
type dnsToken struct { request *dnsttdns.Message; peer *net.UDPAddr }

type smuxTraceConn struct {
    io.ReadWriteCloser
    readBuf  []byte
    writeBuf []byte
}

func traceSmuxFrames(direction string, pending *[]byte, data []byte) {
    *pending = append(*pending, data...)
    for len(*pending) >= 8 {
        frame := *pending
        length := int(frame[2]) | int(frame[3])<<8
        if length > 32768 {
            fmt.Printf("TRACE %s invalid frame length=%d\\n", direction, length)
            *pending = nil
            return
        }
        total := 8 + length
        if len(frame) < total {
            return
        }
        command := frame[1]
        sid := uint32(frame[4]) | uint32(frame[5])<<8 |
            uint32(frame[6])<<16 | uint32(frame[7])<<24
        switch command {
        case 1:
            fmt.Printf("TRACE %s FIN sid=%d\\n", direction, sid)
        case 2:
            fmt.Printf("TRACE %s PSH sid=%d len=%d\\n", direction, sid, length)
        case 4:
            if length == 8 {
                consumed := uint32(frame[8]) | uint32(frame[9])<<8 |
                    uint32(frame[10])<<16 | uint32(frame[11])<<24
                window := uint32(frame[12]) | uint32(frame[13])<<8 |
                    uint32(frame[14])<<16 | uint32(frame[15])<<24
                fmt.Printf("TRACE %s UPD sid=%d consumed=%d window=%d raw=%x\\n",
                    direction, sid, consumed, window, frame[8:16])
            } else {
                fmt.Printf("TRACE %s invalid UPD length=%d\\n", direction, length)
            }
        default:
            fmt.Printf("TRACE %s CMD=%d sid=%d len=%d\\n", direction, command, sid, length)
        }
        *pending = (*pending)[total:]
    }
}

func (c *smuxTraceConn) Read(p []byte) (int, error) {
    n, err := c.ReadWriteCloser.Read(p)
    if n > 0 { traceSmuxFrames("C->Go", &c.readBuf, p[:n]) }
    return n, err
}

func (c *smuxTraceConn) Write(p []byte) (int, error) {
    n, err := c.ReadWriteCloser.Write(p)
    if n > 0 { traceSmuxFrames("Go->C", &c.writeBuf, p[:n]) }
    return n, err
}

func (c *smuxTraceConn) Close() error { return c.ReadWriteCloser.Close() }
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
    wire, err := response.WireFormat(); if err != nil { return 0, err }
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
        case <-c.closed:
            return
        default:
            c.tokenDrops++
            if c.tokenDrops <= 8 {
                fmt.Printf("DNS token queue full: dropped=%d queued=%d capacity=%d marker=0x%02x\\n",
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
        case <-c.closed:
            return
        default:
            c.incomingDrops++
            if c.incomingDrops <= 8 {
                fmt.Printf("DNS KCP input queue full: dropped=%d queued=%d capacity=%d\\n",
                    c.incomingDrops, len(c.incoming), cap(c.incoming))
            }
        }
    }
}
func newDNSKCPPacketConn(conn *net.UDPConn) *dnsKCPPacketConn {
    c := &dnsKCPPacketConn{conn: conn, incoming: make(chan kcpDatagram, dnsIncomingQueueCapacity), tokens: make(chan dnsToken, dnsTokenQueueCapacity), firstPeer: make(chan *net.UDPAddr, 1), closed: make(chan struct{})}
    go c.readDNS()
    return c
}
func main() {
    priv := make([]byte, dnoise.KeyLen)
    for i := range priv { priv[i] = byte(i + 1) }
    pub := dnoise.PubkeyFromPrivkey(priv)
    addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0"); if err != nil { panic(err) }
    udp, err := net.ListenUDP("udp4", addr); if err != nil { panic(err) }
    packetConn := newDNSKCPPacketConn(udp); defer packetConn.Close()
    fmt.Printf("READY %s %x\n", udp.LocalAddr().String(), pub)
    peer := <-packetConn.firstPeer
    sess, err := kcp.NewConn3(0x12345678, peer, nil, 0, 0, packetConn); if err != nil { panic(err) }
    defer sess.Close()
    sess.SetStreamMode(true); sess.SetNoDelay(1, 20, 2, 1); sess.SetACKNoDelay(true); sess.SetWriteDelay(false); sess.SetWindowSize(512, 512)
    if !sess.SetMtu(130) { panic("KCP MTU 130 rejected") }
    fmt.Println("Go KCP session accepted")
    rw, err := dnoise.NewServer(sess, priv)
    if err != nil { panic(err) }
    fmt.Println("Go Noise NK handshake complete")

    cfg := smux.DefaultConfig()
    cfg.Version = 2
    cfg.MaxStreamBuffer = 1 << 20
    traced := &smuxTraceConn{ReadWriteCloser: rw}
    sm, err := smux.Server(traced, cfg)
    if err != nil { panic(err) }
    defer sm.Close()
    stream, err := sm.AcceptStream()
    if err != nil { panic(err) }

    /*
     * Do not consume the client's initial 256 KiB smux peer window yet.
     * The C test calls CloseWrite while its >1 MiB write is backpressured;
     * FIN must remain behind every PSH frame.
     */
    time.Sleep(300 * time.Millisecond)

    const transferSize = (1 << 20) + 123
    request := make([]byte, transferSize)
    if _, err := io.ReadFull(stream, request); err != nil { panic(err) }
    for i, value := range request {
        expected := byte((i*31 + i/7 + 0x5a) & 0xff)
        if value != expected { panic(fmt.Sprintf("request payload mismatch at byte %d", i)) }
    }
    fmt.Printf("smux request verified: %d bytes\n", len(request))

    response := make([]byte, transferSize)
    for i := range response {
        response[i] = byte((i*31 + i/7 + 0x5a) & 0xff)
    }
    responseRemaining := len(response)
    responseSent := 0
    for len(response) > 0 {
        n, err := stream.Write(response)
        if err != nil { panic(fmt.Sprintf("smux response write after %d/%d bytes: n=%d err=%v", responseSent, responseRemaining, n, err)) }
        if n <= 0 { panic(io.ErrShortWrite) }
        responseSent += n
        response = response[n:]
        if responseSent == n || responseSent%(256*1024) < n {
            fmt.Printf("smux response progress: %d/%d bytes\\n", responseSent, responseRemaining)
        }
    }
    fmt.Printf("smux response write complete: %d bytes\\n", responseSent)
    if err := stream.CloseWrite(); err != nil { panic(err) }
    fmt.Println("smux server CloseWrite sent")
    if _, err := io.Copy(io.Discard, stream); err != nil { panic(err) }
}
