package main

import (
    "encoding/base32"
    "encoding/binary"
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

type dnsToken struct {
    request *dnsttdns.Message
    peer *net.UDPAddr
}
type kcpDatagram struct {
    data []byte
    peer *net.UDPAddr
}
type firstKCPPeer struct {
    peer *net.UDPAddr
    conv uint32
}
type dnsKCPPacketConn struct {
    conn *net.UDPConn
    incoming chan kcpDatagram
    tokens chan dnsToken
    firstPeer chan firstKCPPeer
    closed chan struct{}
    once sync.Once
}
func split63(s string) []string {
    var out []string
    for len(s) > 0 {
        n := 63
        if len(s) < n { n = len(s) }
        out = append(out, s[:n])
        s = s[n:]
    }
    return out
}
func wireName(labels []string) []byte {
    var out []byte
    for _, label := range labels {
        out = append(out, byte(len(label)))
        out = append(out, []byte(label)...)
    }
    return append(out, 0)
}
func (c *dnsKCPPacketConn) Close() error {
    var err error
    c.once.Do(func() {
        close(c.closed)
        err = c.conn.Close()
    })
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
    case <-c.closed:
        return 0, nil, net.ErrClosed
    }
}
func (c *dnsKCPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
    var token dnsToken
    select {
    case token = <-c.tokens:
    case <-c.closed:
        return 0, net.ErrClosed
    }
    if addr != nil && token.peer.String() != addr.String() {
        return 0, fmt.Errorf("DNS token peer %s does not match KCP destination %s", token.peer, addr)
    }
    if len(p) > 65535 { return 0, errors.New("KCP datagram too large for DNS response carrier") }
    framed := []byte{byte(len(p) >> 8), byte(len(p))}
    framed = append(framed, p...)
    encoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(framed))
    labels := append(split63(encoded), "dnstt", "invalid")
    response := &dnsttdns.Message{
        ID: token.request.ID,
        Flags: 0x8180,
        Question: token.request.Question,
        Answer: []dnsttdns.RR{{
            Name: token.request.Question[0].Name,
            Type: 2, Class: dnsttdns.ClassIN, TTL: 60,
            Data: wireName(labels),
        }},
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
        if err != nil {
            select { case <-c.closed: return; default: return }
        }
        request, err := dnsttdns.MessageFromWireFormat(buf[:n])
        if err != nil || len(request.Question) != 1 ||
            request.Question[0].Type != 2 {
            continue
        }
        qname := request.Question[0].Name
        if len(qname) <= len(zoneLabels) { continue }
        matched := true
        for i, label := range zoneLabels {
            if !strings.EqualFold(string(qname[len(qname)-len(zoneLabels)+i]), label) {
                matched = false
                break
            }
        }
        if !matched { continue }
        var carrier []byte
        for _, label := range qname[:len(qname)-len(zoneLabels)] {
            carrier = append(carrier, label...)
        }
        frame, err := base32.StdEncoding.WithPadding(base32.NoPadding).
            DecodeString(strings.ToUpper(string(carrier)))
        if err != nil || len(frame) < 9 { continue }
        marker := frame[8]
        token := dnsToken{request: &request, peer: peer}
        select {
        case c.tokens <- token:
        case <-c.closed:
            return
        default:
            continue
        }
        if marker != 0xE3 || len(frame) < 13 { continue }
        packetLen := int(frame[12])
        if packetLen <= 0 || packetLen > len(frame)-13 { continue }
        packet := append([]byte(nil), frame[13:13+packetLen]...)
        if first {
            if len(packet) < 4 { continue }
            first = false
            initial := firstKCPPeer{
                peer: peer,
                conv: binary.LittleEndian.Uint32(packet[:4]),
            }
            select {
            case c.firstPeer <- initial:
            case <-c.closed:
                return
            }
        }
        select {
        case c.incoming <- kcpDatagram{data: packet, peer: peer}:
        case <-c.closed:
            return
        }
    }
}
func newDNSKCPPacketConn(conn *net.UDPConn) *dnsKCPPacketConn {
    c := &dnsKCPPacketConn{
        conn: conn,
        incoming: make(chan kcpDatagram, 1<<14),
        tokens: make(chan dnsToken, 1<<16),
        firstPeer: make(chan firstKCPPeer, 1),
        closed: make(chan struct{}),
    }
    go c.readDNS()
    return c
}
func writeAll(stream *smux.Stream, data []byte) error {
    for len(data) > 0 {
        n, err := stream.Write(data)
        if err != nil { return err }
        if n <= 0 { return io.ErrShortWrite }
        data = data[n:]
    }
    return nil
}
func echoStream(stream *smux.Stream) {
    defer stream.Close()
    buffer := make([]byte, 16384)
    for {
        n, err := stream.Read(buffer)
        if n > 0 {
            if writeErr := writeAll(stream, buffer[:n]); writeErr != nil {
                fmt.Printf("echo write failed: %v\n", writeErr)
                return
            }
        }
        if err == io.EOF {
            if closeErr := stream.CloseWrite(); closeErr != nil {
                fmt.Printf("echo CloseWrite failed: %v\n", closeErr)
            }
            _, _ = io.Copy(io.Discard, stream)
            return
        }
        if err != nil {
            fmt.Printf("echo read failed: %v\n", err)
            return
        }
    }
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

    first := <-packetConn.firstPeer
    if first.conv == 0 { panic("client sent zero KCP conversation ID") }
    sess, err := kcp.NewConn3(first.conv, first.peer, nil, 0, 0, packetConn)
    if err != nil { panic(err) }
    defer sess.Close()
    sess.SetStreamMode(true)
    sess.SetNoDelay(1, 20, 2, 1)
    sess.SetACKNoDelay(true)
    sess.SetWriteDelay(false)
    sess.SetWindowSize(512, 512)
    if !sess.SetMtu(130) { panic("KCP MTU 130 rejected") }

    noiseConn, err := dnoise.NewServer(sess, priv)
    if err != nil { panic(err) }
    fmt.Println("NOISE_READY")
    cfg := smux.DefaultConfig()
    cfg.Version = 2
    cfg.MaxStreamBuffer = 1 << 20
    sm, err := smux.Server(noiseConn, cfg)
    if err != nil { panic(err) }
    defer sm.Close()
    for {
        stream, acceptErr := sm.AcceptStream()
        if acceptErr != nil { return }
        go echoStream(stream)
    }
}
