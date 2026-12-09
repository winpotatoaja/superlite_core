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
)
const zone = "ns-ten.duduls.my.id"
type dnsToken struct { request *dnsttdns.Message; peer *net.UDPAddr }
type kcpDatagram struct { data []byte; peer *net.UDPAddr }
type dnsKCPPacketConn struct {
    conn *net.UDPConn
    incoming chan kcpDatagram
    tokens chan dnsToken
    firstPeer chan *net.UDPAddr
    closed chan struct{}
    once sync.Once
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
        fmt.Printf("Go KCP RX from PacketConn: %d bytes\\n", len(item.data))
        if len(item.data) > len(p) { return 0, nil, io.ErrShortBuffer }
        return copy(p, item.data), item.peer, nil
    case <-c.closed: return 0, nil, net.ErrClosed
    }
}
func (c *dnsKCPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
    var token dnsToken
    select { case token = <-c.tokens: case <-c.closed: return 0, net.ErrClosed }
    cmd := byte(0)
    if len(p) > 4 { cmd = p[4] }
    fmt.Printf("Go KCP TX via DNS: %d bytes cmd=%d, token peer=%s\\n", len(p), cmd, token.peer)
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
        fmt.Printf("Go DNS query marker=0x%02x frame=%d peer=%s\\n", marker, len(frame), peer)
        select { case c.tokens <- token: case <-c.closed: return; default: continue }
        if marker != 0xE3 { continue }
        if len(frame) < 13 { continue }
        packetLen := int(frame[12])
        if packetLen <= 0 || packetLen > len(frame)-13 { continue }
        item := kcpDatagram{data: append([]byte(nil), frame[13:13+packetLen]...), peer: peer}
        if first { first = false; select { case c.firstPeer <- peer: case <-c.closed: return } }
        select { case c.incoming <- item: case <-c.closed: return }
    }
}
func newDNSKCPPacketConn(conn *net.UDPConn) *dnsKCPPacketConn {
    c := &dnsKCPPacketConn{conn: conn, incoming: make(chan kcpDatagram, 512), tokens: make(chan dnsToken, 512), firstPeer: make(chan *net.UDPAddr, 1), closed: make(chan struct{})}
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
    rw, err := dnoise.NewServer(sess, priv); if err != nil { panic(err) }
    fmt.Println("Go Noise NK handshake complete")
    if n, err := rw.Write([]byte("server-ready")); err != nil || n != len("server-ready") { panic(fmt.Sprintf("server-ready write n=%d err=%v", n, err)) }
    fmt.Println("Go server-ready written")
    hello := make([]byte, len("client-hello"))
    if _, err := io.ReadFull(rw, hello); err != nil { panic(err) }
    if string(hello) != "client-hello" { panic("invalid client hello") }
    fmt.Println("Go client-hello received")
    if n, err := rw.Write([]byte("server-done")); err != nil || n != len("server-done") { panic(fmt.Sprintf("server-done write n=%d err=%v", n, err)) }
    fmt.Println("Go server-done written")
    ack := make([]byte, len("client-ack"))
    if _, err := io.ReadFull(rw, ack); err != nil { panic(err) }
    if string(ack) != "client-ack" { panic("invalid client ack") }
    fmt.Println("Go client-ack received")
    if n, err := rw.Write([]byte("server-final")); err != nil || n != len("server-final") { panic(fmt.Sprintf("server-final write n=%d err=%v", n, err)) }
    fmt.Println("Go server-final written")
    finalAck := make([]byte, len("client-final-ack"))
    if _, err := io.ReadFull(rw, finalAck); err != nil { panic(err) }
    if string(finalAck) != "client-final-ack" { panic("invalid client final ack") }
    fmt.Println("Go client-final-ack received")
}
