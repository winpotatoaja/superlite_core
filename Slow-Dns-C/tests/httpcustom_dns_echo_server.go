package main

import (
    "encoding/base32"
    "fmt"
    "net"
    "strings"

    dnsttdns "www.bamsoftware.com/git/dnstt.git/dns"
)

const zone = "ns-ten.duduls.my.id"

func split63(s string) []string {
    var labels []string
    for len(s) > 0 {
        n := 63
        if len(s) < n { n = len(s) }
        labels = append(labels, s[:n])
        s = s[n:]
    }
    return labels
}

func wireName(labels []string) []byte {
    var out []byte
    for _, label := range labels {
        out = append(out, byte(len(label)))
        out = append(out, []byte(label)...)
    }
    return append(out, 0)
}

func main() {
    addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
    if err != nil { panic(err) }
    conn, err := net.ListenUDP("udp4", addr)
    if err != nil { panic(err) }
    defer conn.Close()
    fmt.Printf("READY %s\n", conn.LocalAddr().String())

    buf := make([]byte, 4096)
    for {
        n, peer, err := conn.ReadFromUDP(buf)
        if err != nil { panic(err) }
        fmt.Printf("RX DNS bytes=%d peer=%s\n", n, peer)
        request, err := dnsttdns.MessageFromWireFormat(buf[:n])
        if err != nil {
            fmt.Printf("DNS parse error: %v\n", err)
            continue
        }
        if len(request.Question) != 1 || request.Question[0].Type != 2 {
            fmt.Printf("unexpected question count/type: %d\n", len(request.Question))
            continue
        }
        qname := request.Question[0].Name
        fmt.Printf("QNAME=%s\n", qname.String())
        if len(qname) < 3 { continue }
        zoneLabels := strings.Split(zone, ".")
        if len(qname) <= len(zoneLabels) { continue }
        matched := true
        for i, label := range zoneLabels {
            if !strings.EqualFold(string(qname[len(qname)-len(zoneLabels)+i]), label) {
                matched = false
                break
            }
        }
        if !matched {
            fmt.Println("QNAME zone suffix mismatch")
            continue
        }

        var encoded []byte
        for _, label := range qname[:len(qname)-len(zoneLabels)] {
            encoded = append(encoded, label...)
        }
        frame, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(string(encoded)))
        if err != nil || len(frame) < 9 {
            fmt.Printf("HTTP Custom frame decode error=%v frame_len=%d\n", err, len(frame))
            continue
        }
        fmt.Printf("Frame marker=0x%02x len=%d\n", frame[8], len(frame))

        response := &dnsttdns.Message{
            ID: request.ID,
            Flags: 0x8180,
            Question: request.Question,
        }
        marker := frame[8]
        if marker == 0xE3 {
            if len(frame) < 13 { continue }
            length := int(frame[12])
            if length == 0 || length > len(frame)-13 { continue }
            kcpPacket := frame[13:13+length]
            /* DNSPacketConn payload format: repeated uint16 BE length + packet. */
            framed := []byte{byte(length >> 8), byte(length)}
            framed = append(framed, kcpPacket...)
            b32 := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(framed))
            labels := append(split63(b32), "dnstt", "invalid")
            response.Answer = []dnsttdns.RR{{
                Name: request.Question[0].Name,
                Type: 2,
                Class: dnsttdns.ClassIN,
                TTL: 60,
                Data: wireName(labels),
            }}
        } else if marker != 0xE8 {
            continue
        }

        wire, err := response.WireFormat()
        if err != nil { panic(err) }
        fmt.Printf("TX DNS response bytes=%d answers=%d\n", len(wire), len(response.Answer))
        if _, err := conn.WriteToUDP(wire, peer); err != nil { panic(err) }
    }
}
