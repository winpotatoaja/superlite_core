package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKSUDPCodecIPv4(t *testing.T) {
	dst := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	packet, err := encodeSOCKSUDP(dst, []byte("dns-query"))
	if err != nil {
		t.Fatal(err)
	}
	host, port, payload, err := parseSOCKSUDP(packet)
	if err != nil {
		t.Fatal(err)
	}
	if host != "1.1.1.1" || port != 53 || string(payload) != "dns-query" {
		t.Fatalf("unexpected decoded packet: %s:%d %q", host, port, payload)
	}
}

func TestUDPGWCodecIPv4AndIPv6(t *testing.T) {
	cases := []struct {
		name string
		dst  *net.UDPAddr
		data []byte
	}{
		{"ipv4", &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}, []byte("v4")},
		{"ipv6", &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}, []byte("v6")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flags := byte(0)
			var addr []byte
			if ip4 := tc.dst.IP.To4(); ip4 != nil {
				addr = append(addr, ip4...)
			} else {
				flags |= udpgwIPv6
				addr = append(addr, tc.dst.IP.To16()...)
			}
			addr = binary.BigEndian.AppendUint16(addr, uint16(tc.dst.Port))
			packet := []byte{flags, 0x34, 0x12}
			packet = append(packet, addr...)
			packet = append(packet, tc.data...)
			got, payload, err := parseUDPGWPacket(packet)
			if err != nil {
				t.Fatal(err)
			}
			if !got.IP.Equal(tc.dst.IP) || got.Port != tc.dst.Port || string(payload) != string(tc.data) {
				t.Fatalf("unexpected packet: %v %q", got, payload)
			}
		})
	}
}

func encodeSOCKSUDP(dst *net.UDPAddr, payload []byte) ([]byte, error) {
	packet := []byte{0, 0, 0}
	if ip4 := dst.IP.To4(); ip4 != nil {
		packet = append(packet, 1)
		packet = append(packet, ip4...)
	} else {
		ip6 := dst.IP.To16()
		if ip6 == nil {
			return nil, io.ErrUnexpectedEOF
		}
		packet = append(packet, 4)
		packet = append(packet, ip6...)
	}
	packet = binary.BigEndian.AppendUint16(packet, uint16(dst.Port))
	packet = append(packet, payload...)
	return packet, nil
}

func TestSOCKSUDPAssociationUsesUDPGWOverUpstreamSOCKS(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	upstreamResult := make(chan error, 1)
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			upstreamResult <- err
			return
		}
		defer conn.Close()

		var greeting [3]byte
		if _, err := io.ReadFull(conn, greeting[:]); err != nil {
			upstreamResult <- err
			return
		}
		if greeting != [3]byte{5, 1, 0} {
			upstreamResult <- io.ErrUnexpectedEOF
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			upstreamResult <- err
			return
		}

		var request [4]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			upstreamResult <- err
			return
		}
		host, port, err := readSOCKSAddress(conn, request[3])
		if err != nil {
			upstreamResult <- err
			return
		}
		if request[1] != socksConnect || host != "127.0.0.1" || port != 7300 {
			upstreamResult <- net.InvalidAddrError("unexpected UDPGW target")
			return
		}
		if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			upstreamResult <- err
			return
		}

		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			upstreamResult <- err
			return
		}
		packet := make([]byte, int(binary.LittleEndian.Uint16(length[:])))
		if _, err := io.ReadFull(conn, packet); err != nil {
			upstreamResult <- err
			return
		}
		dst, payload, err := parseUDPGWPacket(packet)
		if err != nil {
			upstreamResult <- err
			return
		}
		if !dst.IP.Equal(net.IPv4(8, 8, 8, 8)) || dst.Port != 53 || string(payload) != "query" {
			upstreamResult <- net.InvalidAddrError("unexpected UDPGW datagram")
			return
		}

		response := []byte{0, packet[1], packet[2], 203, 0, 113, 53, 0, 53}
		response = append(response, []byte("answer")...)
		frame := make([]byte, 2, len(response)+2)
		binary.LittleEndian.PutUint16(frame, uint16(len(response)))
		frame = append(frame, response...)
		_, err = conn.Write(frame)
		upstreamResult <- err
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()
	proxy := &server{listenAddr: proxyListener.Addr().String(), upstream: upstream.Addr().String(), udpgwPort: 7300}
	go func() {
		conn, err := proxyListener.Accept()
		if err == nil {
			proxy.handle(conn)
		}
	}()

	control, err := net.DialTimeout("tcp", proxyListener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(control, method[:]); err != nil || method != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting failed: %v %v", method, err)
	}
	if _, err := control.Write([]byte{5, socksUDP, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("UDP ASSOCIATE refused: %v", reply)
	}

	udpTarget := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))}
	udpClient, err := net.DialUDP("udp", nil, udpTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer udpClient.Close()
	query, _ := encodeSOCKSUDP(&net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}, []byte("query"))
	if _, err := udpClient.Write(query); err != nil {
		t.Fatal(err)
	}

	response := make([]byte, 1024)
	_ = udpClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := udpClient.Read(response)
	if err != nil {
		t.Fatal(err)
	}
	host, port, payload, err := parseSOCKSUDP(response[:n])
	if err != nil {
		t.Fatal(err)
	}
	if host != "203.0.113.53" || port != 53 || string(payload) != "answer" {
		t.Fatalf("unexpected SOCKS UDP response: %s:%d %q", host, port, payload)
	}
	if err := <-upstreamResult; err != nil {
		t.Fatal(err)
	}
}
