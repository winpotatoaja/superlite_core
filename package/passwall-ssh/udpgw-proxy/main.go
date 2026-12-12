// passwall-ssh-udpgw-proxy adapts HEV's SOCKS5 UDP ASSOCIATE requests to
// the BadVPN UDPGW wire protocol, carried inside a TCP CONNECT through
// Passwall-SSH-Core's existing local SOCKS5 listener.
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socksVersion = 5
	socksNoAuth  = 0
	socksConnect = 1
	socksUDP     = 3

	udpgwKeepalive = 1 << 0
	udpgwIPv6      = 1 << 3

	handshakeTimeout = 15 * time.Second
	writeTimeout     = 10 * time.Second
	keepaliveEvery   = 10 * time.Second
	maxUDPGWFrame    = 65535
)

type server struct {
	listenAddr string
	upstream   string
	udpgwPort  uint16
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:1081", "HEV-facing SOCKS5 listen address")
	upstream := flag.String("upstream", "127.0.0.1:1080", "Passwall-SSH-Core SOCKS5 address")
	udpgwPort := flag.Int("udpgw-port", 7300, "remote UDPGW port on the SSH server (0 disables UDP)")
	flag.Parse()

	if *udpgwPort < 0 || *udpgwPort > 65535 {
		log.Fatal("udpgw-port must be between 0 and 65535")
	}
	if _, _, err := net.SplitHostPort(*listenAddr); err != nil {
		log.Fatalf("invalid listen address: %v", err)
	}
	if _, _, err := net.SplitHostPort(*upstream); err != nil {
		log.Fatalf("invalid upstream SOCKS5 address: %v", err)
	}

	s := &server{
		listenAddr: *listenAddr,
		upstream:   *upstream,
		udpgwPort:  uint16(*udpgwPort),
	}
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", s.listenAddr, err)
	}
	log.Printf("SOCKS5 UDPGW adapter listening on %s; upstream=%s UDPGW=%d",
		s.listenAddr, s.upstream, s.udpgwPort)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go s.handle(conn)
	}
}

func (s *server) handle(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))

	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting[0] != socksVersion || greeting[1] == 0 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, method := range methods {
		if method == socksNoAuth {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = client.Write([]byte{socksVersion, 0xff})
		return
	}
	if _, err := client.Write([]byte{socksVersion, socksNoAuth}); err != nil {
		return
	}

	var request [4]byte
	if _, err := io.ReadFull(client, request[:]); err != nil || request[0] != socksVersion || request[2] != 0 {
		return
	}
	host, port, err := readSOCKSAddress(client, request[3])
	if err != nil {
		writeSOCKSError(client, 1)
		return
	}

	switch request[1] {
	case socksConnect:
		s.handleConnect(client, host, port)
	case socksUDP:
		s.handleUDPAssociate(client)
	default:
		writeSOCKSError(client, 7)
	}
}

func (s *server) handleConnect(client net.Conn, host string, port uint16) {
	upstream, err := dialCoreSOCKS(s.upstream, host, port)
	if err != nil {
		log.Printf("CONNECT %s:%d: %v", host, port, err)
		writeSOCKSError(client, 5)
		return
	}
	defer upstream.Close()

	if _, err := client.Write([]byte{socksVersion, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	relayTCP(client, upstream)
}

func (s *server) handleUDPAssociate(control net.Conn) {
	if s.udpgwPort == 0 {
		writeSOCKSError(control, 1)
		return
	}

	local, ok := control.LocalAddr().(*net.TCPAddr)
	if !ok {
		writeSOCKSError(control, 1)
		return
	}
	bindIP := local.IP
	if bindIP == nil || bindIP.IsUnspecified() {
		bindIP = net.IPv4(127, 0, 0, 1)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP})
	if err != nil {
		writeSOCKSError(control, 1)
		return
	}

	bound := udp.LocalAddr().(*net.UDPAddr)
	reply := []byte{socksVersion, 0, 0}
	if ip4 := bound.IP.To4(); ip4 != nil {
		reply = append(reply, 1)
		reply = append(reply, ip4...)
	} else {
		reply = append(reply, 4)
		reply = append(reply, bound.IP.To16()...)
	}
	reply = binary.BigEndian.AppendUint16(reply, uint16(bound.Port))
	if _, err := control.Write(reply); err != nil {
		udp.Close()
		return
	}
	_ = control.SetDeadline(time.Time{})

	assoc := &udpAssociation{
		udp:        udp,
		control:    control,
		upstream:   s.upstream,
		udpgwPort:  s.udpgwPort,
		clientDone: make(chan struct{}),
		ids:        make(map[string]uint16),
	}
	go func() {
		_, _ = io.Copy(io.Discard, control)
		assoc.Close()
	}()
	assoc.loop()
	assoc.Close()
}

func relayTCP(a, b net.Conn) {
	var wg sync.WaitGroup
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if closer, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(2)
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

func dialCoreSOCKS(proxyAddr, host string, port uint16) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, handshakeTimeout)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	if _, err := conn.Write([]byte{socksVersion, 1, socksNoAuth}); err != nil {
		return fail(err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		return fail(err)
	}
	if methodReply[0] != socksVersion || methodReply[1] != socksNoAuth {
		return fail(errors.New("upstream SOCKS5 does not accept no-auth"))
	}

	address, err := encodeSOCKSAddress(host, port)
	if err != nil {
		return fail(err)
	}
	request := append([]byte{socksVersion, socksConnect, 0}, address...)
	if _, err := conn.Write(request); err != nil {
		return fail(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fail(err)
	}
	if reply[0] != socksVersion || reply[1] != 0 {
		return fail(fmt.Errorf("upstream SOCKS5 CONNECT refused (reply=%d)", reply[1]))
	}
	if _, _, err := readSOCKSAddress(conn, reply[3]); err != nil {
		return fail(err)
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func encodeSOCKSAddress(host string, port uint16) ([]byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := append([]byte{1}, ip4...)
			return binary.BigEndian.AppendUint16(out, port), nil
		}
		out := append([]byte{4}, ip.To16()...)
		return binary.BigEndian.AppendUint16(out, port), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, errors.New("invalid SOCKS5 domain length")
	}
	out := []byte{3, byte(len(host))}
	out = append(out, host...)
	return binary.BigEndian.AppendUint16(out, port), nil
}

func readSOCKSAddress(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 1:
		address := make([]byte, 4)
		if _, err := io.ReadFull(r, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	case 4:
		address := make([]byte, 16)
		if _, err := io.ReadFull(r, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return "", 0, err
		}
		address := make([]byte, int(length[0]))
		if _, err := io.ReadFull(r, address); err != nil {
			return "", 0, err
		}
		host = string(address)
	default:
		return "", 0, errors.New("unsupported SOCKS5 address type")
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(r, portBytes[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(portBytes[:]), nil
}

func writeSOCKSError(conn net.Conn, code byte) {
	_, _ = conn.Write([]byte{socksVersion, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

type udpAssociation struct {
	udp        *net.UDPConn
	control    net.Conn
	upstream   string
	udpgwPort  uint16
	clientDone chan struct{}

	mu        sync.Mutex
	client    *net.UDPAddr
	conn      net.Conn
	ids       map[string]uint16
	nextID    uint16
	writeMu   sync.Mutex
	closeOnce sync.Once
}

func (a *udpAssociation) loop() {
	buffer := make([]byte, 65535)
	for {
		_ = a.udp.SetReadDeadline(time.Now().Add(time.Second))
		n, from, err := a.udp.ReadFromUDP(buffer)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-a.clientDone:
					return
				default:
					continue
				}
			}
			return
		}
		a.mu.Lock()
		a.client = from
		a.mu.Unlock()

		host, port, payload, err := parseSOCKSUDP(buffer[:n])
		if err != nil {
			continue
		}
		dst, err := resolveUDPAddress(host, port)
		if err != nil {
			log.Printf("resolve UDP %s:%d: %v", host, port, err)
			continue
		}
		if err := a.send(dst, payload); err != nil {
			log.Printf("UDPGW send %s: %v", dst, err)
		}
	}
}

func parseSOCKSUDP(packet []byte) (string, uint16, []byte, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return "", 0, nil, errors.New("invalid SOCKS5 UDP header or fragmented datagram")
	}
	reader := strings.NewReader(string(packet[4:]))
	host, port, err := readSOCKSAddress(reader, packet[3])
	if err != nil {
		return "", 0, nil, err
	}
	consumed := len(packet[4:]) - reader.Len()
	if consumed > len(packet)-4 {
		return "", 0, nil, errors.New("invalid SOCKS5 UDP address")
	}
	return host, port, packet[4+consumed:], nil
}

func resolveUDPAddress(host string, port uint16) (*net.UDPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: int(port)}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("domain resolved to no addresses")
	}
	return &net.UDPAddr{IP: ips[0], Port: int(port)}, nil
}

func (a *udpAssociation) ensureGateway() (net.Conn, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-a.clientDone:
		return nil, errors.New("UDP association closed")
	default:
	}
	if a.conn != nil {
		return a.conn, nil
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(a.udpgwPort)))
	conn, err := dialCoreSOCKS(a.upstream, "127.0.0.1", a.udpgwPort)
	if err != nil {
		return nil, fmt.Errorf("open SSH UDPGW channel %s: %w", target, err)
	}
	a.conn = conn
	a.ids = make(map[string]uint16)
	go a.readLoop(conn)
	go a.keepalive(conn)
	return conn, nil
}

func (a *udpAssociation) send(dst *net.UDPAddr, payload []byte) error {
	conn, err := a.ensureGateway()
	if err != nil {
		return err
	}
	key := dst.String()
	a.mu.Lock()
	id, ok := a.ids[key]
	if !ok {
		a.nextID++
		if a.nextID == 0 {
			a.nextID++
		}
		id = a.nextID
		a.ids[key] = id
	}
	a.mu.Unlock()

	flags := byte(0)
	var address []byte
	if ip4 := dst.IP.To4(); ip4 != nil {
		address = append(address, ip4...)
	} else {
		flags |= udpgwIPv6
		address = append(address, dst.IP.To16()...)
	}
	address = binary.BigEndian.AppendUint16(address, uint16(dst.Port))
	packet := []byte{flags}
	packet = binary.LittleEndian.AppendUint16(packet, id)
	packet = append(packet, address...)
	packet = append(packet, payload...)
	return a.writeFrame(conn, packet)
}

func (a *udpAssociation) keepalive(conn net.Conn) {
	ticker := time.NewTicker(keepaliveEvery)
	defer ticker.Stop()
	for {
		select {
		case <-a.clientDone:
			return
		case <-ticker.C:
			a.mu.Lock()
			same := a.conn == conn
			a.mu.Unlock()
			if !same {
				return
			}
			if err := a.writeFrame(conn, []byte{udpgwKeepalive, 0, 0}); err != nil {
				a.reset(conn)
				return
			}
		}
	}
}

func (a *udpAssociation) writeFrame(conn net.Conn, packet []byte) error {
	if len(packet) > maxUDPGWFrame {
		return errors.New("UDPGW packet exceeds 65535 bytes")
	}
	frame := make([]byte, 2, len(packet)+2)
	binary.LittleEndian.PutUint16(frame, uint16(len(packet)))
	frame = append(frame, packet...)

	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err := writeAll(conn, frame); err != nil {
		a.reset(conn)
		return err
	}
	return nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (a *udpAssociation) readLoop(conn net.Conn) {
	defer a.reset(conn)
	var length [2]byte
	for {
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		n := int(binary.LittleEndian.Uint16(length[:]))
		if n < 3 {
			continue
		}
		packet := make([]byte, n)
		if _, err := io.ReadFull(conn, packet); err != nil {
			return
		}
		if packet[0]&udpgwKeepalive != 0 {
			continue
		}
		src, payload, err := parseUDPGWPacket(packet)
		if err != nil {
			continue
		}
		a.mu.Lock()
		client := a.client
		a.mu.Unlock()
		if client == nil {
			continue
		}
		response, err := encodeSOCKSUDP(src, payload)
		if err == nil {
			_, _ = a.udp.WriteToUDP(response, client)
		}
	}
}

func parseUDPGWPacket(packet []byte) (*net.UDPAddr, []byte, error) {
	if len(packet) < 3 {
		return nil, nil, errors.New("short UDPGW packet")
	}
	flags := packet[0]
	offset := 3 // flags + connection ID
	var ip net.IP
	if flags&udpgwIPv6 != 0 {
		if len(packet) < offset+18 {
			return nil, nil, errors.New("short IPv6 UDPGW packet")
		}
		ip = net.IP(append([]byte(nil), packet[offset:offset+16]...))
		offset += 16
	} else {
		if len(packet) < offset+6 {
			return nil, nil, errors.New("short IPv4 UDPGW packet")
		}
		ip = net.IP(append([]byte(nil), packet[offset:offset+4]...))
		offset += 4
	}
	port := binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	return &net.UDPAddr{IP: ip, Port: int(port)}, packet[offset:], nil
}

func encodeSOCKSUDP(src *net.UDPAddr, payload []byte) ([]byte, error) {
	packet := []byte{0, 0, 0}
	if ip4 := src.IP.To4(); ip4 != nil {
		packet = append(packet, 1)
		packet = append(packet, ip4...)
	} else {
		ip6 := src.IP.To16()
		if ip6 == nil {
			return nil, errors.New("invalid UDPGW source IP")
		}
		packet = append(packet, 4)
		packet = append(packet, ip6...)
	}
	packet = binary.BigEndian.AppendUint16(packet, uint16(src.Port))
	packet = append(packet, payload...)
	return packet, nil
}

func (a *udpAssociation) reset(conn net.Conn) {
	a.mu.Lock()
	if a.conn == conn {
		a.conn = nil
		a.ids = make(map[string]uint16)
	}
	a.mu.Unlock()
	_ = conn.Close()
}

func (a *udpAssociation) Close() {
	a.closeOnce.Do(func() {
		close(a.clientDone)
		_ = a.udp.Close()
		a.mu.Lock()
		conn := a.conn
		a.conn = nil
		a.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
	})
}
