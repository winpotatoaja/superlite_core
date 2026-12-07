// slowdns is the OpenWrt HTTP Custom SlowDNS client.
//
// Usage:
//   slowdns -udp 1.1.1.1:53 -qtype auto -pubkey-file server.pub DOMAIN LOCALADDR
//
// It carries KCP over UDP DNS using HTTP Custom RR carriers, then Noise NK
// and smux over the resulting reliable stream. UDP + HTTP Custom is the only
// supported DNS transport.
//
// DOMAIN is the root of the DNS zone reserved for the tunnel.
// LOCALADDR is the TCP listener used by the local SSH client.

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// smux streams will be closed after this much time without receiving data.
const idleTimeout = 2 * time.Minute

// readKeyFromFile reads a key from a named file.
func readKeyFromFile(filename string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return noise.ReadKey(f)
}

func handle(local *net.TCPConn, sess *smux.Session, conv uint32) error {
	stream, err := sess.OpenStream()
	if err != nil {
		return fmt.Errorf("session %08x opening stream: %v", conv, err)
	}
	defer func() {
		log.Printf("end stream %08x:%d", conv, stream.ID())
		stream.Close()
	}()
	log.Printf("begin stream %08x:%d", conv, stream.ID())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, local)
		if err == io.EOF {
			// Treat EOF from the local TCP peer as a half-close.
			err = nil
		}
		if err != nil {
			if !errors.Is(err, io.ErrClosedPipe) {
				log.Printf("stream %08x:%d copy stream←local: %v", conv, stream.ID(), err)
			}
			local.CloseRead()
			_ = stream.Close()
			return
		}
		local.CloseRead()
		// Preserve the stream read side so the remote peer can finish its
		// response after receiving EOF on the request direction.
		if err := stream.CloseWrite(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d close stream write side: %v", conv, stream.ID(), err)
		}
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(local, stream)
		if err == io.EOF {
			// smux Stream.WriteTo may return io.EOF.
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy local←stream: %v", conv, stream.ID(), err)
		}
		local.CloseWrite()
	}()
	wg.Wait()

	return err
}

type httpCustomKCPProfile struct {
	name          string
	nodelay       int
	interval      int
	fastresend    int
	nocwnd        int
	ackNoDelay    bool
	writeDelay    bool
}

// selectHTTPcustomKCPProfile keeps the PCAP-matched native profile as default.
// The conservative profile uses upstream-style RTO/flush timing for high-RTT
// resolvers and is an opt-in diagnostic alternative.
func selectHTTPcustomKCPProfile(name string) (httpCustomKCPProfile, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "native":
		return httpCustomKCPProfile{
			name: "native", nodelay: 1, interval: 20, fastresend: 2,
			nocwnd: 1, ackNoDelay: true, writeDelay: false,
		}, nil
	case "conservative":
		return httpCustomKCPProfile{
			name: "conservative", nodelay: 0, interval: 100, fastresend: 0,
			nocwnd: 0, ackNoDelay: false, writeDelay: false,
		}, nil
	default:
		return httpCustomKCPProfile{}, fmt.Errorf("unsupported HTTP Custom KCP profile %q (choose native or conservative)", name)
	}
}

// selectKCPACKNoDelay changes only the ACK flush behavior. "profile" keeps
// the value selected by the existing native or conservative KCP profile.
func selectKCPACKNoDelay(profile httpCustomKCPProfile, override string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(override)) {
	case "", "profile":
		return profile.ackNoDelay, nil
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("unsupported KCP ACK no-delay value %q (choose profile, true, or false)", override)
	}
}

func selectKCPWindow(requested int) (int, error) {
	if requested == 0 {
		return 512, nil
	}
	if requested < 1 || requested > 4096 {
		return 0, fmt.Errorf("KCP window %d outside supported range 1..4096", requested)
	}
	return requested, nil
}

func noiseClientWithTimeout(conn net.Conn, pubkey []byte, timeout time.Duration) (io.ReadWriteCloser, error) {
	if timeout < 0 {
		return nil, fmt.Errorf("Noise handshake timeout cannot be negative")
	}
	if timeout > 0 {
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			return nil, fmt.Errorf("setting Noise handshake deadline: %w", err)
		}
	}
	rw, err := noise.NewClient(conn, pubkey)
	if err != nil {
		if timeout > 0 {
			return nil, fmt.Errorf("Noise NK handshake failed (deadline %s): %w", timeout, err)
		}
		return nil, fmt.Errorf("Noise NK handshake failed: %w", err)
	}
	if timeout > 0 {
		if err := conn.SetDeadline(time.Time{}); err != nil {
			_ = rw.Close()
			return nil, fmt.Errorf("clearing Noise handshake deadline: %w", err)
		}
	}
	return rw, nil
}

func run(pubkey []byte, domain dns.Name, localAddr *net.TCPAddr, remoteAddr net.Addr, pconn net.PacketConn, qtype uint16, kcpWindow int, kcpProfile, kcpAckNoDelay string, noiseHandshakeTimeout time.Duration) error {
	defer pconn.Close()

	var autoQTypeController interface {
		SetHTTPcustomAutoKCPConv(uint32)
		StopHTTPcustomAutoQType()
	}
	if qtype == 0 {
		controller, ok := pconn.(interface {
			SetHTTPcustomAutoKCPConv(uint32)
			StopHTTPcustomAutoQType()
		})
		if !ok {
			return fmt.Errorf("HTTP Custom Auto QTYPE controller is unavailable")
		}
		autoQTypeController = controller
		defer autoQTypeController.StopHTTPcustomAutoQType()
	}

	if noiseHandshakeTimeout < 0 {
		return fmt.Errorf("Noise handshake timeout cannot be negative")
	}

	mtu := httpCustomTransportMTU(domain, qtype)
	if qtype == 0 {
		log.Printf("HTTP Custom SlowDNS enabled: QTYPE=AUTO")
	} else {
		log.Printf("HTTP Custom SlowDNS enabled: QTYPE=%s (%d)",
			httpCustomQTypeName(qtype), qtype)
	}
	if mtu < 80 {
		return fmt.Errorf("domain %s leaves only %d bytes for payload", domain, mtu)
	}
	log.Printf("effective MTU %d", mtu)

	// Open a KCP conn on the PacketConn.
	conn, err := kcp.NewConn2(remoteAddr, nil, 0, 0, pconn)
	if err != nil {
		return fmt.Errorf("opening KCP conn: %v", err)
	}
	defer func() {
		log.Printf("end session %08x", conn.GetConv())
		conn.Close()
	}()
	log.Printf("begin session %08x", conn.GetConv())
	if autoQTypeController != nil {
		autoQTypeController.SetHTTPcustomAutoKCPConv(conn.GetConv())
	}
	// Match the recovered native HTTP Custom profile by default. The
	// conservative profile is opt-in for high-RTT or high-jitter resolvers.
	conn.SetStreamMode(true)
	profile, profileErr := selectHTTPcustomKCPProfile(kcpProfile)
	if profileErr != nil {
		return profileErr
	}
	ackNoDelay, ackNoDelayErr := selectKCPACKNoDelay(profile, kcpAckNoDelay)
	if ackNoDelayErr != nil {
		return ackNoDelayErr
	}
	conn.SetNoDelay(profile.nodelay, profile.interval, profile.fastresend, profile.nocwnd)
	conn.SetACKNoDelay(ackNoDelay)
	conn.SetWriteDelay(profile.writeDelay)
	log.Printf("KCP profile: HTTP Custom %s nodelay=%d interval=%d fastresend=%d nc=%d ackNoDelay=%t ackNoDelayMode=%s writeDelay=%t",
		profile.name, profile.nodelay, profile.interval, profile.fastresend,
		profile.nocwnd, ackNoDelay, strings.TrimSpace(kcpAckNoDelay), profile.writeDelay)
	kcpWindow, err = selectKCPWindow(kcpWindow)
	if err != nil {
		return err
	}
	conn.SetWindowSize(kcpWindow, kcpWindow)
	log.Printf("KCP window: send=%d receive=%d", kcpWindow, kcpWindow)
	if rc := conn.SetMtu(mtu); !rc {
		panic(rc)
	}

	// Put a Noise channel on top of the KCP conn. Bound the NK handshake so
	// a missing/invalid DNS downlink cannot leave the process waiting forever.
	if noiseHandshakeTimeout > 0 {
		log.Printf("Noise NK handshake started (timeout=%s)", noiseHandshakeTimeout)
	} else {
		log.Printf("Noise NK handshake started (timeout disabled)")
	}
	rw, err := noiseClientWithTimeout(conn, pubkey, noiseHandshakeTimeout)
	if err != nil {
		return err
	}
	log.Printf("Noise NK handshake completed")

	// Start a smux session on the Noise channel.
	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveTimeout = idleTimeout
	smuxConfig.MaxStreamBuffer = 1 * 1024 * 1024 // default is 65536
	sess, err := smux.Client(rw, smuxConfig)
	if err != nil {
		return fmt.Errorf("opening smux session: %v", err)
	}
	defer sess.Close()

	ln, err := net.ListenTCP("tcp", localAddr)
	if err != nil {
		return fmt.Errorf("opening local listener: %v", err)
	}
	defer ln.Close()
	log.Printf("local TCP listener ready at %s", ln.Addr())

	// A dead smux session cannot carry new streams. Closing the local listener
	// wakes AcceptTCP immediately so the supervisor can restart the session.
	listenerDone := make(chan struct{})
	go func() {
		select {
		case <-sess.CloseChan():
			_ = ln.Close()
		case <-listenerDone:
		}
	}()
	defer close(listenerDone)

	for {
		local, err := ln.AcceptTCP()
		if err != nil {
			if sess.IsClosed() {
				return fmt.Errorf("smux session %08x closed: %w", conn.GetConv(), err)
			}
			if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
				continue
			}
			return err
		}
		go func(local *net.TCPConn) {
			defer local.Close()
			if err := handle(local, sess, conn.GetConv()); err != nil {
				log.Printf("handle: %v", err)
			}
		}(local)
	}
}

// verboseLogging enables packet-level HTTP Custom and KCP diagnostics.
var verboseLogging bool

// appendSSPluginFeatureFlags adds optional HTTP Custom settings to the
// reconstructed command line used by shadowsocks-style plugin invocation.
func appendSSPluginFeatureFlags(args []string, pluginOptions string) []string {
	var qtypeOption, kcpWindowOption string
	var kcpProfileOption, kcpAckNoDelayOption, noiseTimeoutOption, verboseOption string
	for _, option := range strings.Split(pluginOptions, ";") {
		parts := strings.SplitN(option, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		switch key {
		case "qtype":
			qtypeOption = value
		case "kcp-window":
			kcpWindowOption = value
		case "kcp-profile":
			kcpProfileOption = value
		case "kcp-ack-no-delay":
			kcpAckNoDelayOption = value
		case "noise-timeout":
			noiseTimeoutOption = value
		case "verbose":
			verboseOption = value
		}
	}
	if qtypeOption != "" {
		args = append(args, "-qtype", qtypeOption)
	}
	if kcpWindowOption != "" {
		args = append(args, "-kcp-window", kcpWindowOption)
	}
	if kcpProfileOption != "" {
		args = append(args, "-kcp-profile", kcpProfileOption)
	}
	if kcpAckNoDelayOption != "" {
		args = append(args, "-kcp-ack-no-delay", kcpAckNoDelayOption)
	}
	if noiseTimeoutOption != "" {
		args = append(args, "-noise-timeout", noiseTimeoutOption)
	}
	if strings.EqualFold(verboseOption, "true") ||
		strings.EqualFold(verboseOption, "yes") ||
		strings.EqualFold(verboseOption, "on") ||
		verboseOption == "1" {
		args = append(args, "-verbose")
	}
	return args
}

func queueSizeForKCPWindow(window int) int {
	if window < turbotunnel.QueueSize {
		return turbotunnel.QueueSize
	}
	if window > turbotunnel.MaxQueueSize {
		return turbotunnel.MaxQueueSize
	}
	return window
}

func main() {
	// Support the legacy shadowsocks-plugin environment, but accept UDP only.
	if len(os.Args) == 1 {
		pluginOpts := os.Getenv("SS_PLUGIN_OPTIONS")
		if pluginOpts != "" {
			var udpResolver, pubkey, domainStr string
			for _, opt := range strings.Split(pluginOpts, ";") {
				parts := strings.SplitN(opt, "=", 2)
				if len(parts) != 2 {
					continue
				}
				key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
				switch key {
				case "udp":
					udpResolver = value
				case "pubkey":
					pubkey = value
				case "domain":
					domainStr = value
				}
			}

			localHost := os.Getenv("SS_LOCAL_HOST")
			localPort := os.Getenv("SS_LOCAL_PORT")
			if udpResolver == "" {
				remoteHost := os.Getenv("SS_REMOTE_HOST")
				remotePort := os.Getenv("SS_REMOTE_PORT")
				if remoteHost != "" && remotePort != "" {
					udpResolver = net.JoinHostPort(remoteHost, remotePort)
				}
			}
			if udpResolver == "" || pubkey == "" || domainStr == "" || localHost == "" || localPort == "" {
				fmt.Fprintln(os.Stderr, "slowdns: SS_PLUGIN_OPTIONS requires udp, pubkey, and domain; SS_LOCAL_HOST and SS_LOCAL_PORT must also be set")
				os.Exit(1)
			}

			args := []string{os.Args[0], "-udp", udpResolver, "-pubkey", pubkey}
			args = appendSSPluginFeatureFlags(args, pluginOpts)
			args = append(args, domainStr, net.JoinHostPort(localHost, localPort))
			os.Args = args
		}
	}

	var udpAddr string
	var pubkeyFilename, pubkeyString string
	var slowDNSQType string
	var kcpWindow int
	var kcpProfile string
	var kcpAckNoDelay string
	var noiseHandshakeTimeout time.Duration

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `Usage:
  %s -udp IPv4[:PORT] (-pubkey PUBKEY|-pubkey-file PUBKEYFILE) DOMAIN LOCALADDR

Example:
  %s -udp 1.1.1.1:53 -qtype auto -pubkey-file server.pub t.example.com 127.0.0.1:7000

The only supported transport is UDP with HTTP Custom DNS framing.
`, os.Args[0], os.Args[0])
		flag.PrintDefaults()
	}
	flag.StringVar(&udpAddr, "udp", "", "IPv4 address of the UDP DNS resolver (optional :port, default 53)")
	flag.StringVar(&pubkeyString, "pubkey", "", fmt.Sprintf("server public key (%d hex digits)", noise.KeyLen*2))
	flag.StringVar(&pubkeyFilename, "pubkey-file", "", "read server public key from file")
	flag.StringVar(&slowDNSQType, "qtype", "auto", "HTTP Custom RR mode: auto, ns, cname, null, mx, txt, or srv")
	flag.IntVar(&kcpWindow, "kcp-window", 512, "KCP send/receive window (1..4096)")
	flag.StringVar(&kcpProfile, "kcp-profile", "native", "HTTP Custom KCP profile: native (default) or conservative")
	flag.StringVar(&kcpAckNoDelay, "kcp-ack-no-delay", "profile", "override only KCP ACK no-delay: profile (default), true, or false")
	flag.DurationVar(&noiseHandshakeTimeout, "noise-timeout", 60*time.Second, "Noise NK handshake timeout; use 0 to disable")
	flag.BoolVar(&verboseLogging, "verbose", false, "enable verbose HTTP Custom and KCP packet diagnostics")
	flag.Parse()

	if noiseHandshakeTimeout < 0 {
		fmt.Fprintln(os.Stderr, "invalid -noise-timeout: value cannot be negative")
		os.Exit(2)
	}
	if udpAddr == "" {
		fmt.Fprintln(os.Stderr, "the -udp IPv4 resolver address is required")
		os.Exit(2)
	}
	profile, err := selectHTTPcustomKCPProfile(kcpProfile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -kcp-profile: %v\n", err)
		os.Exit(2)
	}
	if _, err := selectKCPACKNoDelay(profile, kcpAckNoDelay); err != nil {
		fmt.Fprintf(os.Stderr, "invalid -kcp-ack-no-delay: %v\n", err)
		os.Exit(2)
	}
	qtype, err := parseHTTPcustomQType(slowDNSQType)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -qtype: %v\n", err)
		os.Exit(2)
	}
	kcpWindow, err = selectKCPWindow(kcpWindow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -kcp-window: %v\n", err)
		os.Exit(2)
	}

	log.SetFlags(log.LstdFlags | log.LUTC)
	if flag.NArg() != 2 {
		flag.Usage()
		os.Exit(1)
	}

	domain, err := dns.ParseName(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid domain %+q: %v\n", flag.Arg(0), err)
		os.Exit(1)
	}
	localAddr, err := net.ResolveTCPAddr("tcp", flag.Arg(1))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var pubkey []byte
	if pubkeyFilename != "" && pubkeyString != "" {
		fmt.Fprintln(os.Stderr, "only one of -pubkey and -pubkey-file may be used")
		os.Exit(1)
	} else if pubkeyFilename != "" {
		pubkey, err = readKeyFromFile(pubkeyFilename)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read pubkey from file: %v\n", err)
			os.Exit(1)
		}
	} else if pubkeyString != "" {
		pubkey, err = noise.DecodeKey(pubkeyString)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pubkey format error: %v\n", err)
			os.Exit(1)
		}
	}
	if len(pubkey) == 0 {
		fmt.Fprintln(os.Stderr, "the -pubkey or -pubkey-file option is required")
		os.Exit(1)
	}

	remoteAddr, err := net.ResolveUDPAddr("udp4", udpAddr)
	if err != nil || remoteAddr == nil || remoteAddr.IP == nil || remoteAddr.IP.To4() == nil {
		if err == nil {
			err = fmt.Errorf("resolver must resolve to an IPv4 address")
		}
		fmt.Fprintf(os.Stderr, "invalid UDP resolver %q: %v\n", udpAddr, err)
		os.Exit(1)
	}
	pconn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "opening UDP socket: %v\n", err)
		os.Exit(1)
	}

	httpCustomQueueSize := queueSizeForKCPWindow(kcpWindow)
	log.Printf("HTTP Custom packet queue capacity: %d incoming/outgoing", httpCustomQueueSize)
	pconn = NewHTTPcustomDNSPacketConnWithQueueSize(pconn, remoteAddr, domain, qtype, httpCustomQueueSize)
	if err := run(pubkey, domain, localAddr, remoteAddr, pconn, qtype, kcpWindow, kcpProfile, kcpAckNoDelay, noiseHandshakeTimeout); err != nil {
		log.Fatal(err)
	}
}
