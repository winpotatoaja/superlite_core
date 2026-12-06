// dnstt-client is the client end of a DNS tunnel.
//
// Usage:
//
//	dnstt-client [-doh URL|-dot ADDR|-udp ADDR] (-pubkey PUBKEY|-pubkey-file PUBKEYFILE) DOMAIN LOCALADDR
//
// Examples:
//
//	dnstt-client -doh https://resolver.example/dns-query -pubkey-file server.pub t.example.com 127.0.0.1:7000
//	dnstt-client -dot resolver.example:853 -pubkey-file server.pub t.example.com 127.0.0.1:7000
//
// The program supports DNS over HTTPS (DoH), DNS over TLS (DoT), and UDP DNS.
// Use one of these options:
//
//	-doh https://resolver.example/dns-query
//	-dot resolver.example:853
//	-udp resolver.example:53
//
// You can give the server's public key as a file or as a hex string. Use
// "dnstt-server -gen-key" to get the public key.
//
//	-pubkey-file server.pub
//	-pubkey 0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff
//
// DOMAIN is the root of the DNS zone reserved for the tunnel. See README for
// instructions on setting it up.
//
// LOCALADDR is the TCP address that will listen for connections and forward
// them over the tunnel.
//
// In -doh and -dot modes, the program's TLS fingerprint is camouflaged with
// uTLS by default. The specific TLS fingerprint is selected randomly from a
// weighted distribution. You can set your own distribution (or specific single
// fingerprint) using the -utls option. The special value "none" disables uTLS.
//
//	-utls '3*Firefox,2*Chrome,1*iOS'
//	-utls Firefox
//	-utls none
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// smux streams will be closed after this much time without receiving data.
const idleTimeout = 2 * time.Minute

// dnsNameCapacity returns the number of bytes remaining for encoded data after
// including domain in a DNS name.
func dnsNameCapacity(domain dns.Name) int {
	// Names must be 255 octets or shorter in total length.
	// https://tools.ietf.org/html/rfc1035#section-2.3.4
	capacity := 255
	// Subtract the length of the null terminator.
	capacity -= 1
	for _, label := range domain {
		// Subtract the length of the label and the length octet.
		capacity -= len(label) + 1
	}
	// Each label may be up to 63 bytes long and requires 64 bytes to
	// encode.
	capacity = capacity * 63 / 64
	// Base32 expands every 5 bytes to 8.
	capacity = capacity * 5 / 8
	return capacity
}

// readKeyFromFile reads a key from a named file.
func readKeyFromFile(filename string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return noise.ReadKey(f)
}

// sampleUTLSDistribution parses a weighted uTLS Client Hello ID distribution
// string of the form "3*Firefox,2*Chrome,1*iOS", matches each label to a
// utls.ClientHelloID from utlsClientHelloIDMap, and randomly samples one
// utls.ClientHelloID from the distribution.
func sampleUTLSDistribution(spec string) (*utls.ClientHelloID, error) {
	weights, labels, err := parseWeightedList(spec)
	if err != nil {
		return nil, err
	}
	var totalWeight uint64
	for _, weight := range weights {
		totalWeight += uint64(weight)
	}
	if totalWeight == 0 {
		return nil, fmt.Errorf("TLS fingerprint distribution has zero total weight")
	}
	ids := make([]*utls.ClientHelloID, 0, len(labels))
	for _, label := range labels {
		var id *utls.ClientHelloID
		if label == "none" {
			id = nil
		} else {
			id = utlsLookup(label)
			if id == nil {
				return nil, fmt.Errorf("unknown TLS fingerprint %q", label)
			}
		}
		ids = append(ids, id)
	}
	return ids[sampleWeighted(weights)], nil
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

func udpListenNetwork(addr *net.UDPAddr) string {
	if addr == nil || addr.IP == nil {
		return "udp"
	}
	if addr.IP.To4() != nil {
		return "udp4"
	}
	if addr.IP.To16() != nil {
		return "udp6"
	}
	return "udp"
}

func selectKCPWindow(requested int, httpCustom bool) (int, error) {
	if requested == 0 {
		if httpCustom {
			return 512, nil
		}
		return turbotunnel.QueueSize / 2, nil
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

func run(pubkey []byte, domain dns.Name, localAddr *net.TCPAddr, remoteAddr net.Addr, pconn net.PacketConn, httpCustom bool, qtype uint16, kcpWindow int, kcpProfile string, noiseHandshakeTimeout time.Duration) error {
	defer pconn.Close()

	var autoQTypeController interface {
		SetHTTPcustomAutoKCPConv(uint32)
		StopHTTPcustomAutoQType()
	}
	if httpCustom && qtype == 0 {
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

	mtu := dnsNameCapacity(domain) - 8 - 1 - numPadding - 1 // standard DNSTT client ID and padding overhead
	if httpCustom {
		// QTYPE 0 is an internal Auto setting, never a wire QTYPE. The
		// Base32 calculation remains conservative even if NULL is selected.
		mtu = httpCustomTransportMTU(domain, qtype)
		if qtype == 0 {
			log.Printf("HTTP Custom SlowDNS enabled: QTYPE=AUTO")
		} else {
			log.Printf("HTTP Custom SlowDNS enabled: QTYPE=%s (%d)",
				httpCustomQTypeName(qtype), qtype)
		}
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
	if httpCustom {
		profile, profileErr := selectHTTPcustomKCPProfile(kcpProfile)
		if profileErr != nil {
			return profileErr
		}
		conn.SetNoDelay(profile.nodelay, profile.interval, profile.fastresend, profile.nocwnd)
		conn.SetACKNoDelay(profile.ackNoDelay)
		conn.SetWriteDelay(profile.writeDelay)
		log.Printf("KCP profile: HTTP Custom %s nodelay=%d interval=%d fastresend=%d nc=%d ackNoDelay=%t writeDelay=%t",
			profile.name, profile.nodelay, profile.interval, profile.fastresend,
			profile.nocwnd, profile.ackNoDelay, profile.writeDelay)
	} else {
		if kcpProfile != "" && !strings.EqualFold(kcpProfile, "native") {
			return fmt.Errorf("-kcp-profile is available only with -httpcustom")
		}
		conn.SetNoDelay(
			0, // upstream default nodelay
			0, // upstream default interval
			0, // upstream default resend
			1, // nc=1 => congestion window off
		)
	}
	kcpWindow, err = selectKCPWindow(kcpWindow, httpCustom)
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

var dialerControl func(network, address string, c syscall.RawConn) error = nil

// verboseLogging enables packet-level HTTP Custom and KCP diagnostics.
var verboseLogging bool

// appendSSPluginFeatureFlags adds optional HTTP Custom settings to the
// reconstructed command line used by shadowsocks-style plugin invocation.
// These flags must be inserted before DOMAIN and LOCALADDR for flag.Parse.
func appendSSPluginFeatureFlags(args []string, pluginOptions string) []string {
	var httpCustomOption, qtypeOption, kcpWindowOption string
	var kcpProfileOption, noiseTimeoutOption, verboseOption string
	for _, option := range strings.Split(pluginOptions, ";") {
		parts := strings.SplitN(option, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		switch key {
		case "httpcustom":
			httpCustomOption = value
		case "qtype":
			qtypeOption = value
		case "kcp-window":
			kcpWindowOption = value
		case "kcp-profile":
			kcpProfileOption = value
		case "noise-timeout":
			noiseTimeoutOption = value
		case "verbose":
			verboseOption = value
		}
	}
	if strings.EqualFold(httpCustomOption, "true") ||
		strings.EqualFold(httpCustomOption, "yes") ||
		strings.EqualFold(httpCustomOption, "on") ||
		httpCustomOption == "1" {
		args = append(args, "-httpcustom")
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
	// If no command-line arguments are given, try to read options from
	// environment variables, for compatibility with shadowsocks plugins.
	// ss-local -s 0.0.0.1 -p 1 -l 1080 -k password --plugin dnstt-client --plugin-opts 'doh=https://doh.example/dns-query;domain=<domain>;pubkey=<pubkey>'
	if len(os.Args) == 1 {
		pluginOpts := os.Getenv("SS_PLUGIN_OPTIONS")
		if pluginOpts != "" {
			var transportFlag, resolver, pubkey, domainStr string

			// Parse the semicolon-separated list of options.
			options := strings.Split(pluginOpts, ";")
			for _, opt := range options {
				parts := strings.SplitN(opt, "=", 2)
				if len(parts) != 2 {
					continue
				}
				key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
				switch key {
				case "doh":
					transportFlag = "-doh"
					resolver = value
				case "dot":
					transportFlag = "-dot"
					resolver = value
				case "udp":
					transportFlag = "-udp"
					resolver = value
				case "pubkey":
					pubkey = value
				case "domain":
					domainStr = value
				case "__android_vpn":
					dialerControl = dialerControlVpn
				}
			}

			localHost := os.Getenv("SS_LOCAL_HOST")
			localPort := os.Getenv("SS_LOCAL_PORT")

			// Validate that we have all the required options, mimicking the shell script's checks.
			if transportFlag == "" {
				fmt.Fprintf(os.Stderr, "dnstt-client: SS_PLUGIN_OPTIONS must contain one of: doh, dot, or udp")
				os.Exit(1)
			}
			if resolver == "" {
				remoteHost := os.Getenv("SS_REMOTE_HOST")
				remotePort := os.Getenv("SS_REMOTE_PORT")
				if remoteHost == "" || remotePort == "" {
					fmt.Fprintf(os.Stderr, "dnstt-client: SS_PLUGIN_OPTIONS must contain one of: doh, dot, or udp")
					os.Exit(1)
				}
				resolver = net.JoinHostPort(remoteHost, remotePort)
			}
			if transportFlag == "-doh" {
				if !strings.HasPrefix(strings.ToLower(resolver), "https://") {
					resolver = "https://" + resolver + "/dns-query"
				}
			}
			if pubkey == "" {
				fmt.Fprintf(os.Stderr, "dnstt-client: SS_PLUGIN_OPTIONS must contain pubkey")
				os.Exit(1)
			}
			if domainStr == "" {
				fmt.Fprintf(os.Stderr, "dnstt-client: SS_PLUGIN_OPTIONS must contain domain")
				os.Exit(1)
			}
			if localHost == "" {
				fmt.Fprintf(os.Stderr, "dnstt-client: SS_LOCAL_HOST environment variable not set")
				os.Exit(1)
			}
			if localPort == "" {
				fmt.Fprintf(os.Stderr, "dnstt-client: SS_LOCAL_PORT environment variable not set")
				os.Exit(1)
			}

			// Reconstruct os.Args so the existing flag-parsing logic can be used.
			// Feature flags must precede the positional DOMAIN and LOCALADDR.
			args := []string{
				os.Args[0],
				transportFlag,
				resolver,
				"-pubkey",
				pubkey,
			}
			args = appendSSPluginFeatureFlags(args, pluginOpts)
			args = append(args, domainStr, net.JoinHostPort(localHost, localPort))
			os.Args = args
		}
	}

	var dohURL string
	var dotAddr string
	var pubkeyFilename string
	var pubkeyString string
	var udpAddr string
	var utlsDistribution string
	var httpCustom bool
	var slowDNSQType string
	var kcpWindow int
	var kcpProfile string
	var noiseHandshakeTimeout time.Duration

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), `Usage:
  %[1]s [-doh URL|-dot ADDR|-udp ADDR] (-pubkey PUBKEY|-pubkey-file PUBKEYFILE) DOMAIN LOCALADDR

Examples:
  %[1]s -doh https://resolver.example/dns-query -pubkey-file server.pub t.example.com 127.0.0.1:7000
  %[1]s -dot resolver.example:853 -pubkey-file server.pub t.example.com 127.0.0.1:7000

`, os.Args[0])
		flag.PrintDefaults()
		labels := make([]string, 0, len(utlsClientHelloIDMap))
		labels = append(labels, "none")
		for _, entry := range utlsClientHelloIDMap {
			labels = append(labels, entry.Label)
		}
		fmt.Fprintf(flag.CommandLine.Output(), `
Known TLS fingerprints for -utls are:
`)
		i := 0
		for i < len(labels) {
			var line strings.Builder
			fmt.Fprintf(&line, "  %s", labels[i])
			w := 2 + len(labels[i])
			i++
			for i < len(labels) && w+1+len(labels[i]) <= 72 {
				fmt.Fprintf(&line, " %s", labels[i])
				w += 1 + len(labels[i])
				i++
			}
			fmt.Fprintln(flag.CommandLine.Output(), line.String())
		}
	}
	flag.StringVar(&dohURL, "doh", "", "URL of DoH resolver")
	flag.StringVar(&dotAddr, "dot", "", "address of DoT resolver")
	flag.StringVar(&pubkeyString, "pubkey", "", fmt.Sprintf("server public key (%d hex digits)", noise.KeyLen*2))
	flag.StringVar(&pubkeyFilename, "pubkey-file", "", "read server public key from file")
	flag.StringVar(&udpAddr, "udp", "", "address of UDP DNS resolver")
	flag.BoolVar(&httpCustom, "httpcustom", false, "use HTTP Custom SlowDNS DNS framing (UDP only)")
	flag.StringVar(&slowDNSQType, "qtype", "ns", "HTTP Custom RR mode: auto, ns, cname, null, mx, txt, or srv")
	flag.IntVar(&kcpWindow, "kcp-window", 0, "KCP send/receive window (HTTP Custom defaults to 512; standard mode defaults to upstream QueueSize/2)")
	flag.StringVar(&kcpProfile, "kcp-profile", "native", "HTTP Custom KCP profile: native (default) or conservative")
	flag.DurationVar(&noiseHandshakeTimeout, "noise-timeout", 60*time.Second, "Noise NK handshake timeout; use 0 to disable")
	flag.BoolVar(&verboseLogging, "verbose", false, "enable verbose HTTP Custom and KCP packet diagnostics")
	flag.StringVar(&utlsDistribution, "utls",
		"4*random,3*Firefox_120,1*Firefox_105,3*Chrome_120,1*Chrome_102,1*iOS_14,1*iOS_13",
		"choose TLS fingerprint from weighted distribution")
	flag.Parse()

	qtype := uint16(0)
	httpCustomQueueSize := turbotunnel.QueueSize
	if noiseHandshakeTimeout < 0 {
		fmt.Fprintf(os.Stderr, "invalid -noise-timeout: value cannot be negative\n")
		os.Exit(2)
	}
	if httpCustom {
		if _, profileErr := selectHTTPcustomKCPProfile(kcpProfile); profileErr != nil {
			fmt.Fprintf(os.Stderr, "invalid -kcp-profile: %v\n", profileErr)
			os.Exit(2)
		}
		if udpAddr == "" || dohURL != "" || dotAddr != "" {
			fmt.Fprintf(os.Stderr, "-httpcustom currently requires -udp; DoH and DoT are not enabled for this mode\n")
			os.Exit(2)
		}
		parsedQType, parseErr := parseHTTPcustomQType(slowDNSQType)
		if parseErr != nil {
			fmt.Fprintf(os.Stderr, "invalid -qtype: %v\n", parseErr)
			os.Exit(2)
		}
		qtype = parsedQType

		selectedWindow, windowErr := selectKCPWindow(kcpWindow, true)
		if windowErr != nil {
			fmt.Fprintf(os.Stderr, "invalid -kcp-window: %v\n", windowErr)
			os.Exit(2)
		}
		httpCustomQueueSize = queueSizeForKCPWindow(selectedWindow)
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
		fmt.Fprintf(os.Stderr, "only one of -pubkey and -pubkey-file may be used\n")
		os.Exit(1)
	} else if pubkeyFilename != "" {
		var err error
		pubkey, err = readKeyFromFile(pubkeyFilename)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read pubkey from file: %v\n", err)
			os.Exit(1)
		}
	} else if pubkeyString != "" {
		var err error
		pubkey, err = noise.DecodeKey(pubkeyString)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pubkey format error: %v\n", err)
			os.Exit(1)
		}
	}
	if len(pubkey) == 0 {
		fmt.Fprintf(os.Stderr, "the -pubkey or -pubkey-file option is required\n")
		os.Exit(1)
	}

	utlsClientHelloID, err := sampleUTLSDistribution(utlsDistribution)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parsing -utls: %v\n", err)
		os.Exit(1)
	}
	if utlsClientHelloID != nil {
		log.Printf("uTLS fingerprint %s %s", utlsClientHelloID.Client, utlsClientHelloID.Version)
	}

	// Iterate over the remote resolver address options and select one and
	// only one.
	var remoteAddr net.Addr
	var pconn net.PacketConn
	for _, opt := range []struct {
		s string
		f func(string) (net.Addr, net.PacketConn, error)
	}{
		// -doh
		{dohURL, func(s string) (net.Addr, net.PacketConn, error) {
			addr := turbotunnel.DummyAddr{}
			var rt http.RoundTripper
			if utlsClientHelloID == nil {
				transport := http.DefaultTransport.(*http.Transport).Clone()
				// Disable DefaultTransport's default Proxy =
				// ProxyFromEnvironment setting, for conformity
				// with utlsRoundTripper and with DoT mode,
				// which do not take a proxy from the
				// environment.
				transport.Proxy = nil
				transport.DialContext = (&net.Dialer{Control: dialerControl}).DialContext
				rt = transport
			} else {
				rt = NewUTLSRoundTripper(nil, utlsClientHelloID)
			}
			pconn, err := NewHTTPPacketConn(rt, dohURL, 32)
			return addr, pconn, err
		}},
		// -dot
		{dotAddr, func(s string) (net.Addr, net.PacketConn, error) {
			addr := turbotunnel.DummyAddr{}
			var dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)
			if utlsClientHelloID == nil {
				dialTLSContext = (&tls.Dialer{
					NetDialer: &net.Dialer{
						Control: dialerControl,
					},
				}).DialContext
			} else {
				dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return utlsDialContext(ctx, network, addr, nil, utlsClientHelloID)
				}
			}
			pconn, err := NewTLSPacketConn(dotAddr, dialTLSContext)
			return addr, pconn, err
		}},
		// -udp
		{udpAddr, func(s string) (net.Addr, net.PacketConn, error) {
			addr, err := net.ResolveUDPAddr("udp", s)
			if err != nil {
				return nil, nil, err
			}
			lc := net.ListenConfig{
				Control: dialerControl,
			}
			network := udpListenNetwork(addr)
			localAddress := ":0"
			if network == "udp6" {
				localAddress = "[::]:0"
			}
			pconn, err := lc.ListenPacket(context.Background(), network, localAddress)
			return addr, pconn, err
		}},
	} {
		if opt.s == "" {
			continue
		}
		if pconn != nil {
			fmt.Fprintf(os.Stderr, "only one of -doh, -dot, and -udp may be given\n")
			os.Exit(1)
		}
		var err error
		remoteAddr, pconn, err = opt.f(opt.s)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if pconn == nil {
		fmt.Fprintf(os.Stderr, "one of -doh, -dot, or -udp is required\n")
		os.Exit(1)
	}

	if httpCustom {
		log.Printf("HTTP Custom packet queue capacity: %d incoming/outgoing", httpCustomQueueSize)
		pconn = NewHTTPcustomDNSPacketConnWithQueueSize(pconn, remoteAddr, domain, qtype, httpCustomQueueSize)
	} else {
		pconn = NewDNSPacketConnWithQueueSize(pconn, remoteAddr, domain, queueSizeForKCPWindow(kcpWindow))
	}
	err = run(pubkey, domain, localAddr, remoteAddr, pconn, httpCustom, qtype, kcpWindow, kcpProfile, noiseHandshakeTimeout)
	if err != nil {
		log.Fatal(err)
	}
}
