package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const (
	autoHandshakeReplayLimit = 4
	autoHandshakeReplayQueue = 32

	// How many bytes of random padding to insert into queries.
	numPadding = 3
	// In an otherwise empty polling query, insert even more random padding,
	// to reduce the chance of a cache hit. Cannot be greater than 31,
	// because the prefix codes indicating padding start at 224.
	numPaddingForPoll = 8

	// sendLoop sends an empty polling query after a period without a send.
	// Standard DNSTT starts at initPollDelay; HTTP Custom starts at
	// httpCustomInitPollDelay. The interval doubles on timeout, up to
	// maxPollDelay for standard DNSTT or httpCustomMaxPollDelay for HTTP Custom.
	// Sending data or an immediate poll resets it to the mode's initial delay.
	initPollDelay                   = 500 * time.Millisecond
	httpCustomInitPollDelay         = 125 * time.Millisecond
	maxPollDelay                    = 10 * time.Second
	httpCustomMaxPollDelay = 1 * time.Second
	pollDelayMultiplier              = 2.0

	// A limit on the number of empty poll requests we may send in a burst
	// as a result of receiving data.
	pollLimit = 16

	httpCustomAutoProbeInterval = 2 * time.Second
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// DNSPacketConn provides a packet-sending and -receiving interface over various
// forms of DNS. It handles the details of how packets and padding are encoded
// as a DNS name in the Question section of an upstream query, and as a TXT RR
// in downstream responses.
//
// DNSPacketConn does not handle the mechanics of actually sending and receiving
// encoded DNS messages. That is rather the responsibility of some other
// net.PacketConn such as net.UDPConn, HTTPPacketConn, or TLSPacketConn, one of
// which must be provided to NewDNSPacketConn.
//
// We don't have a need to match up a query and a response by ID. Queries and
// responses are vehicles for carrying data and for our purposes don't need to
// be correlated. When sending a query, we generate a random ID, and when
// receiving a response, we ignore the ID.
type httpCustomReplayPacket struct {
	packet []byte
	qtype  uint16
}

type DNSPacketConn struct {
	clientID   turbotunnel.ClientID
	domain     dns.Name
	httpCustom           bool
	qtype                uint16
	autoQType            bool
	autoQTypeCurrent     atomic.Uint32
	autoQTypeConv        atomic.Uint32
	autoQTypeConvSet     atomic.Bool
	autoQTypeMu          sync.Mutex
	autoQTypeLocked      bool
	autoHandshakePackets [][]byte
	autoHandshakeKeys    map[string]struct{}
	autoReplayChan       chan httpCustomReplayPacket
	autoQTypeStop        chan struct{}
	autoQTypeStopOnce    sync.Once
	httpCustomSendCount  uint64
	httpCustomRecvCount uint64
	// Sending on pollChan permits sendLoop to send an empty polling query.
	// sendLoop also does its own polling according to a time schedule.
	pollChan chan struct{}
	transport net.PacketConn
	closeOnce sync.Once
	closeErr  error
	loopWG    sync.WaitGroup
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*turbotunnel.QueuePacketConn
}

// NewDNSPacketConn creates a new DNSPacketConn. transport, through its WriteTo
// and ReadFrom methods, handles the actual sending and receiving the DNS
// messages encoded by DNSPacketConn. addr is the address to be passed to
// transport.WriteTo whenever a message needs to be sent.
const defaultHTTPcustomQueueSize = 512

func NewDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name) *DNSPacketConn {
	return NewDNSPacketConnWithQueueSize(transport, addr, domain, turbotunnel.QueueSize)
}

// NewDNSPacketConnWithQueueSize scales the local packet queues with a custom
// KCP window while preserving the upstream-compatible default constructor.
func NewDNSPacketConnWithQueueSize(transport net.PacketConn, addr net.Addr, domain dns.Name, queueSize int) *DNSPacketConn {
	return newDNSPacketConn(transport, addr, domain, false, dns.RRTypeTXT, queueSize)
}

// NewHTTPcustomDNSPacketConn creates a DNSPacketConn using HTTP Custom SlowDNS
// framing and the selected DNS resource-record carrier. A qtype of zero enables
// automatic RR probing. The KCP, Noise NK, and smux stack remains unchanged.
func NewHTTPcustomDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name, qtype uint16) *DNSPacketConn {
	return NewHTTPcustomDNSPacketConnWithQueueSize(transport, addr, domain, qtype, defaultHTTPcustomQueueSize)
}

// NewHTTPcustomDNSPacketConnWithQueueSize sizes both packet queues for the
// selected KCP window. The standard DNSTT constructor keeps its upstream size.
func NewHTTPcustomDNSPacketConnWithQueueSize(transport net.PacketConn, addr net.Addr, domain dns.Name, qtype uint16, queueSize int) *DNSPacketConn {
	return newDNSPacketConn(transport, addr, domain, true, qtype, queueSize)
}

func newDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name, httpCustom bool, qtype uint16, queueSize int) *DNSPacketConn {
	// ClientID is the stable 8-byte session prefix in the QNAME for both
	// standard DNSTT and native HTTP Custom-compatible framing.
	clientID := turbotunnel.NewClientID()
	autoQType := httpCustom && qtype == 0
	if autoQType {
		qtype = httpCustomAutoQTypes[0]
	}
	c := &DNSPacketConn{
		clientID:        clientID,
		domain:          domain,
		transport:       transport,
		httpCustom:      httpCustom,
		qtype:           qtype,
		autoQType:       autoQType,
		pollChan:           make(chan struct{}, pollLimit),
		QueuePacketConn:    turbotunnel.NewQueuePacketConnWithQueueSize(clientID, 0, queueSize),
	}
	if autoQType {
		c.autoQTypeCurrent.Store(uint32(qtype))
		c.autoHandshakeKeys = make(map[string]struct{}, autoHandshakeReplayLimit)
		c.autoReplayChan = make(chan httpCustomReplayPacket, autoHandshakeReplayQueue)
		c.autoQTypeStop = make(chan struct{})
		log.Printf("HTTPCustom AUTO enabled; probing NS, TXT, CNAME, SRV, MX, NULL every %s",
			httpCustomAutoProbeInterval)
		c.loopWG.Add(1)
		go func() {
			defer c.loopWG.Done()
			c.autoHTTPcustomQTypeLoop()
		}()
	}
	c.loopWG.Add(2)
	go func() {
		defer c.loopWG.Done()
		err := c.recvLoop(transport)
		if err != nil {
			select {
			case <-c.QueuePacketConn.Done():
				return
			default:
				log.Printf("recvLoop: %v", err)
				// An unexpected receive failure means this transport is no
				// longer usable. Close it asynchronously so this goroutine
				// can leave before Close waits for all loops.
				go c.Close()
			}
		}
	}()
	go func() {
		defer c.loopWG.Done()
		err := c.sendLoop(transport, addr)
		if err != nil {
			select {
			case <-c.QueuePacketConn.Done():
			default:
				log.Printf("sendLoop: %v", err)
				go c.Close()
			}
		}
	}()
	return c
}

// Close stops the Auto probe, unblocks the packet loops, and closes the
// underlying transport so recvLoop cannot remain blocked in ReadFrom.
func (c *DNSPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.stopHTTPcustomAutoProbe()
		_ = c.QueuePacketConn.Close()
		if c.transport != nil {
			c.closeErr = c.transport.Close()
		}
		c.loopWG.Wait()
	})
	return c.closeErr
}

func (c *DNSPacketConn) currentHTTPcustomQType() uint16 {
	if c.autoQType {
		return uint16(c.autoQTypeCurrent.Load())
	}
	return c.qtype
}

func (c *DNSPacketConn) initialPollDelay() time.Duration {
	if c.httpCustom {
		return httpCustomInitPollDelay
	}
	return initPollDelay
}

func (c *DNSPacketConn) pollDelayCeiling() time.Duration {
	if c.httpCustom {
		return httpCustomMaxPollDelay
	}
	return maxPollDelay
}

func (c *DNSPacketConn) SetHTTPcustomAutoKCPConv(conv uint32) {
	if c.autoQType {
		c.autoQTypeConv.Store(conv)
		c.autoQTypeConvSet.Store(true)
	}
}

func (c *DNSPacketConn) stopHTTPcustomAutoProbe() {
	if c.autoQType && c.autoQTypeStop != nil {
		c.autoQTypeStopOnce.Do(func() {
			close(c.autoQTypeStop)
		})
	}
}

func (c *DNSPacketConn) StopHTTPcustomAutoQType() {
	c.stopHTTPcustomAutoProbe()
}

// sendHTTPcustomAutoFresh atomically retains the first KCP PUSH datagrams,
// snapshots the active QTYPE, and sends the packet using that same QTYPE.
// Holding autoQTypeMu across the send prevents a probe transition from making
// a fresh packet and its queued replay duplicate each other on the new carrier.
func (c *DNSPacketConn) sendHTTPcustomAutoFresh(transport net.PacketConn, packet []byte, addr net.Addr) error {
	c.autoQTypeMu.Lock()
	defer c.autoQTypeMu.Unlock()

	qtype := uint16(c.autoQTypeCurrent.Load())
	conv := c.autoQTypeConv.Load()
	packetKey := ""
	if !c.autoQTypeLocked && len(packet) > 0 && c.autoQTypeConvSet.Load() {
		if key, ok := httpCustomKCPPushKey(packet, conv); ok {
			packetKey = key
			if len(c.autoHandshakePackets) < autoHandshakeReplayLimit {
				if _, exists := c.autoHandshakeKeys[key]; !exists {
					c.autoHandshakeKeys[key] = struct{}{}
					c.autoHandshakePackets = append(c.autoHandshakePackets, append([]byte(nil), packet...))
				}
			}
		}
	}

	// A fresh packet may already have been removed from OutgoingQueue when
	// Auto-QTYPE changes. In that case it reaches this function after the
	// transition and could otherwise overtake the replay queued for the new
	// carrier. Flush those pending replays under the same lock before sending
	// fresh KCP output, and suppress the fresh copy if its identical datagram
	// was successfully replayed.
	pending := make([]httpCustomReplayPacket, 0, len(c.autoReplayChan))
	for i := len(c.autoReplayChan); i > 0; i-- {
		select {
		case replay := <-c.autoReplayChan:
			pending = append(pending, replay)
		default:
			i = 0
		}
	}
	replayedKeys := make(map[string]struct{}, len(pending))
	var firstErr error
	for _, replay := range pending {
		if c.autoQTypeLocked || replay.qtype != qtype {
			continue
		}
		if err := c.sendHTTPcustomWithQType(transport, replay.packet, addr, replay.qtype); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if key, ok := httpCustomKCPPushKey(replay.packet, conv); ok {
			replayedKeys[key] = struct{}{}
		}
	}
	if packetKey != "" {
		if _, alreadyReplayed := replayedKeys[packetKey]; alreadyReplayed {
			return firstErr
		}
	}
	if err := c.sendHTTPcustomWithQType(transport, packet, addr, qtype); err != nil {
		if firstErr != nil {
			return fmt.Errorf("send Auto-QTYPE replay: %v; send fresh packet: %w", firstErr, err)
		}
		return err
	}
	return firstErr
}

// sendHTTPcustomAutoReplay serializes the replay with Auto locking. A replay
// queued for an old candidate is discarded; no handshake packet is sent after
// a matching server KCP PUSH has locked the carrier.
func (c *DNSPacketConn) sendHTTPcustomAutoReplay(transport net.PacketConn, replay httpCustomReplayPacket, addr net.Addr) error {
	c.autoQTypeMu.Lock()
	defer c.autoQTypeMu.Unlock()
	if c.autoQTypeLocked || uint16(c.autoQTypeCurrent.Load()) != replay.qtype {
		return nil
	}
	return c.sendHTTPcustomWithQType(transport, replay.packet, addr, replay.qtype)
}

func (c *DNSPacketConn) lockHTTPcustomAutoQType(qtype uint16) bool {
	if !c.autoQType || !isHTTPcustomQType(qtype) {
		return false
	}
	c.autoQTypeMu.Lock()
	if c.autoQTypeLocked {
		c.autoQTypeMu.Unlock()
		return false
	}
	c.autoQTypeCurrent.Store(uint32(qtype))
	c.autoQTypeLocked = true
	c.autoHandshakePackets = nil
	c.autoHandshakeKeys = nil
	c.autoQTypeMu.Unlock()
	c.stopHTTPcustomAutoProbe()
	log.Printf("HTTPCustom AUTO selected QTYPE=%s after matching KCP PUSH", httpCustomQTypeName(qtype))
	return true
}

func (c *DNSPacketConn) advanceHTTPcustomAutoQType() (uint16, bool) {
	c.autoQTypeMu.Lock()
	if c.autoQTypeLocked {
		current := uint16(c.autoQTypeCurrent.Load())
		c.autoQTypeMu.Unlock()
		return current, false
	}
	next := nextHTTPcustomQType(uint16(c.autoQTypeCurrent.Load()))
	c.autoQTypeCurrent.Store(uint32(next))
	cached := make([][]byte, len(c.autoHandshakePackets))
	for i, packet := range c.autoHandshakePackets {
		cached[i] = append([]byte(nil), packet...)
	}

	// Queue the replay before releasing autoQTypeMu. A concurrent fresh KCP
	// packet cannot observe the new QTYPE and overtake its matching replay.
	// sendHTTPcustomAutoReplay takes the same mutex before transmitting.
	queued := 0
	for _, packet := range cached {
		select {
		case c.autoReplayChan <- httpCustomReplayPacket{packet: packet, qtype: next}:
			queued++
		default:
			log.Printf("HTTPCustom AUTO replay queue full; skipped one handshake packet")
		}
	}
	if queued == 0 {
		select {
		case c.pollChan <- struct{}{}:
		default:
		}
	}
	c.autoQTypeMu.Unlock()

	if queued > 0 {
		log.Printf("HTTPCustom AUTO replaying %d initial KCP packet(s) with QTYPE=%s", queued, httpCustomQTypeName(next))
	}
	log.Printf("HTTPCustom AUTO probing QTYPE=%s", httpCustomQTypeName(next))
	return next, true
}

func (c *DNSPacketConn) autoHTTPcustomQTypeLoop() {
	ticker := time.NewTicker(httpCustomAutoProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.autoQTypeStop:
			return
		case <-ticker.C:
			if _, ok := c.advanceHTTPcustomAutoQType(); !ok {
				return
			}
		}
	}
}

// dnsResponsePayload extracts the downstream payload of a DNS response, encoded
// into the RDATA of a TXT RR. It returns nil if the message doesn't pass format
// checks, or if the name in its Question entry is not a subdomain of domain.
func dnsResponsePayload(resp *dns.Message, domain dns.Name) []byte {
	if resp.Flags&0x8000 != 0x8000 {
		// QR != 1, this is not a response.
		return nil
	}
	if resp.Flags&0x000f != dns.RcodeNoError {
		return nil
	}

	if len(resp.Answer) != 1 {
		return nil
	}
	answer := resp.Answer[0]

	_, ok := answer.Name.TrimSuffix(domain)
	if !ok {
		// Not the name we are expecting.
		return nil
	}

	if answer.Type != dns.RRTypeTXT {
		// We only support TYPE == TXT.
		return nil
	}
	payload, err := dns.DecodeRDataTXT(answer.Data)
	if err != nil {
		return nil
	}

	return payload
}

// nextPacket reads the next length-prefixed packet from r. It returns a nil
// error only when a complete packet was read. It returns io.EOF only when there
// were 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when
// EOF occurs in the middle of an encoded packet.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	for {
		var n uint16
		err := binary.Read(r, binary.BigEndian, &n)
		if err != nil {
			// We may return a real io.EOF only here.
			return nil, err
		}
		p := make([]byte, n)
		_, err = io.ReadFull(r, p)
		// Here we must change io.EOF to io.ErrUnexpectedEOF.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return p, err
	}
}

// recvLoop repeatedly calls transport.ReadFrom to receive a DNS message,
// extracts its payload and breaks it into packets, and stores the packets in a
// queue to be returned from a future call to c.ReadFrom.
//
// Whenever we receive a DNS response containing at least one data packet, we
// send on c.pollChan to permit sendLoop to send an immediate polling queries.
// KCP itself will also send an ACK packet for incoming data, which is
// effectively a second poll. Therefore, each time we receive data, we send up
// to 2 polling queries (or 1 + f polling queries, if KCP only ACKs an f
// fraction of incoming data). We say "up to" because sendLoop will discard an
// empty polling query if it has an organic non-empty packet to send (this goes
// also for KCP's organic ACK packets).
//
// The intuition behind polling immediately after receiving is that if server
// has just had something to send, it may have more to send, and in order for
// the server to send anything, we must give it a query to respond to. The
// intuition behind polling *2 times* (or 1 + f times) is similar to TCP slow
// start: we want to maintain some number of queries "in flight", and the faster
// the server is sending, the higher that number should be. If we polled only
// once for each received packet, we would tend to have only one query in flight
// at a time, ping-pong style. The first polling query replaces the in-flight
// query that has just finished its duty in returning data to us; the second
// grows the effective in-flight window proportional to the rate at which
// data-carrying responses are being received. Compare to Eq. (2) of
// https://tools.ietf.org/html/rfc5681#section-3.1. The differences are that we
// count messages, not bytes, and we don't maintain an explicit window. If a
// response comes back without data, or if a query or response is dropped by the
// network, then we don't poll again, which decreases the effective in-flight
// window.
func (c *DNSPacketConn) recvLoop(transport net.PacketConn) error {
	for {
		var buf [4096]byte
		n, addr, err := transport.ReadFrom(buf[:])
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				log.Printf("ReadFrom temporary error: %v", err)
				continue
			}
			return err
		}

		// Got a response. Try to parse it as a DNS message.
		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			log.Printf("MessageFromWireFormat: %v", err)
			continue
		}

		var payload []byte
		responseQType := c.currentHTTPcustomQType()
		if c.autoQType {
			responseQType = httpCustomResponseQType(&resp, responseQType)
		}
		if c.httpCustom {
			payload = decodeHTTPcustomAnswer(buf[:n], &resp, c.domain, responseQType)
			c.httpCustomRecvCount++
			count := c.httpCustomRecvCount
			if verboseLogging && (count <= 30 || count%50 == 0) {
				qname := "<none>"
				if len(resp.Question) > 0 {
					qname = resp.Question[0].Name.String()
				}
				log.Printf("HTTPCustom RX #%d id=%04x flags=%04x rcode=%d qtype=%s(%d) q=%s answers=%d authority=%d additional=%d decoded=%dB",
					count, resp.ID, resp.Flags, resp.Rcode(), httpCustomQTypeName(responseQType), responseQType, qname, len(resp.Answer), len(resp.Authority), len(resp.Additional), len(payload))
				for i, rr := range resp.Answer {
					rdata := rr.Data
					if len(rdata) > 64 {
						rdata = rdata[:64]
					}
					log.Printf("HTTPCustom RR[%d] owner=%s type=%d class=%d ttl=%d rdlen=%d offset=%d rdata=%x",
						i, rr.Name.String(), rr.Type, rr.Class, rr.TTL, len(rr.Data), rr.RDataOffset, rdata)
				}
			}
		} else {
			payload = dnsResponsePayload(&resp, c.domain)
		}

		// Pull out the packets contained in the payload.
		r := bytes.NewReader(payload)
		any := false
		for {
			p, err := nextPacket(r)
			if err != nil {
				break
			}
			any = true
			if c.httpCustom && c.autoQType && c.autoQTypeConvSet.Load() &&
				httpCustomHasKCPPush(p, c.autoQTypeConv.Load()) {
				c.lockHTTPcustomAutoQType(responseQType)
			}
			if c.httpCustom && c.httpCustomRecvCount <= 30 {
				logHTTPcustomKCP("RX", p)
			}
			c.QueuePacketConn.QueueIncoming(p, addr)
		}

		// If the payload contained one or more packets, permit sendLoop
		// to poll immediately. ACKs on received data will effectively
		// serve as another stream of polls whose rate is proportional
		// to the rate of incoming packets.
		if any {
			select {
			case c.pollChan <- struct{}{}:
			default:
			}
		}
	}
}

// chunks breaks p into non-empty subslices of at most n bytes, greedily so that
// only final subslice has length < n.
func chunks(p []byte, n int) [][]byte {
	var result [][]byte
	for len(p) > 0 {
		sz := len(p)
		if sz > n {
			sz = n
		}
		result = append(result, p[:sz])
		p = p[sz:]
	}
	return result
}

// send sends p as a single packet encoded into a DNS query, using
// transport.WriteTo(query, addr). The length of p must be less than 224 bytes.
//
// Here is an example of how a packet is encoded into a DNS name, using
//
//	p = "supercalifragilisticexpialidocious"
//	c.clientID = "CLIENTID"
//	domain = "t.example.com"
//
// as the input.
//
//  0. Start with the raw packet contents.
//
//	supercalifragilisticexpialidocious
//
//  1. Length-prefix the packet and add random padding. A length prefix L < 0xe0
//     means a data packet of L bytes. A length prefix L ≥ 0xe0 means padding
//     of L − 0xe0 bytes (not counting the length of the length prefix itself).
//
//	\xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  2. Prefix the ClientID.
//
//	CLIENTID\xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  3. Base32-encode, without padding and in lower case.
//
//	ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3djmrxwg2lpovzq
//
//  4. Break into labels of at most 63 octets.
//
//	ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq
//
//  5. Append the domain.
//
//	ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq.t.example.com
func (c *DNSPacketConn) send(transport net.PacketConn, p []byte, addr net.Addr) error {
	if c.httpCustom {
		return c.sendHTTPcustom(transport, p, addr)
	}
	var decoded []byte
	{
		if len(p) >= 224 {
			return fmt.Errorf("too long")
		}
		var buf bytes.Buffer
		// ClientID
		buf.Write(c.clientID[:])
		n := numPadding
		if len(p) == 0 {
			n = numPaddingForPoll
		}
		// Padding / cache inhibition
		buf.WriteByte(byte(224 + n))
		io.CopyN(&buf, rand.Reader, int64(n))
		// Packet contents
		if len(p) > 0 {
			buf.WriteByte(byte(len(p)))
			buf.Write(p)
		}
		decoded = buf.Bytes()
	}

	encoded := make([]byte, base32Encoding.EncodedLen(len(decoded)))
	base32Encoding.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	labels := chunks(encoded, 63)
	labels = append(labels, c.domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return err
	}

	var id uint16
	binary.Read(rand.Reader, binary.BigEndian, &id)
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{
				Name:  name,
				Type:  dns.RRTypeTXT,
				Class: dns.ClassIN,
			},
		},
		// EDNS(0)
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: 4096, // requester's UDP payload size
				TTL:   0,    // extended RCODE and flags
				Data:  []byte{},
			},
		},
	}
	buf, err := query.WireFormat()
	if err != nil {
		return err
	}

	_, err = transport.WriteTo(buf, addr)
	return err
}

// sendLoop takes packets that have been written using c.WriteTo, and sends them
// on the network using send. It also does polling with empty packets when
// requested by pollChan or after a timeout.
func (c *DNSPacketConn) sendLoop(transport net.PacketConn, addr net.Addr) error {
	pollDelay := c.initialPollDelay()
	pollTimer := time.NewTimer(pollDelay)
	defer pollTimer.Stop()
	var lastIncomingDrops, lastOutgoingDrops uint64
	for {
		select {
		case <-c.QueuePacketConn.Done():
			return nil
		default:
		}
		var p []byte
		var replayQType uint16
		isReplay := false
		outgoing := c.QueuePacketConn.OutgoingQueue(addr)
		pollTimerExpired := false

		// Replay packets have priority over fresh KCP output and empty polls.
		select {
		case replay := <-c.autoReplayChan:
			p = replay.packet
			replayQType = replay.qtype
			isReplay = true
		default:
		}
		if !isReplay {
			select {
			case replay := <-c.autoReplayChan:
				p = replay.packet
				replayQType = replay.qtype
				isReplay = true
			default:
				// Prioritize fresh KCP data over an empty poll.
				select {
				case p = <-outgoing:
				default:
					select {
					case <-c.QueuePacketConn.Done():
						return nil
					case replay := <-c.autoReplayChan:
						p = replay.packet
						replayQType = replay.qtype
						isReplay = true
					case p = <-outgoing:
					case <-c.pollChan:
					case <-pollTimer.C:
						pollTimerExpired = true
					}
				}
			}
		}

		if len(p) > 0 {
			// A data-carrying packet displaces one pending poll
			// opportunity, if any.
			select {
			case <-c.pollChan:
			default:
			}
		}

		if pollTimerExpired {
			// We're polling because it's been a while since we last
			// polled. Increase the poll delay.
			pollDelay = time.Duration(float64(pollDelay) * pollDelayMultiplier)
			maxDelay := c.pollDelayCeiling()
			if pollDelay > maxDelay {
				pollDelay = maxDelay
			}
		} else {
			// We're sending an actual data packet, or we're polling
			// in response to a received packet. Reset the poll
			// delay to initial.
			if !pollTimer.Stop() {
	                select {
	                case <-pollTimer.C:
	                default:
	                }
            }
			pollDelay = c.initialPollDelay()
		}
		pollTimer.Reset(pollDelay)

		// Unlike in the server, in the client we assume that because
		// the data capacity of queries is so limited, it's not worth
		// trying to send more than one packet per query.
		var err error
		if isReplay {
			err = c.sendHTTPcustomAutoReplay(transport, httpCustomReplayPacket{packet: p, qtype: replayQType}, addr)
		} else if c.autoQType {
			err = c.sendHTTPcustomAutoFresh(transport, p, addr)
		} else {
			err = c.send(transport, p, addr)
		}
		if err != nil {
			select {
			case <-c.QueuePacketConn.Done():
				return nil
			default:
				log.Printf("send: %v", err)
			}
		}
		incomingDrops, outgoingDrops := c.QueueDropCounts()
		if incomingDrops != lastIncomingDrops || outgoingDrops != lastOutgoingDrops {
			log.Printf("DNSTT packet queue drops: incoming=%d outgoing=%d", incomingDrops, outgoingDrops)
			lastIncomingDrops, lastOutgoingDrops = incomingDrops, outgoingDrops
		}
	}
}
