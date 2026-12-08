package main

import (
	"bytes"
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

	numPadding = 3
	numPaddingForPoll = 8

	httpCustomInitPollDelay = 125 * time.Millisecond
	httpCustomMaxPollDelay  = 1 * time.Second
	pollDelayMultiplier     = 2.0
	pollLimit               = 16

	httpCustomAutoProbeInterval = 2 * time.Second

	// Give KCP a short chance to enqueue its ACK before sending a redundant NS poll.
	httpCustomNSPollACKGrace = 100 * time.Microsecond
)

// DNSPacketConn provides the UDP DNS framing used by HTTP Custom SlowDNS.
// KCP datagrams are encoded into DNS question/answer carriers over UDP.
type httpCustomReplayPacket struct {
	packet []byte
	qtype  uint16
}

type DNSPacketConn struct {
	clientID   turbotunnel.ClientID
	domain     dns.Name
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
	pollChan chan httpCustomPollRequest
	pollStats httpCustomPollStats
	transport net.PacketConn
	closeOnce sync.Once
	closeErr  error
	loopWG    sync.WaitGroup
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*turbotunnel.QueuePacketConn
}

// DNSPacketConn encodes KCP datagrams into UDP HTTP Custom DNS messages.
const defaultHTTPcustomQueueSize = 512

// NewHTTPcustomDNSPacketConn creates a UDP HTTP Custom transport.
func NewHTTPcustomDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name, qtype uint16) *DNSPacketConn {
	return NewHTTPcustomDNSPacketConnWithQueueSize(transport, addr, domain, qtype, defaultHTTPcustomQueueSize)
}

// NewHTTPcustomDNSPacketConnWithQueueSize sizes both packet queues for the
// selected KCP window. A qtype of zero enables Auto-QTYPE probing.
func NewHTTPcustomDNSPacketConnWithQueueSize(transport net.PacketConn, addr net.Addr, domain dns.Name, qtype uint16, queueSize int) *DNSPacketConn {
	autoQType := qtype == 0
	if autoQType {
		qtype = httpCustomAutoQTypes[0]
	}
	clientID := turbotunnel.NewClientID()
	c := &DNSPacketConn{
		clientID:        clientID,
		domain:          domain,
		transport:       transport,
		qtype:           qtype,
		autoQType:       autoQType,
		pollChan:        make(chan httpCustomPollRequest, pollLimit),
		QueuePacketConn: turbotunnel.NewQueuePacketConnWithQueueSize(clientID, 0, queueSize),
	}
	if autoQType {
		c.autoQTypeCurrent.Store(uint32(qtype))
		c.autoHandshakeKeys = make(map[string]struct{}, autoHandshakeReplayLimit)
		c.autoReplayChan = make(chan httpCustomReplayPacket, autoHandshakeReplayQueue)
		c.autoQTypeStop = make(chan struct{})
		log.Printf("HTTPCustom AUTO enabled; probing TXT, NS, CNAME, SRV, MX, NULL every %s", httpCustomAutoProbeInterval)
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
	return httpCustomInitPollDelay
}

// takeHTTPcustomPacketForSelectedPoll closes the race where sendLoop selects a
// poll token while a replay or outgoing KCP packet is already ready. Replay
// packets keep priority; otherwise an outgoing packet uses the selected poll
// opportunity instead of emitting an empty DNS poll.
func takeHTTPcustomPacketForSelectedPoll(
	autoReplay <-chan httpCustomReplayPacket,
	outgoing <-chan []byte,
) (packet []byte, replayQType uint16, isReplay, rescuedByOutgoing bool) {
	select {
	case replay := <-autoReplay:
		return replay.packet, replay.qtype, true, false
	default:
	}

	select {
	case packet := <-outgoing:
		return packet, 0, false, true
	default:
		return nil, 0, false, false
	}
}

// shouldWaitHTTPcustomNSPollACK limits the ACK grace period to explicit NS
// transfers after receiving KCP PUSH data. Auto and other carriers keep their
// existing polling behavior.
func shouldWaitHTTPcustomNSPollACK(autoQType bool, qtype uint16, request httpCustomPollRequest) bool {
	return !autoQType &&
		qtype == httpCustomQTypeNS &&
		request.source == httpCustomPollFromRX &&
		request.receivedPushSegments > 0
}

// waitHTTPcustomOutgoingForPoll waits briefly for an outgoing KCP packet
// (normally the ACK generated by the receive path) after an NS response.
// The wait is bounded and can be interrupted by connection shutdown.
func waitHTTPcustomOutgoingForPoll(
	outgoing <-chan []byte,
	done <-chan struct{},
	grace time.Duration,
) (packet []byte, rescued, stopped bool, waited time.Duration) {
	if grace <= 0 {
		return nil, false, false, 0
	}
	select {
	case <-done:
		return nil, false, true, 0
	default:
	}

	started := time.Now()
	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case packet := <-outgoing:
		select {
		case <-done:
			return nil, false, true, time.Since(started)
		default:
		}
		return packet, true, false, time.Since(started)
	case <-done:
		return nil, false, true, time.Since(started)
	case <-timer.C:
		select {
		case <-done:
			return nil, false, true, time.Since(started)
		default:
		}
		return nil, false, false, time.Since(started)
	}
}

func (c *DNSPacketConn) pollDelayCeiling() time.Duration {
	return httpCustomMaxPollDelay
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
		request := httpCustomPollRequest{source: httpCustomPollFromAutoProbe}
		if verboseLogging {
			request.queuedAt = time.Now()
		}
		select {
		case c.pollChan <- request:
			if verboseLogging {
				c.pollStats.autoTokensQueued.Add(1)
			}
		default:
			if verboseLogging {
				c.pollStats.autoTokensDropped.Add(1)
			}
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

		responseQType := c.currentHTTPcustomQType()
		if c.autoQType {
			responseQType = httpCustomResponseQType(&resp, responseQType)
		}
		payload := decodeHTTPcustomAnswer(buf[:n], &resp, c.domain, responseQType)
		if verboseLogging && responseQType == httpCustomQTypeNS {
			c.pollStats.recordNSResponse(uint64(len(resp.Answer)), uint64(len(payload)))
		}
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

		// Pull out the packets contained in the payload.
		r := bytes.NewReader(payload)
		any := false
		var receivedPushSegments uint64
		for {
			p, err := nextPacket(r)
			if err != nil {
				break
			}
			any = true
			if verboseLogging {
				_, push, _, valid := countHTTPcustomKCPCommands(p)
				if valid {
					receivedPushSegments += push
					c.pollStats.rxPushSegmentsReceived.Add(push)
				}
			}
			if c.autoQType && c.autoQTypeConvSet.Load() &&
				httpCustomHasKCPPush(p, c.autoQTypeConv.Load()) {
				c.lockHTTPcustomAutoQType(responseQType)
			}
			if c.httpCustomRecvCount <= 30 {
				logHTTPcustomKCP("RX", p)
			}
			c.QueuePacketConn.QueueIncoming(p, addr)
		}

		// If the payload contained one or more packets, permit sendLoop
		// to poll immediately. ACKs on received data will effectively
		// serve as another stream of polls whose rate is proportional
		// to the rate of incoming packets.
		if any {
			request := httpCustomPollRequest{source: httpCustomPollFromRX}
			if verboseLogging {
				request.queuedAt = time.Now()
				request.receivedPushSegments = uint32(receivedPushSegments)
			}
			select {
			case c.pollChan <- request:
				if verboseLogging {
					c.pollStats.rxTokensQueued.Add(1)
				}
			default:
				if verboseLogging {
					c.pollStats.rxTokensDropped.Add(1)
				}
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

// sendLoop takes packets that have been written using c.WriteTo, and sends them
// on the network using send. It also does polling with empty packets when
// requested by pollChan or after a timeout.
func (c *DNSPacketConn) sendLoop(transport net.PacketConn, addr net.Addr) error {
	pollDelay := c.initialPollDelay()
	pollTimer := time.NewTimer(pollDelay)
	defer pollTimer.Stop()
	var lastIncomingDrops, lastOutgoingDrops uint64
	lastPollStatsLog := time.Now()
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
		var selectedPoll httpCustomPollRequest
		pollSelected := false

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
					case selectedPoll = <-c.pollChan:
						pollSelected = true
					case <-pollTimer.C:
						pollTimerExpired = true
					}
				}
			}
		}

		if pollSelected {
			if verboseLogging {
				c.pollStats.recordPollDelay(time.Since(selectedPoll.queuedAt))
				if selectedPoll.source == httpCustomPollFromRX && selectedPoll.receivedPushSegments > 0 {
					if len(outgoing) == 0 {
						c.pollStats.rxPushPollSelectedNoOutgoing.Add(1)
					} else {
						c.pollStats.rxPushPollSelectedWithOutgoing.Add(1)
					}
				}
			}

			// A select may choose pollChan even when replay or outgoing
			// becomes ready at the same time. Recheck both queues before
			// sending an empty poll; replay remains higher priority.
			rescuedPacket, rescuedQType, rescuedReplay, rescuedOutgoing :=
				takeHTTPcustomPacketForSelectedPoll(c.autoReplayChan, outgoing)
			if rescuedReplay {
				p = rescuedPacket
				replayQType = rescuedQType
				isReplay = true
			} else if rescuedOutgoing {
				p = rescuedPacket
				if verboseLogging && selectedPoll.source == httpCustomPollFromRX &&
					selectedPoll.receivedPushSegments > 0 {
					c.pollStats.rxPushPollRescuedByOutgoing.Add(1)
				}
			} else if shouldWaitHTTPcustomNSPollACK(c.autoQType, c.qtype, selectedPoll) {
				ackPacket, rescuedAfterGrace, stopped, waited :=
					waitHTTPcustomOutgoingForPoll(outgoing, c.QueuePacketConn.Done(), httpCustomNSPollACKGrace)
				if verboseLogging && !stopped {
					c.pollStats.recordNSACKGraceWait(waited, rescuedAfterGrace)
				}
				if stopped {
					return nil
				}
				if rescuedAfterGrace {
					p = ackPacket
				}
			}
		}

		if len(p) > 0 && !pollSelected {
			// A data packet selected independently of pollChan displaces one
			// pending poll opportunity. If pollChan was selected above, that
			// token already supplied the opportunity used by this packet.
			select {
			case pendingPoll := <-c.pollChan:
				if verboseLogging {
					switch pendingPoll.source {
					case httpCustomPollFromRX:
						c.pollStats.rxTokensDrainedByData.Add(1)
					case httpCustomPollFromAutoProbe:
						c.pollStats.autoTokensDrainedByData.Add(1)
					}
				}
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
			err = c.sendHTTPcustom(transport, p, addr)
		}
		if err != nil {
			select {
			case <-c.QueuePacketConn.Done():
				return nil
			default:
				log.Printf("send: %v", err)
			}
		} else if verboseLogging {
			if len(p) == 0 {
				switch {
				case pollSelected && selectedPoll.source == httpCustomPollFromRX:
					c.pollStats.rxTokensSelectedEmpty.Add(1)
				case pollSelected && selectedPoll.source == httpCustomPollFromAutoProbe:
					c.pollStats.autoTokensSelectedEmpty.Add(1)
				case pollTimerExpired:
					c.pollStats.timerPollsSent.Add(1)
				}
			} else if ack, push, other, valid := countHTTPcustomKCPCommands(p); valid {
				c.pollStats.txACKSegments.Add(ack)
				c.pollStats.txPUSHSegments.Add(push)
				c.pollStats.txOtherSegments.Add(other)
			}
		}
		incomingDrops, outgoingDrops := c.QueueDropCounts()
		if incomingDrops != lastIncomingDrops || outgoingDrops != lastOutgoingDrops {
			log.Printf("DNSTT packet queue drops: incoming=%d outgoing=%d", incomingDrops, outgoingDrops)
			lastIncomingDrops, lastOutgoingDrops = incomingDrops, outgoingDrops
		}
		if verboseLogging && time.Since(lastPollStatsLog) >= 10*time.Second {
			c.pollStats.logSnapshot()
			lastPollStatsLog = time.Now()
		}
	}
}
