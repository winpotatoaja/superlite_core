package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const (
	dialTimeout          = 30 * time.Second
	dotInitialDialTimeout = 65 * time.Second

	dotRedialInitialBackoff = 500 * time.Millisecond
	dotRedialMaxBackoff     = 30 * time.Second
)

// TLSPacketConn is a TLS- and TCP-based transport for DNS messages, used for
// DNS over TLS (DoT). Its WriteTo and ReadFrom methods exchange DNS messages
// over a TLS channel, prefixing each message with a two-octet length field as
// in DNS over TCP.
type TLSPacketConn struct {
	*turbotunnel.QueuePacketConn

	ctx    context.Context
	cancel context.CancelFunc

	connMu sync.Mutex
	conn   net.Conn

	closeOnce sync.Once
	closeErr  error
}

func dialWithRetry(
	ctx context.Context,
	dial func(context.Context) (net.Conn, error),
	phase string,
) (net.Conn, error) {
	backoff := dotRedialInitialBackoff
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		conn, err := dial(ctx)
		if err == nil {
			if conn == nil {
				err = fmt.Errorf("dial returned a nil connection without an error")
			} else if ctx.Err() != nil {
				_ = conn.Close()
				return nil, ctx.Err()
			} else {
				return conn, nil
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		log.Printf("%s failed; retrying in %s: %v", phase, backoff, err)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil, ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > dotRedialMaxBackoff {
			backoff = dotRedialMaxBackoff
		}
	}
}

// NewTLSPacketConn creates a DoT packet connection. A broken TLS connection is
// closed immediately to unblock both I/O loops before reconnecting.
func NewTLSPacketConn(addr string, dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)) (*TLSPacketConn, error) {
	ctx, cancel := context.WithCancel(context.Background())
	c := &TLSPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0),
		ctx:             ctx,
		cancel:          cancel,
	}

	dial := func(parent context.Context) (net.Conn, error) {
		dialCtx, dialCancel := context.WithTimeout(parent, dialTimeout)
		defer dialCancel()
		return dialTLSContext(dialCtx, "tcp", addr)
	}

	// Complete the first DoT connection before starting KCP/Noise. Retry
	// transient resolver failures, but bound this phase so the supervisor can
	// restart a client whose resolver never becomes reachable.
	initialDialCtx, initialDialCancel := context.WithTimeout(c.ctx, dotInitialDialTimeout)
	conn, err := dialWithRetry(initialDialCtx, dial, "DoT initial dial")
	initialDialCancel()
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("establishing initial DoT connection: %w", err)
	}
	if !c.setConn(conn) {
		_ = c.Close()
		return nil, net.ErrClosed
	}

	go c.run(dial)
	return c, nil
}

func (c *TLSPacketConn) setConn(conn net.Conn) bool {
	select {
	case <-c.QueuePacketConn.Done():
		_ = conn.Close()
		return false
	default:
	}

	c.connMu.Lock()
	defer c.connMu.Unlock()
	select {
	case <-c.QueuePacketConn.Done():
		_ = conn.Close()
		return false
	default:
		c.conn = conn
		return true
	}
}

func (c *TLSPacketConn) clearConn() {
	c.connMu.Lock()
	c.conn = nil
	c.connMu.Unlock()
}

// Close stops reconnect attempts, unblocks active reads and writes, and wakes
// every queue-backed transport loop.
func (c *TLSPacketConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.QueuePacketConn.Close()
		c.cancel()
		c.connMu.Lock()
		conn := c.conn
		c.conn = nil
		c.connMu.Unlock()
		if conn != nil {
			c.closeErr = conn.Close()
		}
	})
	return c.closeErr
}

func (c *TLSPacketConn) run(dial func(context.Context) (net.Conn, error)) {
	defer c.Close()

	for {
		select {
		case <-c.QueuePacketConn.Done():
			return
		default:
		}

		c.connMu.Lock()
		conn := c.conn
		c.connMu.Unlock()
		if conn == nil {
			return
		}

		// Either loop ending terminates the other loop by closing the
		// active connection. This avoids waiting forever for a queue read
		// after recvLoop has already observed EOF.
		connDone := make(chan struct{})
		var stopOnce sync.Once
		stopConn := func() {
			stopOnce.Do(func() {
				close(connDone)
				_ = conn.Close()
			})
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			err := c.recvLoop(conn)
			if err != nil {
				select {
				case <-c.QueuePacketConn.Done():
				default:
					log.Printf("DoT recvLoop: %v", err)
				}
			}
			stopConn()
		}()
		go func() {
			defer wg.Done()
			err := c.sendLoop(conn, connDone)
			if err != nil {
				select {
				case <-c.QueuePacketConn.Done():
				default:
					log.Printf("DoT sendLoop: %v", err)
				}
			}
			stopConn()
		}()
		wg.Wait()
		c.clearConn()
		_ = conn.Close()

		select {
		case <-c.QueuePacketConn.Done():
			return
		default:
		}

		// Preserve the KCP queues while the TLS transport is re-established.
		next, err := dialWithRetry(c.ctx, dial, "DoT redial")
		if err != nil {
			return
		}
		if !c.setConn(next) {
			return
		}
	}
}

// recvLoop reads length-prefixed messages from conn and passes them to the
// incoming queue.
func (c *TLSPacketConn) recvLoop(conn net.Conn) error {
	br := bufio.NewReader(conn)
	for {
		var length uint16
		err := binary.Read(br, binary.BigEndian, &length)
		if err != nil {
			return err
		}
		p := make([]byte, int(length))
		if _, err := io.ReadFull(br, p); err != nil {
			return err
		}
		c.QueuePacketConn.QueueIncoming(p, turbotunnel.DummyAddr{})
	}
}

// sendLoop reads messages from the outgoing queue and writes them, length-
// prefixed, to conn. connDone is closed when the matching receive loop exits.
func (c *TLSPacketConn) sendLoop(conn net.Conn, connDone <-chan struct{}) error {
	bw := bufio.NewWriter(conn)
	outgoing := c.QueuePacketConn.OutgoingQueue(turbotunnel.DummyAddr{})
	for {
		var p []byte
		select {
		case <-c.QueuePacketConn.Done():
			return nil
		case <-connDone:
			return nil
		case packet, ok := <-outgoing:
			if !ok {
				return nil
			}
			p = packet
		}

		if len(p) > int(^uint16(0)) {
			return fmt.Errorf("DoT DNS message exceeds 65535 bytes: %d", len(p))
		}
		length := uint16(len(p))
		if err := binary.Write(bw, binary.BigEndian, length); err != nil {
			return err
		}
		if _, err := bw.Write(p); err != nil {
			return err
		}
		if err := bw.Flush(); err != nil {
			return err
		}
	}
}
