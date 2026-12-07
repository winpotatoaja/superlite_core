package main

import (
	"testing"
	"time"
)

func TestShouldWaitHTTPcustomNSPollACK(t *testing.T) {
	rxPush := httpCustomPollRequest{
		source:               httpCustomPollFromRX,
		receivedPushSegments: 1,
	}
	cases := []struct {
		name     string
		auto     bool
		qtype    uint16
		request  httpCustomPollRequest
		expected bool
	}{
		{name: "explicit NS RX PUSH", qtype: httpCustomQTypeNS, request: rxPush, expected: true},
		{name: "TXT is unchanged", qtype: httpCustomQTypeTXT, request: rxPush},
		{name: "Auto is unchanged", auto: true, qtype: httpCustomQTypeNS, request: rxPush},
		{name: "timer poll is unchanged", qtype: httpCustomQTypeNS, request: httpCustomPollRequest{source: httpCustomPollFromRX}},
		{name: "auto probe poll is unchanged", qtype: httpCustomQTypeNS, request: httpCustomPollRequest{source: httpCustomPollFromAutoProbe, receivedPushSegments: 1}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got := shouldWaitHTTPcustomNSPollACK(test.auto, test.qtype, test.request)
			if got != test.expected {
				t.Fatalf("shouldWaitHTTPcustomNSPollACK() = %t, want %t", got, test.expected)
			}
		})
	}
}

func TestWaitHTTPcustomOutgoingForPollRescuesACKWithinGrace(t *testing.T) {
	outgoing := make(chan []byte, 1)
	done := make(chan struct{})
	want := []byte("kcp-ack")

	go func() {
		time.Sleep(10 * time.Millisecond)
		outgoing <- want
	}()

	packet, rescued, stopped, waited := waitHTTPcustomOutgoingForPoll(outgoing, done, 200*time.Millisecond)
	if !rescued || stopped {
		t.Fatalf("result rescued=%t stopped=%t, want rescued=true stopped=false", rescued, stopped)
	}
	if string(packet) != string(want) {
		t.Fatalf("packet = %q, want %q", packet, want)
	}
	if waited < 0 || waited >= 200*time.Millisecond {
		t.Fatalf("waited = %s, want a duration within the grace period", waited)
	}
}

func TestWaitHTTPcustomOutgoingForPollExpiresGrace(t *testing.T) {
	outgoing := make(chan []byte, 1)
	done := make(chan struct{})

	packet, rescued, stopped, waited := waitHTTPcustomOutgoingForPoll(outgoing, done, 10*time.Millisecond)
	if packet != nil || rescued || stopped {
		t.Fatalf("result packet=%v rescued=%t stopped=%t, want no packet and no stop", packet, rescued, stopped)
	}
	if waited < 10*time.Millisecond {
		t.Fatalf("waited = %s, want at least the configured grace", waited)
	}
}

func TestWaitHTTPcustomOutgoingForPollStopsOnClose(t *testing.T) {
	outgoing := make(chan []byte, 1)
	done := make(chan struct{})
	close(done)

	packet, rescued, stopped, waited := waitHTTPcustomOutgoingForPoll(outgoing, done, time.Second)
	if packet != nil || rescued || !stopped {
		t.Fatalf("result packet=%v rescued=%t stopped=%t, want stopped=true", packet, rescued, stopped)
	}
	if waited != 0 {
		t.Fatalf("waited = %s, want immediate shutdown", waited)
	}
}
