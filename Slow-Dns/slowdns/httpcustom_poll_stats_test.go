package main

import (
	"testing"
)

func TestCountHTTPcustomKCPCommands(t *testing.T) {
	push := makeTestKCPPush(0x12345678, 1, 100, []byte("payload"))
	ack := makeTestKCPPush(0x12345678, 2, 200, nil)
	ack[4] = 82
	other := makeTestKCPPush(0x12345678, 3, 300, nil)
	other[4] = 84

	packet := append(append(push, ack...), other...)
	gotACK, gotPUSH, gotOther, valid := countHTTPcustomKCPCommands(packet)
	if !valid {
		t.Fatal("valid concatenated KCP datagram was rejected")
	}
	if gotACK != 1 || gotPUSH != 1 || gotOther != 1 {
		t.Fatalf("counts = ACK:%d PUSH:%d other:%d, want 1 each", gotACK, gotPUSH, gotOther)
	}
}

func TestCountHTTPcustomKCPCommandsRejectsTruncatedSegments(t *testing.T) {
	packet := makeTestKCPPush(0x12345678, 1, 100, []byte("payload"))
	packet = packet[:len(packet)-1]

	if _, _, _, valid := countHTTPcustomKCPCommands(packet); valid {
		t.Fatal("truncated KCP segment must be rejected")
	}
}


func TestTakeHTTPcustomPacketForSelectedPollOutgoingRescue(t *testing.T) {
	replay := make(chan httpCustomReplayPacket, 1)
	outgoing := make(chan []byte, 1)
	want := []byte("kcp-outgoing")
	outgoing <- want

	packet, qtype, isReplay, rescued := takeHTTPcustomPacketForSelectedPoll(replay, outgoing)
	if !rescued || isReplay || qtype != 0 {
		t.Fatalf("result flags = replay:%t rescued:%t qtype:%d, want replay=false rescued=true qtype=0", isReplay, rescued, qtype)
	}
	if string(packet) != string(want) {
		t.Fatalf("packet = %q, want %q", packet, want)
	}
	if len(outgoing) != 0 {
		t.Fatal("outgoing packet was not removed from the queue")
	}
}

func TestTakeHTTPcustomPacketForSelectedPollReplayHasPriority(t *testing.T) {
	replay := make(chan httpCustomReplayPacket, 1)
	outgoing := make(chan []byte, 1)
	replayPacket := []byte("replay")
	outgoingPacket := []byte("outgoing")
	replay <- httpCustomReplayPacket{packet: replayPacket, qtype: httpCustomQTypeTXT}
	outgoing <- outgoingPacket

	packet, qtype, isReplay, rescued := takeHTTPcustomPacketForSelectedPoll(replay, outgoing)
	if !isReplay || rescued || qtype != httpCustomQTypeTXT {
		t.Fatalf("result flags = replay:%t rescued:%t qtype:%d, want replay=true rescued=false qtype=TXT", isReplay, rescued, qtype)
	}
	if string(packet) != string(replayPacket) {
		t.Fatalf("packet = %q, want replay %q", packet, replayPacket)
	}
	if len(outgoing) != 1 {
		t.Fatal("outgoing packet should remain queued while replay has priority")
	}
}

func TestTakeHTTPcustomPacketForSelectedPollLeavesEmptyWhenQueuesAreEmpty(t *testing.T) {
	packet, qtype, isReplay, rescued := takeHTTPcustomPacketForSelectedPoll(nil, nil)
	if packet != nil || qtype != 0 || isReplay || rescued {
		t.Fatalf("unexpected empty-queue result: packet=%v qtype=%d replay=%t rescued=%t",
			packet, qtype, isReplay, rescued)
	}
}


func TestRecordNSResponsePayloadStats(t *testing.T) {
	var stats httpCustomPollStats

	stats.recordNSResponse(1, 143)
	stats.recordNSResponse(2, 286)
	stats.recordNSResponse(1, 0)

	if got := stats.rxNSResponses.Load(); got != 3 {
		t.Fatalf("NS responses = %d, want 3", got)
	}
	if got := stats.rxNSResponsesWithPayload.Load(); got != 2 {
		t.Fatalf("NS responses with payload = %d, want 2", got)
	}
	if got := stats.rxNSResponsesEmptyPayload.Load(); got != 1 {
		t.Fatalf("NS responses with empty payload = %d, want 1", got)
	}
	if got := stats.rxNSAnswerRRs.Load(); got != 4 {
		t.Fatalf("NS answer RRs = %d, want 4", got)
	}
	if got := stats.rxNSDecodedPayloadBytes.Load(); got != 429 {
		t.Fatalf("NS decoded payload bytes = %d, want 429", got)
	}
	if got := stats.rxNSMaxDecodedPayloadBytes.Load(); got != 286 {
		t.Fatalf("NS max decoded payload bytes = %d, want 286", got)
	}
}
