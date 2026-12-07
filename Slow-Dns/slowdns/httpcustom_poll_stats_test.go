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
