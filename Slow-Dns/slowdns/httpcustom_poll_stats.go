package main

import (
	"encoding/binary"
	"log"
	"sync/atomic"
	"time"
)

type httpCustomPollSource uint8

const (
	httpCustomPollFromRX httpCustomPollSource = iota + 1
	httpCustomPollFromAutoProbe
)

type httpCustomPollRequest struct {
	queuedAt             time.Time
	source               httpCustomPollSource
	receivedPushSegments uint32
}

// httpCustomPollStats is diagnostic-only. Counters are updated and emitted
// only when verbose logging is enabled.
type httpCustomPollStats struct {
	rxPushSegmentsReceived atomic.Uint64

	rxTokensQueued  atomic.Uint64
	rxTokensDropped atomic.Uint64
	autoTokensQueued  atomic.Uint64
	autoTokensDropped atomic.Uint64

	rxTokensSelectedEmpty   atomic.Uint64
	autoTokensSelectedEmpty atomic.Uint64
	timerPollsSent          atomic.Uint64

	rxTokensDrainedByData   atomic.Uint64
	autoTokensDrainedByData atomic.Uint64

	rxPushPollSelectedNoOutgoing   atomic.Uint64
	rxPushPollSelectedWithOutgoing atomic.Uint64
	rxPushPollRescuedByOutgoing     atomic.Uint64

	rxPushPollACKGraceWaits   atomic.Uint64
	rxPushPollACKGraceRescued atomic.Uint64
	rxPushPollACKGraceExpired atomic.Uint64
	rxPushPollACKGraceTotalNS atomic.Uint64

	rxNSResponses                    atomic.Uint64
	rxNSResponsesWithPayload         atomic.Uint64
	rxNSResponsesEmptyPayload        atomic.Uint64
	rxNSAnswerRRs                    atomic.Uint64
	rxNSDecodedPayloadBytes          atomic.Uint64
	rxNSMaxDecodedPayloadBytes       atomic.Uint64

	pollDelayTotalNS atomic.Uint64
	pollDelaySamples atomic.Uint64
	pollDelayMaxNS   atomic.Uint64

	txACKSegments   atomic.Uint64
	txPUSHSegments  atomic.Uint64
	txOtherSegments atomic.Uint64
}

// countHTTPcustomKCPCommands validates a KCP datagram and counts its command
// types. A datagram may contain more than one KCP segment.
func countHTTPcustomKCPCommands(packet []byte) (ack, push, other uint64, valid bool) {
	const headerSize = 24
	for offset := 0; offset < len(packet); {
		remaining := len(packet) - offset
		if remaining < headerSize {
			return ack, push, other, false
		}
		segment := packet[offset:]
		dataLen := binary.LittleEndian.Uint32(segment[20:24])
		if uint64(dataLen) > uint64(remaining-headerSize) {
			return ack, push, other, false
		}
		switch segment[4] {
		case 82:
			ack++
		case 81:
			push++
		default:
			other++
		}
		offset += headerSize + int(dataLen)
	}
	return ack, push, other, true
}

func (s *httpCustomPollStats) recordPollDelay(delay time.Duration) {
	if delay < 0 {
		return
	}
	ns := uint64(delay)
	s.pollDelayTotalNS.Add(ns)
	s.pollDelaySamples.Add(1)
	for {
		current := s.pollDelayMaxNS.Load()
		if ns <= current || s.pollDelayMaxNS.CompareAndSwap(current, ns) {
			break
		}
	}
}

func (s *httpCustomPollStats) recordNSACKGraceWait(waited time.Duration, rescued bool) {
	if waited <= 0 {
		return
	}
	s.rxPushPollACKGraceWaits.Add(1)
	s.rxPushPollACKGraceTotalNS.Add(uint64(waited))
	if rescued {
		s.rxPushPollACKGraceRescued.Add(1)
	} else {
		s.rxPushPollACKGraceExpired.Add(1)
	}
}

// recordNSResponse tracks how much usable NS carrier data arrives per
// DNS response. It is diagnostic-only and is called only with verbose logging.
func (s *httpCustomPollStats) recordNSResponse(answerRRs, decodedPayloadBytes uint64) {
	s.rxNSResponses.Add(1)
	s.rxNSAnswerRRs.Add(answerRRs)
	if decodedPayloadBytes == 0 {
		s.rxNSResponsesEmptyPayload.Add(1)
		return
	}
	s.rxNSResponsesWithPayload.Add(1)
	s.rxNSDecodedPayloadBytes.Add(decodedPayloadBytes)
	for {
		current := s.rxNSMaxDecodedPayloadBytes.Load()
		if decodedPayloadBytes <= current || s.rxNSMaxDecodedPayloadBytes.CompareAndSwap(current, decodedPayloadBytes) {
			break
		}
	}
}

func (s *httpCustomPollStats) logSnapshot() {
	samples := s.pollDelaySamples.Load()
	totalNS := s.pollDelayTotalNS.Load()
	averageMS := 0.0
	if samples > 0 {
		averageMS = float64(totalNS) / float64(samples) / float64(time.Millisecond)
	}
	graceWaits := s.rxPushPollACKGraceWaits.Load()
	graceAverageMS := 0.0
	if graceWaits > 0 {
		graceAverageMS = float64(s.rxPushPollACKGraceTotalNS.Load()) /
			float64(graceWaits) / float64(time.Millisecond)
	}
	nsResponsesWithPayload := s.rxNSResponsesWithPayload.Load()
	nsPayloadAverage := 0.0
	if nsResponsesWithPayload > 0 {
		nsPayloadAverage = float64(s.rxNSDecodedPayloadBytes.Load()) / float64(nsResponsesWithPayload)
	}
	log.Printf(
		"HTTPCustom poll stats rx_push_segments=%d rx_token_queued=%d rx_token_dropped=%d auto_token_queued=%d auto_token_dropped=%d rx_empty_polls=%d auto_empty_polls=%d timer_polls=%d rx_tokens_drained_by_data=%d auto_tokens_drained_by_data=%d rx_push_poll_no_outgoing=%d rx_push_poll_outgoing_ready=%d rx_push_poll_rescued_by_outgoing=%d rx_push_poll_ack_grace_waits=%d rx_push_poll_ack_grace_rescued=%d rx_push_poll_ack_grace_expired=%d rx_push_poll_ack_grace_avg=%.3fms poll_queue_delay_avg=%.3fms poll_queue_delay_max=%.3fms rx_ns_responses=%d rx_ns_responses_with_payload=%d rx_ns_responses_empty=%d rx_ns_answer_rrs=%d rx_ns_decoded_payload_bytes=%d rx_ns_payload_avg=%.2fB rx_ns_payload_max=%dB tx_ack_segments=%d tx_push_segments=%d tx_other_segments=%d",
		s.rxPushSegmentsReceived.Load(),
		s.rxTokensQueued.Load(),
		s.rxTokensDropped.Load(),
		s.autoTokensQueued.Load(),
		s.autoTokensDropped.Load(),
		s.rxTokensSelectedEmpty.Load(),
		s.autoTokensSelectedEmpty.Load(),
		s.timerPollsSent.Load(),
		s.rxTokensDrainedByData.Load(),
		s.autoTokensDrainedByData.Load(),
		s.rxPushPollSelectedNoOutgoing.Load(),
		s.rxPushPollSelectedWithOutgoing.Load(),
		s.rxPushPollRescuedByOutgoing.Load(),
		graceWaits,
		s.rxPushPollACKGraceRescued.Load(),
		s.rxPushPollACKGraceExpired.Load(),
		graceAverageMS,
		averageMS,
		float64(s.pollDelayMaxNS.Load())/float64(time.Millisecond),
		s.rxNSResponses.Load(),
		nsResponsesWithPayload,
		s.rxNSResponsesEmptyPayload.Load(),
		s.rxNSAnswerRRs.Load(),
		s.rxNSDecodedPayloadBytes.Load(),
		nsPayloadAverage,
		s.rxNSMaxDecodedPayloadBytes.Load(),
		s.txACKSegments.Load(),
		s.txPUSHSegments.Load(),
		s.txOtherSegments.Load(),
	)
}
