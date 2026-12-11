# Pipelined direct-tcpip OPEN integration tests

These tests run entirely on the GitHub Actions runner. The client connects only
to a libssh test server bound to 127.0.0.1; no external SSH account, VPS, or
network listener is used.

The test builds libssh2 1.11.1 from the same source and applies the repository's
full prepare-libssh2.sh patch series, including patch 23. It then links the
client harness against that patched native library. The harness is built with
AddressSanitizer and UndefinedBehaviorSanitizer.

## Coverage

- Out-of-order confirmations: the server retains sixteen incoming direct-tcpip
  OPEN messages and accepts them in reverse order. Unique data tokens are sent
  over each client channel, and the server verifies that each token arrived on
  the channel belonging to the original destination port. The server then
  sends an index-specific ACK which the client verifies.
- Partial-send retry and SENT state: the libssh2 send callback limits writes
  to five bytes and injects EAGAIN on every fourth callback. The public query
  must report all initially queued/partially-sent tokens as not SENT.
- Queued-behind EAGAIN ownership: while the first OPEN holds the partial-send
  slot and the session reports OUTBOUND blocked, a later request is polled
  first. It must remain a turn waiter and must not claim the serial operation.
- Safe unsent cancellation: a queued-behind request can be canceled and its
  pipeline slot reused; cancellation of the active send owner is refused.
- In-flight bound: all sixteen request slots are filled; the seventeenth request
  must be refused with LIBSSH2_ERROR_EAGAIN and a null request token.
- Late confirmation after owner abort: the test marks the application-side
  owner as gone, retains the libssh2 request token, accepts a delayed server
  confirmation, and closes the resulting orphan channel.
- Active OPEN deadline / teardown: the server withholds a confirmation. The
  client observes EAGAIN until a short test deadline and frees the SSH session
  while the OPEN remains unconfirmed.
- Terminal transport cleanup: after sixteen channels are confirmed, the client
  replaces its socket callbacks with immediate EPIPE/ECONNRESET callbacks and
  frees the session without sending CHANNEL_CLOSE or waiting for the peer.
  ASan/UBSan check that the local channel state is released.
- Partial OPEN teardown: with sixteen established channels active, the
  client starts a seventeenth OPEN and forces a partial transport send followed
  by EAGAIN. Terminal session_free must discard the borrowed request packet
  before freeing its token and release the established channels locally.
- Session packet-pump budget: the server sends eight SSH_MSG_IGNORE
  control packets in one burst. One call to libssh2_session_pump() must invoke
  the IGNORE callback eight times, proving zero-return packets are counted and
  drained instead of stopping after the first packet.
- Session packet-pump budget: the test server sends eight SSH_MSG_IGNORE
  control packets in one burst. One call to libssh2_session_pump() must invoke
  the IGNORE callback eight times, proving zero-return packets are counted and
  drained rather than stopping the pump after the first packet.

The short 300 ms deadline is test-only. This does not change or directly
exercise the production 15 s queued-client or 30 s active-OPEN timers in
ssh-core.c; those remain application-level lifecycle behavior. Likewise, the
late-abort case validates the libssh2 token/late-reply cleanup contract, not
the full SOCKS/epoll owner bookkeeping of the production daemon.


## Production SSH-Core regression guards

The workflow also compiles the production daemon against the exact patched
native libssh2 and checks the OPEN timeout isolation, TLS/libssh2 shutdown
ordering, per-target admission, scheduler fairness/complexity, packet-pump
progress, and 16 KiB receive-window policy.

These checks complement the loopback protocol tests. They do not replace
live OpenWrt throughput and modem-disconnect validation.

## Production daemon loopback tests

The workflow also launches the production `passwall-ssh-core` daemon (not just
the libssh2 harness) against a loopback libssh server. This exercises its real
SOCKS5 listener, epoll client lifecycle, direct-tcpip OPEN scheduler, relay
data path, and shutdown path.

- **32 concurrent SOCKS clients:** the server accepts and echoes direct-tcpip
  channels. Sixteen clients are reset while the remaining sixteen transfer
  payloads; the daemon is then stopped while relay channels remain active.
- **Per-target OPEN cap:** nine simultaneous SOCKS requests to one
  destination must yield only eight server-side OPEN requests; the ninth stays
  queued while four different destinations can still enter the pipeline.
- **DNS capacity reservation:** after twelve non-DNS OPENs occupy their limit,
  four pipeline slots remain available. The test opens port 53 and verifies
  that a DNS-target channel can still carry payload.
- **Orphan capacity recovery:** one orphaned SENT OPEN must not stop the
  shared session; recovery happens only after all sixteen slots are orphaned
  and a new request is queued with no pipeline slot available.
- **Sanitizer instrumentation:** the production daemon is built with
  AddressSanitizer and UndefinedBehaviorSanitizer. The runtime harness checks
  for sanitizer diagnostics; LeakSanitizer is disabled in this process-level
  test because one scenario deliberately terminates the upstream transport.

The daemon integration test uses raw TCP SSH on the runner. It does not replace
live OpenWrt testing, real modem disconnect/reconnect testing, or runtime
validation of the TLS transport owner on the target architecture.
