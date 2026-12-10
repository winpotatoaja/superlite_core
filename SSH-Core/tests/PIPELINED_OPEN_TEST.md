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
