# SipForge

A zero-dependency SIP (RFC 3261) stack in C# — message codec, SDP offer/answer,
digest authentication, a registrar, a stateful proxy core, and dialog/transaction
state machines — with a CLI that runs a full call in memory.

SIP looks like HTTP until it doesn't: compact header forms, folded lines, Via
stacks that grow at every hop, a `tag` that turns two messages into a dialog, and
retransmission timers because UDP. SipForge implements those mechanics from
scratch, transport-free, so every state machine is unit-testable with injected time.

## What's inside

- **Message codec** (`Messages.cs`) — requests/responses with header order and
  multiplicity preserved, compact forms (`f:`, `t:`, `v:`, `i:`…) resolved on
  lookup, line unfolding, strict `Content-Length` framing (truncated bodies,
  trailing bytes and conflicting lengths are all rejected), typed accessors for
  From/To/Contact/Via/CSeq, and a structural validator (required headers,
  `z9hG4bK` magic cookie, CSeq/method match).
- **URIs and addresses** — `sip:`/`sips:` URIs with userinfo, IPv6 hosts, URI
  parameters vs header parameters kept apart (the classic `<sip:a@b;transport=udp>;tag=x`
  trap), display names, q-values, address-of-record normalisation.
- **SDP offer/answer** (`Sdp.cs`, RFC 4566 + RFC 3264) — parser with line-numbered
  errors, audio offer builder (static + dynamic payload types, `rtpmap`/`fmtp`),
  and an answerer that keeps m-line order/count, intersects codecs in the
  answerer's preference order, mirrors direction (`sendonly` → `recvonly`), and
  rejects unsupported streams with port 0 instead of dropping them.
- **Digest auth** (`Digest.cs`, RFC 3261 §22) — MD5 challenge/response with
  `qop=auth`, verified against the RFC 2617 worked example. Nonces are stateless
  (issue-time + HMAC under a server secret), so expired nonces are reported as
  `stale` for a silent retry and forged nonces are rejected even with a
  "correct" hash. The server stores HA1, never plaintext passwords.
- **Registrar** (`Registrar.cs`, RFC 3261 §10) — contact bindings with per-contact
  expiry and q-values, `423 Interval Too Brief` with `Min-Expires`, `Contact: *`
  mass de-registration, single-contact removal, query REGISTERs, and out-of-order
  CSeq rejection so a delayed retransmit can't resurrect a dead binding.
- **Stateful proxy core** (`Server.cs`, RFC 3261 §16) — loop detection via its own
  Via branches, `483 Too Many Hops`, `404` for unregistered users, `100 Trying`,
  sequential forking across contacts (best q first, fall through on final
  failure), Record-Route insertion, top-Via stripping on responses, and
  in-dialog routing that resolves Contact URIs back to endpoints through the
  registrar. Digest auth on REGISTER when users are configured, including the
  rule that you may only register your own AOR.
- **Transactions & dialogs** (`UserAgent.cs`, RFC 3261 §12/§17) — client
  transaction retransmission schedule (T1 doubling to T2, Timer B/F at 64×T1,
  INVITE retransmissions stop on provisional), server transaction absorption of
  retransmits, the ACK branch rule (reuse for non-2xx, fresh for 2xx), dialog
  route sets (reversed for the UAC), and CSeq discipline (ACK doesn't bump).
- **User agent** — registers, places/answers calls (486 when busy, 488 with no
  common codec), exchanges MESSAGEs, tracks dialogs. Transport-free: plug it
  into the proxy core directly, or drive it from the UDP server.

## CLI

```bash
dotnet run --project src/SipForge.Cli -- demo
```

Runs a complete call in memory — Alice and Bob register, Alice INVITEs offering
opus + PCMU, Bob (G.711-only) answers PCMU, then ACK, a MESSAGE, and BYE — printing
every hop through the proxy.

```bash
dotnet run --project src/SipForge.Cli -- parse samples/invite.sip
dotnet run --project src/SipForge.Cli -- check samples/invite.sip --json   # CI gate: exit 0/1/2
dotnet run --project src/SipForge.Cli -- serve 5060                        # UDP registrar/proxy
```

`check` exits 0 when the message is structurally sound, 1 with a list of problems,
2 when it doesn't parse at all — suitable as a CI gate for captured SIP traces.

## Design decisions

- **Transport-free core, injected time.** The proxy, registrar, transactions and
  user agents consume parsed messages and return messages to send; clocks are
  delegates. The whole call flow runs in tests with no sockets and no sleeping,
  and the UDP server is a thin shell over the same core.
- **Sequential forking.** Parallel forking needs branch-level response merging
  (best-response selection, CANCEL of losing branches); sequential forking by
  q-value covers the common desk-then-mobile case with far less state. The
  `Outbound` list shape leaves room to grow into parallel branches.
- **Stateless nonces.** A nonce table is one more thing to expire and replicate;
  signing the issue-time gives expiry and forgery detection for free, and makes
  the `stale=true` path exact.
- **Strict framing, forgiving headers.** `Content-Length` mismatches are hard
  errors (they desynchronise stream transports), while header syntax follows the
  RFC's liberal-acceptance spirit: compact forms, folding, unknown headers all pass.

## Tests

```bash
dotnet test
```

xUnit suite covering the RFC 3261 example INVITE, compact forms and folding,
framing rejections, SDP negotiation (codec intersection, direction mirroring,
port-0 rejection), the RFC 2617 digest vector, registrar expiry/423/CSeq rules,
proxy behaviour (404/405/483/486/488, forking, digest-protected REGISTER), a full
register→invite→ack→bye call, and the transaction retransmission schedule.

## Tech stack

C# 12 / .NET 8, zero third-party dependencies in the library and CLI
(`System.Security.Cryptography` for MD5/HMAC only). xUnit for tests.

## License

MIT
