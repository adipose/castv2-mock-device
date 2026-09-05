# castv2-mock-device

A mock Google Cast (CastV2) device, for testing Cast **senders** without owning
a Chromecast.

It advertises `_googlecast._tcp.local` over mDNS, terminates TLS on port 8009,
speaks the length-prefixed `CastMessage` protobuf protocol, and runs the whole
receiver-side conversation: device authentication, virtual connections,
heartbeat, `LAUNCH` of the default media receiver, and the media namespace
(`LOAD` / `PLAY` / `PAUSE` / `SEEK` / `STOP`) with a playback clock that
advances in real time.

It also **fetches the `contentId` URL over HTTP**, including a `Range` request,
so a sender's media server is exercised rather than assumed.

Every awkward receiver behaviour is an individually selectable switch, so one
failure mode can be walked at a time.

## What this is not

**This cannot stand in for a Chromecast with Google's own senders.** Chrome and
the Android Cast senders verify device authentication against a certificate
chain rooted in Google's CA. A real device proves possession of a Google-issued
certificate; this mock returns a well-formed but unsigned response. Google's
senders will refuse it, and no open-source emulator can change that.

It works with senders that skip that verification — which is what third-party
senders such as VLC's do, since the device certificates are self-signed from the
sender's point of view and rotate.

It is also not a media renderer: it fetches bytes and models playback state, but
decodes and displays nothing.

## Requirements

Python 3.8+ and `openssl` on `PATH` (used once, to generate a self-signed
certificate for the TLS port).

## Usage

```
python mock_cast.py
```

The defaults keep it scoped to the local machine: the SRV/A records point at
`127.0.0.1`, the TLS port binds to loopback, multicast TTL is 1, and it answers
only when queried. Nothing on the LAN can reach it even if it sees an answer.

Point your sender at it — by discovery, or directly at `127.0.0.1:8009` — then
read the verdict it prints on exit:

```
=== mock cast device verdict ===
  [PASS] device auth challenge comes first               52 bytes
  [PASS] CONNECT to receiver-0
  [PASS] LAUNCH of the default media receiver            CC1AD845
  [PASS] CONNECT to the app transportId                  web-13
  [PASS] LOAD streamType is BUFFERED                     BUFFERED
  [PASS] media server honours a Range request            Content-Range: bytes 1048576-1049599/7169591
  ...
  media commands, in order: ['LOAD', 'GET_STATUS', 'PAUSE', 'SEEK', 'STOP']
23 checks, 0 failed
```

Exit status is non-zero if any check failed, so it drops into CI directly.

### Useful options

| Option | Effect |
| --- | --- |
| `--name`, `--model`, `--id` | what the device calls itself over mDNS |
| `--ca N` | capability bitmask: `1` video, `4` audio (`5` = both) |
| `--ip`, `--bind`, `--port` | advertised address, listening address, TLS port |
| `--run-secs N` | how long to stay up |
| `--no-mdns` | skip discovery; point the sender at the address directly |
| `--announce` | also send unsolicited announcements |
| `--expect-idle-at-end` | fail unless the sender left nothing playing |

### Adversarial switches

Each is independent, so a sender can be walked through one failure at a time:

| Option | What the device does |
| --- | --- |
| `--auth-error` | answers the challenge with an `AuthError` |
| `--launch-error` | refuses to launch the receiver app |
| `--load-failed` | answers `LOAD` with `LOAD_FAILED` |
| `--load-cancelled` | answers `LOAD` with `LOAD_CANCELLED` |
| `--invalid-request` | answers `LOAD` with `INVALID_REQUEST` |
| `--bad-requestid` | answers with a superseded `requestId` |
| `--cancel-previous-load` | cancels an earlier `LOAD` when a new one arrives |
| `--load-delay N` | withholds the `mediaSessionId` for N seconds |
| `--idle-after N --idle-reason R` | goes `IDLE` with `INTERRUPTED`, `ERROR`, `FINISHED` or `CANCELLED` |
| `--oversize-after N` | sends a frame larger than the 10 KB protocol maximum |
| `--silent-after N` | stops answering, so heartbeat timeouts fire |
| `--app-close-after N` | closes the app's virtual connection |
| `--no-http` | never fetches the media URL |

### Modelling partial format support

A real device plays some formats and refuses others rather than everything or
nothing. `--reject-content` models that: give it a comma-separated list of
`contentType` substrings and the device answers `LOAD_FAILED` for a matching
`LOAD` while taking the rest, so a sender's per-device format handling can be
exercised against a device that is picky in a defined way.

    mock_cast.py --reject-content video/x-matroska,audio/flac

`--idle-reason INTERRUPTED` also starts a second session with a new
`mediaSessionId`, emulating another sender taking the device over — a sender
must refuse the usurper's status messages, and must not quietly resume playing
locally.

### Damaged authentication responses

By default the auth response is as realistic as it can be without Google's key:
a plausible signature, the DER of the mock's own certificate, the signature and
hash algorithm fields, and the sender's nonce echoed back if one was sent.

These switches damage it one way at a time, so a sender that verifies can have
its **rejection** paths tested — the half that cannot be exercised against real
hardware, since a real device always authenticates correctly:

| Option | The response is |
| --- | --- |
| `--auth-no-response` | never sent at all |
| `--auth-no-signature` | missing its signature |
| `--auth-bad-signature` | signed with the wrong bytes |
| `--auth-no-cert` | missing its certificate |
| `--auth-garbage-cert` | carrying bytes that are not a certificate |
| `--auth-no-nonce` | not echoing the sender's nonce |
| `--auth-wrong-nonce` | echoing a different nonce |
| `--auth-truncated` | cut off mid-protobuf |
| `--auth-string-payload` | sent as `STRING` rather than `BINARY` |

Pair any of them with `--expect-auth-rejected`, which fails unless the sender
stops rather than carrying on to `CONNECT`.

This doubles as a way to *describe* a sender: running the set tells you exactly
which checks it performs. A sender that only parses will refuse
`--auth-truncated` but sail past `--auth-bad-signature` and `--auth-no-cert` —
structural validation without cryptographic validation, which is the normal and
largely unavoidable posture for a third-party sender.

## Things it is good at catching

These are the sender-side mistakes it was built to expose, all of which are easy
to write and hard to notice against real hardware:

- treating only `LOAD_FAILED` as a load failure, and hanging forever on
  `INVALID_REQUEST`, `ERROR` or `LOAD_CANCELLED`
- dropping commands issued before the first `mediaSessionId` arrives, instead of
  replaying them
- closing the socket immediately after writing `CLOSE`, so the peer never
  receives it (a close with unread data pending sends RST and discards it)
- disconnecting while media is still loaded, leaving the device playing with
  nobody attached
- never timing out a bring-up that stalls before the app is launched
- mistaking your own second `LOAD` for another sender's takeover
- accepting a response whose `requestId` belongs to a superseded request

## Protocol notes

Written from the CastV2 protocol as documented by existing open-source senders:
`cast_channel.proto` field numbers (1 `protocol_version`, 2 `source_id`,
3 `destination_id`, 4 `namespace`, 5 `payload_type`, 6 `payload_utf8`,
7 `payload_binary`), the 4-byte big-endian length prefix, the two-level virtual
connection (`CONNECT` to `receiver-0`, then a second `CONNECT` to the app's
`transportId`), and the `IDLE` / `idleReason` table.

The protobuf is hand-rolled — seven fields, two wire types — so there is no
build step and no dependency beyond the standard library.

## Licence

MIT.
