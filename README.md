**WARNING: Only use a Roblox account that you can afford to lose.**

This is an unofficial, reverse-engineered headless client. It connects to
Roblox game servers using a reimplemented RakNet/RUPP transport and a
reimplemented anti-cheat challenge solver. Using it may violate the Roblox
Terms of Service. Roblox may detect it, ban the accounts you use with it,
and take action against related accounts. Roblox may also patch the protocol
at any time, breaking or changing behavior without notice. There is no
warranty, no support guarantee, and no affiliation with Roblox Corporation.
Use a throwaway account only. Do not use accounts you care about, accounts
with Robux/items, or accounts you are not authorized to use.

# rustblox

A pure-Rust, headless Roblox client workspace: authenticate with a
`.ROBLOSECURITY` cookie, join real public places over the RakNet/RUPP
transport, solve the `0x9B` anti-cheat challenge in-process with an embedded
Luau VM, replicate messages, stream `0xA6` input, and drive everything from
a CLI or a small JSON HTTP control API. No graphical renderer, minimal
dependencies, edition 2021.

This project was developed by studying the public RoHeadless reference
implementation and native-capture wire notes. The Rust code here is an
original implementation of the documented wire formats.

> Live-server validation requires a real Roblox account and network access
> to Roblox Udmux/RCC endpoints. The in-tree tests validate the wire codecs,
> crypto, challenge solver sandbox, and join-message seal/unseal offline
> against captured fixtures and known-answer vectors. A live join has not
> been re-verified from this environment.

## Warning / account safety

- Only use accounts you can afford to lose (see the warning at the top).
- Prefer a fresh account with no Robux, items, or linked payment methods.
- Cookies are credentials: anyone holding your `.ROBLOSECURITY` value can
  take over the account. Keep cookie files out of git (see `.gitignore`).
- Multi-account use multiplies ban risk; do not run this against accounts
  you care about.

## Build

```sh
cargo build --release
cargo test
```

Requires Rust 1.88+ (edition 2021). The binary is `rustblox`.

## Quick start

Export your cookie once (from a browser session you own), then:

```sh
export ROBLOSECURITY='<your .ROBLOSECURITY value>'
./target/release/rustblox join --place-id 1818 --seconds 30
```

Or with a cookie file:

```sh
printf '%s' "$ROBLOSECURITY" > cookie.txt
./target/release/rustblox join --place-id 1818 --cookie-file cookie.txt --seconds 30
```

Solve a captured `0x9B` challenge message offline:

```sh
./target/release/rustblox solve --file tests/fixtures/oracle_challenge.bin
```

Run from a saved join JSON (no fresh HTTP join):

```sh
./target/release/rustblox join-json --file join.json --seconds 30
```

## Control API

```sh
./target/release/rustblox serve --addr 127.0.0.1:8080 &
curl localhost:8080/state
curl -X POST localhost:8080/join -d '{"placeId":1818,"cookie":"...","seconds":120}'
curl -X POST localhost:8080/input -d '{"slots":1}'
curl -X POST localhost:8080/release
curl -X POST localhost:8080/stop
curl 'localhost:8080/messages?limit=10'
```

See `docs/CONTROL_API.md` for the full route table.

## Authentication

See `docs/AUTH.md`. In short: pass a raw `.ROBLOSECURITY` cookie value or a
full `Cookie:` header via `--cookie`, `--cookie-file`, or the
`ROBLOSECURITY` environment variable. The client never sends your password
anywhere and never logs the cookie.

## Workspace layout

| Crate | Contents |
| --- | --- |
| `rustblox-crypto` | X25519 session keys, BLAKE2b-512 KDF, handshake ChaCha20-Poly1305, datagram AES-256-GCM, AES-128-ECB join seal primitive |
| `rustblox-protocol` | RUPP framing, RakNet datagrams/messages/ACK-NAK/bitstream, LZ4, app parsers (0x93, 0xA9, 0x86, chat), join seal + builders (0x90/0x8a/0x92/0x8f/0x96/0x99/0xA1/hydration), 0xA6 input frames, replication parser (`repl`: 0x97 schema/records, 0x83 walker, instance store, character resolution) |
| `rustblox-challenge` | `0x9B` blob decode (RSB1 + xxh32 + zstd), opcode standardizer, Luau sandbox solver (Random PCG, game/UserSettings/os/newproxy shims) |
| `rustblox-net` | Blocking-UDP session: Req1/Reply1/Req2/Reply2 handshake, datagram layer, RX reassembly, keepalive mirror, 0x83/20 answer, join burst |
| `rustblox-client` | HTTP join/universe/hydration, join-target parsing, run loop (challenge solving, marker ACKs, input streaming, shared control state) |
| `rustblox-control` | JSON HTTP control server |
| `rustblox-cli` | `rustblox` binary (`join`, `join-json`, `solve`, `serve`, `version`) |

## Protocol notes

See `docs/PROTOCOL.md` for the wire formats implemented here (RUPP, RakNet
datagrams, handshake, datagram crypto, join seal, challenge, input frames).

Known limits (honest list):

- Chat *receive* is decoded (0x87/0x88/0x8b/0x8c); chat *send* has no
  recovered wire shape in the reference material, so `POST /chat` returns
  501. Movement slot semantics (which ControlState slot is "forward") were
  also not recovered; `POST /input` takes an explicit slot mask.
- Replication parsing is implemented (`0x97` schema + records, `0x83/0x16`
  snapshot batches, live `0x83` chain walker, instance store), with local
  Player → Character (Workspace child) → HumanoidRootPart resolution and
  the reference-parity TX streams (spawn bootstrap, `0xA6` ramp/steady/long
  input, gated `0x83/23` clock, ack05/ack06, `0x83/0a` ownership, A1
  keepalive, clock-sync ping bursts, RequestCharacter). TX datagrams were
  diffed byte-for-byte against the reference client's own capture and
  match. However, live sessions still end with `0x15` code `0x010c`
  (DisconnectOnRemoteSysStats) shortly after the snapshot flood and the
  `0x83/20` type-3 sysstats item (~6s in Crossroads 1818, ~15–30s in
  Brookhaven), before the RCC spawns the local avatar / starts its `0xA1`
  instance-state stream. The remaining gap is whatever server-side
  condition gates that spawn; type-3 attestation answers are not sent by
  the reference either and its sessions survive without one.

## Tests / fixtures

`cargo test` runs offline tests: seal/unseal roundtrips, session crypto
roundtrips, challenge sandbox known answers (including Random PCG
`Random.new(12345):NextInteger(0,1000000) == 903147`), blob decode of the
captured oracle challenge, and standardizer acceptance of the captured
wire programs in `tests/vectors/`.

## License

MIT. See `LICENSE`.
