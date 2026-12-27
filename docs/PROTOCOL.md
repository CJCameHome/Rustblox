# Protocol notes

Byte-level formats implemented in this workspace (see the crate docs for the
code). All multi-byte fields are big-endian unless noted LE.

## RUPP framing

`[01][00][u16 BE total=31] 01 11 <subtype> <16B token> 02 06 <ip4> <port BE> <payload>`

- Subtype 1: join token (`NetStackTokenValue`) + `NetStackPort`.
- Subtype 2: server-issued session token (echoed from Reply2's TLV1) +
  `ServerConnections[0].Port`.
- Datagrams that do not parse as RUPP are dropped.

## Offline handshake (ids 0x7b/0x7e/0x78/0x7d)

Magic: `00 ff ff 00 fe fe fe fe fd fd fd fd 12 34 56 78`.

- Req1 `0x7b`: id + magic + protocol version, zero-padded to 1129B payload.
- Reply1 `0x7e`: id + magic + guid8 + security u8 + mtu u16 BE.
- Keys: `shared = X25519(ours, peer)`, `digest = BLAKE2b-512(shared ||
  our_pub || peer_pub)`, `rx = digest[0..32]`, `tx = digest[32..64]`.
- Req2 `0x78`: AAD header + client pub + ticket-pre blob, plaintext with
  capability word, session id, mtu, inverted peer address, ticket-auth blob;
  IETF ChaCha20-Poly1305, nonce `"UniqueNumber"`, layout
  `[aad][ct][nonce][tag]`, zero-padded to probe size.
- Reply2 `0x7d`: same AEAD layout verified with rx. Datagram peer key =
  `AAD[21..44] || plaintext[0..9]` (32B), same KDF → `data_rx`/`data_tx`.

## Datagram crypto (post-handshake)

AES-256-GCM, frame `[ciphertext][u16 counter LE][tag16]`, nonce
`LE64(counter) || "mbeR"`, counter base `0x754E657571696E55`
(`LE64("UniqueNu")`), low 16 bits on the wire (`counter_from_hint` rebuilds).

## RakNet inner framing

- Datagram: `[flags][u24 id LE] <message>*`; data `0x81`, split `0x83`,
  ACK client `0xc0` / server `0xd0`, NAK `0xa0`.
- Message: `[reliability byte][u16 BE bitlen]`; reliable adds u24 LE message
  number; ordered/sequenced adds u24 LE ordering index + u8 channel; split
  adds u32 BE count + u16 BE split id + u32 BE index. Reliability byte:
  `kind<<5 | split 0x10` (kinds: 0 unreliable, 1 unreliable-sequenced,
  2 reliable, 3 reliable-ordered, 4 reliable-sequenced).
- ACK/NAK: `[count u16 BE]{ 01|u24 id | 00|u24 lo|u24 hi }`; the parser also
  tolerates the RCC's trailing bare u24 ids.

## Join messages

Seal (`0x90`/`0x8a`): AES-128 backwards block chain with a PCG-seeded
padding/checksum header — see `crates/rustblox-protocol/src/join.rs`.
`unseal(seal(x)) == x` is unit-tested.

- `0x90`: 9B head + 48 flag strings + LEB(JSON) + JSON + 24B tail, sealed
  with the hardcoded build key; JSON filled from join script + reply ticket.
- `0x8a`: zigzag(UserId), ticket, app id 36, build constant, platform, "?",
  two ticket-hash LEBs, empty string, session JSON, `0xC001CAFE`, sealed
  with `key8a(placeId, tail2)` (signed `"%d%d%d%d"` truncated to 16 chars).
- `0x92`: `[92] + LEB(zigzag(2*((rand<<32)|(rand^v9)) ^ sign))`,
  `v9 = tail3 ^ ((tail2 & 0xffff) | 0x22640000)`.
- `0x8f`: `[8f] + LEB-string(server_id)`; `0x96`: `[96,00]` / `[96,01,08,0,0,0]`;
  `0x99`: 14B report; marker ack `[04] + u32le marker`; `0xA1` camera frame
  (44B, instance ref at body bytes 13..15).

## Join burst sequence

Pre-join pad (1160B `0x00`, counter at `[7:9]`) + pings `0x53/0x52/0x51`,
twice; `0x83/21` capability frame; `0x90`; `0x92`; `0x8a`; ACK flush; `0x8f`.
Before that: `0x09` connection request (subtype 1), then `0x13` new incoming
(subtype 2). The `0x83/20` one-shot challenge (~60s in, bare or wrapped in a
`0x83/23` clock tick) is answered with the type-4 `0x83/21` environment
record.

## Challenge (`0x9B`)

Message: `[9b][u1 le32][u2 le32][blob_len le32][blob]`. Blob decode:
`key[i] = (blob[i] ^ "RSB1"[i]) + ADD[i]` (ADD `00 d7 ae 85`),
`plain[p] = blob[p] ^ ((41*p + key[p&3]) & 0xff)`, verified by
`xxh32(plain, 0x2A) == le32(key)`; mode word at `plain[4..8]` is raw or the
zstd output size (capped 64MiB). Wire opcodes are standardized to Luau
opcodes via REMAP/OPLEN tables, then executed in a Luau VM whose sandbox
mirrors production (`game.JobId`, `RunService:IsStudio=false`,
`UserSettings()` tostring calibration string, `os.exit` missing,
`newproxy(true)` namecall, Roblox PCG `Random`). Solver args are `(u2, u1)`
(doubles); the answer is the returned double truncated via `(u32)(i64)v`
(or `0x80000000` outside ±2^53). Response: `[9b][u2 le32][answer le32]`.

## Input (`0xA6`)

Route frames batch up to four sub-frames; steady form is 37B with the
captured 14B route field and two step u32s advancing by 4 per frame.
ControlState block: `[01][A u32le][B u32le][inner u16le][presence u8][values...]`,
carried by replacing the final nActions byte.
