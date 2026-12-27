# Control API

`rustblox serve --addr 127.0.0.1:8080` exposes a small JSON HTTP control
plane (std TCP listener, one thread per connection). All responses are
JSON with an appropriate status code.

| Route | Method | Body / params | Response |
| --- | --- | --- | --- |
| `/health` | GET | — | `{"ok":true}` |
| `/state` | GET | — | `running`, `connected`, `sawSettings`, `placeId`, `messagesRx`, `challengesSolved`, `holdMask` |
| `/messages?limit=N` | GET | `limit` ≤ 256 (default 50) | recent app messages: `{"id", "len", "hex"}` |
| `/join` | POST | `{"placeId":1818,"cookie":"...","jobId":"<uuid>?","seconds":120}` | 202 started, 409 if already running, 400 on bad input |
| `/input` | POST | `{"slots":1,"values":255?}` | hold ControlState slot mask (0 clears) |
| `/release` | POST | — | clear held input |
| `/stop` | POST | — | stop the run loop |
| `/chat` | POST | `{"message":"hi"}` | 501 — chat send shape not recovered (receive is decoded) |

## Notes

- `/join` runs the full client (HTTP join → handshake → join burst → pump
  loop) on a background thread for `seconds` (default 300) or until `/stop`.
- `/input` sets a sustained ControlState block carried by subsequent `0xA6`
  frames. Slot→action mapping was not recovered from captures, so callers
  pass explicit masks.
- Messages in `/messages` are the most recent (≤256) application payloads
  delivered by the receive path, hex-encoded.

## Example

```sh
rustblox serve --addr 127.0.0.1:8080 &
curl -s localhost:8080/state
curl -s -X POST localhost:8080/join -d '{"placeId":1818,"cookie":"...","seconds":60}'
curl -s -X POST localhost:8080/input -d '{"slots":1}'
curl -s 'localhost:8080/messages?limit=5'
curl -s -X POST localhost:8080/stop
```
