# Authentication

rustblox authenticates with a Roblox `.ROBLOSECURITY` cookie. There is no
password login.

## Where to get the cookie

In a browser where you are signed in to Roblox (use a throwaway account —
see the warning at the top of the README), open DevTools → Application →
Cookies → `https://www.roblox.com` and copy the `.ROBLOSECURITY` value.

## How to pass it

Any of these work:

```sh
export ROBLOSECURITY='<value>'
rustblox join --place-id 1818

rustblox join --place-id 1818 --cookie '<value>'
rustblox join --place-id 1818 --cookie-file cookie.txt
```

A full `Cookie:` header value (`.ROBLOSECURITY=...; ...`) is also accepted;
a bare value is wrapped as `.ROBLOSECURITY=<value>` automatically.

## Safety

- The cookie is a full account credential. Never commit it, never share it,
  never paste it into issues/logs. It is in `.gitignore` (`cookie.txt`).
- The client sends the cookie only to `gamejoin.roblox.com` and
  `apis.roblox.com` over HTTPS, and does not log it.
- If a join returns HTTP 401/403, the cookie was rejected: sign in again in
  the browser and update your local copy.
- Rotating/regenerating the cookie in the browser invalidates old copies.

## Join flow after auth

1. `POST https://gamejoin.roblox.com/v1/join-game` (with pinned-job and
   private-server variants) until `status == 2` with a `joinScript`, polling
   every 1.5s up to 8 times; `joinScriptUrl` indirection is followed.
2. `GET https://apis.roblox.com/universes/v1/places/<id>/universe` resolves
   place → universe when needed.
3. `GET https://apis.roblox.com/player-hydration-service/v1/players/signed?userId=<id>`
   with `Accept: application/json` fetches hydration fields merged into the
   `0x90` document, and the raw `playerInfo` + `signature` blobs forwarded in
   the `0x83/0x04` hydration push.
