# Kravix server

Accounts, the public lobby list and WebRTC signaling for Kravix. Game traffic goes
between players' browsers, not through here.

## Run it on your computer

Install Python 3.10 or newer, then in this folder:

    py -m pip install -r requirements.txt
    py server.py

It listens on http://localhost:8080, which is what the game uses by default
(`kravix/js/config.js`). Open `kravix/index.html` in two browser windows, make an
account in each, create a lobby in one and join it in the other.

## Put it on Render (when you are ready)

- Web service, build `pip install -r requirements.txt`, start `python server.py`.
- Set the server address in `kravix/js/config.js` to the Render URL (`https://...`).
- **Keeping accounts.** Render's free disk is wiped on every deploy or restart.
  Set `MONGODB_URI` to a MongoDB connection address (the free Atlas tier is enough)
  and accounts are kept in its `kravix` database. Never put that address in the code.
  Without it, accounts go in a file under `DATA_DIR`.
- Run one instance only: lobbies and logins are kept in memory.

## Connections that fail

Players connect directly using a public STUN server. Some networks block that; they
need a TURN relay, added to `iceServers` in `kravix/js/config.js`.

## Networks that block websockets (schools)

Everything the game says to this server normally goes over one websocket. Some networks
allow ordinary web requests but block websockets, so if the websocket does not come up
within a few seconds the game carries the same messages in HTTP requests instead
(`/api/tunnel/open`, `send`, `poll`, `close`). A player sends in batches, and a long poll
waits for news, so there is about one request a second each way, not one per message.
Frames a player has not fetched yet are replaced by newer ones about the same thing, and
answers over a few hundred bytes are gzipped. Each answer also counts about 250 bytes of
headers against `RELAY_MB`. `GET /` shows `tunnels`, the number of open ones. Tunnels with
no request for 30 seconds are closed. Set `CONFIG.forceHttp = true` in the game's
`js/config.js` to try it on any network.

## Relay

Players connect to the host directly (WebRTC). A player whose network blocks that, or whose browser has no WebRTC, falls back to a relay through this server, so the game still works. Only that player uses it; everyone else stays direct. One relayed player uses roughly 55 MB an hour.

Render's free plan allows 5 GB of outgoing data a month and stops the whole service if you go over, so the relay switches itself off after `RELAY_MB` megabytes per run of the server (default 4000). Set `RELAY_MB` in Render's environment settings to change it. `GET /` shows `relayed_mb` so far.
