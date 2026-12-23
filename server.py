"""Kravix multiplayer server: accounts, the public lobby list and WebRTC signaling.

No game traffic goes through here. The lobby's host runs the game connection in
their browser; this server only introduces players to each other.
"""
import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

from aiohttp import WSMsgType, web

DATA_DIR = Path(os.environ.get("DATA_DIR") or Path(__file__).parent / "data")
ACCOUNTS_FILE = DATA_DIR / "accounts.json"
# Set this to keep accounts in MongoDB, so they survive restarts and updates.
MONGO_URI = os.environ.get("MONGODB_URI", "").strip()

USERNAME = re.compile(r"[A-Za-z0-9_]{3,20}")
PASSWORD_MIN, PASSWORD_MAX = 8, 128
HASH_ROUNDS = 600_000
SESSION_TTL = 7 * 24 * 60 * 60
MAPS = {"stickland", "frostbite", "harbor"}
DIFFICULTIES = {"veryeasy", "easy", "medium", "hard", "impossible"}
MAX_PLAYERS = 8
MAX_LOBBIES = 200
MAX_MESSAGE = 70 * 1024   # a connection offer is a few KB; relayed game data is a little more

# The relay: for a player whose network blocks direct connections, the game data goes
# through here instead. Frames are passed on as they are, never opened, to cost as little
# as possible. Render's free plan allows a limited amount of outgoing data a month, and
# going over would stop the whole server, so relaying switches itself off at a budget.
RELAY_MB = int(os.environ.get("RELAY_MB", "4000"))   # per run of the server (Render allows 5000 a month)
RELAY_FRAME = 64_000            # biggest frame passed on
RELAY_BACKLOG = 256_000         # a receiver this far behind has its newest frames dropped
RELAY_RATE = 300_000            # bytes a second any one sender may relay

# The HTTP tunnel: a stand-in for the websocket on networks (schools, mostly) that block
# websockets but allow ordinary web requests. Same messages, carried by two kinds of request.
TUNNEL_WAIT = 20        # seconds a poll waits for news before answering empty
TUNNEL_IDLE = 30        # seconds without any request before a tunnel is closed
TUNNEL_BATCH = 0.1      # game frames wait this long so several travel in one answer
TUNNEL_OVERHEAD = 250   # bytes of headers counted against the budget for each answer
MAX_TUNNELS = 400
MAX_OUTBOX = 600        # frames waiting to be fetched, per tunnel

MAX_FRIENDS = 50
MAX_PENDING = 30   # friend requests waiting, either way round
SOCIAL = ("friends", "incoming", "outgoing")   # lists of lowercase names, kept with each account

accounts = {}   # lowercase name -> {"name", "salt", "hash", "friends", "incoming", "outgoing"}
sessions = {}   # token -> (name, when it was made)
lobbies = {}    # lobby id -> lobby
hits = {}       # rate limit key -> times of recent attempts
database = None   # the MongoDB collection of accounts, or None to use the file


# ---------------------------------------------------------------- accounts

async def load_accounts(app=None):
    """Runs before the server takes requests. If the database cannot be read the
    server does not start, rather than quietly carrying on without the accounts."""
    global database
    accounts.clear()
    if MONGO_URI:
        from pymongo import AsyncMongoClient   # only needed with a database
        # Its own database, so it can share a cluster with another project.
        database = AsyncMongoClient(MONGO_URI)["kravix"]["accounts"]
        async for doc in database.find({}):
            accounts[doc["_id"]] = {key: doc[key] for key in ("name", "salt", "hash")}
            accounts[doc["_id"]].update({key: list(doc.get(key, [])) for key in SOCIAL})
        print(f"Accounts are in MongoDB ({len(accounts)} loaded)")
    else:
        database = None
        if ACCOUNTS_FILE.exists():
            accounts.update(json.loads(ACCOUNTS_FILE.read_text("utf-8")))
        print(f"Accounts are in {ACCOUNTS_FILE} ({len(accounts)} loaded)")


async def save_account(key):
    if database is not None:
        await database.insert_one({"_id": key, **accounts[key]})
    else:
        save_accounts()


async def save_social(*keys):
    """Save the friend lists of these accounts."""
    if database is not None:
        for key in keys:
            await database.update_one({"_id": key}, {"$set": {field: accounts[key][field] for field in SOCIAL}})
    else:
        save_accounts()


def person(key):
    """An account, with its friend lists in place (older accounts have none yet)."""
    account = accounts[key]
    for field in SOCIAL:
        account.setdefault(field, [])
    return account


def save_accounts():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    temp = ACCOUNTS_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(accounts), "utf-8")
    temp.replace(ACCOUNTS_FILE)   # never leaves a half-written file


async def hash_password(password, salt):
    # Slow on purpose, so it runs off the event loop.
    digest = await asyncio.get_running_loop().run_in_executor(
        None, hashlib.pbkdf2_hmac, "sha256", password.encode(), bytes.fromhex(salt), HASH_ROUNDS)
    return digest.hex()


def client_ip(request):
    # Render's proxy appends the real address to the end of this header.
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
    return forwarded or request.remote or "unknown"


def too_many(key, limit, seconds):
    now = time.time()
    if len(hits) > 10_000:
        hits.clear()
    recent = [t for t in hits.get(key, []) if now - t < seconds]
    recent.append(now)
    hits[key] = recent
    return len(recent) > limit


def new_session(name):
    now = time.time()
    for token, (_, born) in list(sessions.items()):
        if now - born > SESSION_TTL:
            del sessions[token]
    token = secrets.token_urlsafe(32)
    sessions[token] = (name, now)
    return token


def user_for(token):
    if not isinstance(token, str):
        return None
    name, born = sessions.get(token, (None, 0))
    return name if time.time() - born < SESSION_TTL else None


def error(message, status=400):
    return web.json_response({"error": message}, status=status)


async def read_credentials(request):
    try:
        data = await request.json()
        name, password = data["username"], data["password"]
    except (ValueError, KeyError, TypeError):
        return None, None
    if not isinstance(name, str) or not isinstance(password, str):
        return None, None
    return name.strip(), password


async def register(request):
    if too_many("register|" + client_ip(request), 5, 600):
        return error("Too many new accounts. Try again later.", 429)
    name, password = await read_credentials(request)
    if name is None or not USERNAME.fullmatch(name):
        return error("Usernames are 3 to 20 letters, numbers or _")
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        return error(f"Passwords are {PASSWORD_MIN} to {PASSWORD_MAX} characters")
    salt = secrets.token_hex(16)
    digest = await hash_password(password, salt)
    # Checked after the slow hash, so two requests cannot both take one name.
    if name.lower() in accounts:
        return error("That username is taken", 409)
    key = name.lower()
    accounts[key] = {"name": name, "salt": salt, "hash": digest}   # holds the name while saving
    try:
        await save_account(key)
    except Exception as problem:
        del accounts[key]
        print(f"Could not save an account: {type(problem).__name__}")
        return error("Could not create the account. Try again in a moment.", 503)
    return web.json_response({"token": new_session(name), "username": name})


async def login(request):
    if too_many("login|" + client_ip(request), 10, 60):
        return error("Too many login attempts. Try again in a minute.", 429)
    name, password = await read_credentials(request)
    if name is None or len(password) > PASSWORD_MAX:
        return error("Username and password required")
    account = accounts.get(name.lower())
    if not account or not hmac.compare_digest(await hash_password(password, account["salt"]), account["hash"]):
        return error("Wrong username or password", 401)
    return web.json_response({"token": new_session(account["name"]), "username": account["name"]})


async def logout(request):
    sessions.pop(request.headers.get("Authorization", ""), None)
    return web.json_response({"ok": True})


# ---------------------------------------------------------------- friends

def friends_payload(key):
    """Someone's friends (and where they are playing), the requests to them, and the ones they sent."""
    me = person(key)
    playing = {}
    for lobby in lobbies.values():
        for name in [lobby["host"]] + [n for _, n in lobby["guests"].values()]:
            playing[name.lower()] = lobby

    def card(other):
        lobby = playing.get(other)
        return {"name": accounts[other]["name"], "lobby": public_info(lobby) if lobby else None}

    return {
        "friends": sorted((card(k) for k in me["friends"] if k in accounts),
                          key=lambda c: (c["lobby"] is None, c["name"].lower())),
        "incoming": [accounts[k]["name"] for k in me["incoming"] if k in accounts],
        "outgoing": [accounts[k]["name"] for k in me["outgoing"] if k in accounts],
    }


def drop(items, value):
    while value in items:
        items.remove(value)


async def friends_list(request):
    name = user_for(request.headers.get("Authorization", ""))
    if not name:
        return error("Please log in again", 401)
    return web.json_response(friends_payload(name.lower()))


async def friends_act(request):
    """add, accept, decline or remove. Both sides' lists change together."""
    name = user_for(request.headers.get("Authorization", ""))
    if not name:
        return error("Please log in again", 401)
    mine = name.lower()
    if too_many("friends|" + mine, 40, 60):
        return error("Slow down a little", 429)
    try:
        data = await request.json()
        action, other = data["action"], data["name"].strip()
    except (ValueError, KeyError, TypeError, AttributeError):
        return error("Bad request")
    if action not in ("add", "accept", "decline", "remove"):
        return error("Bad request")
    theirs = other.lower()
    a = person(mine)
    b = person(theirs) if theirs in accounts else None
    before = {k: {f: list(person(k)[f]) for f in SOCIAL} for k in (mine, theirs) if k in accounts}

    if action == "add":
        if theirs == mine:
            return error("That is you!")
        if b is None:
            return error(f"No player called {other[:20]}")
        if theirs in a["friends"]:
            return error("You are already friends")
        if theirs in a["outgoing"]:
            return error("You already asked them. Wait for them to say yes.")
        if theirs in a["incoming"]:
            action = "accept"   # they asked you first, so this makes you friends
        else:
            if len(a["outgoing"]) >= MAX_PENDING:
                return error("You have too many requests waiting")
            if len(b["incoming"]) >= MAX_PENDING:
                return error("They have too many requests waiting")
            a["outgoing"].append(theirs)
            b["incoming"].append(mine)

    if action == "accept":
        if b is None or theirs not in a["incoming"]:
            return error("That request is gone")
        if len(a["friends"]) >= MAX_FRIENDS or len(b["friends"]) >= MAX_FRIENDS:
            return error(f"Friend lists are limited to {MAX_FRIENDS}")
        for x, y in ((a, theirs), (b, mine)):
            drop(x["incoming"], y)
            drop(x["outgoing"], y)
            if y not in x["friends"]:
                x["friends"].append(y)
    elif action == "decline":
        drop(a["incoming"], theirs)
        if b:
            drop(b["outgoing"], mine)
    elif action == "remove":
        for x, y in ((a, theirs), (b, mine)):
            if x:
                for field in SOCIAL:   # a friend, or a request either way (so this also cancels one you sent)
                    drop(x[field], y)

    try:
        await save_social(*before)
    except Exception as problem:
        for key, lists in before.items():
            accounts[key].update(lists)
        print(f"Could not save friends: {type(problem).__name__}")
        return error("Could not save that. Try again in a moment.", 503)
    return web.json_response(friends_payload(mine))


# ---------------------------------------------------------------- lobbies and signaling
# A lobby lasts while anyone is in it: if the host goes, the longest-standing guest takes over.

def public_info(lobby):
    return {
        "ping": lobby.get("ping"),   # the host's round trip to this server, in ms
        "id": lobby["id"], "name": lobby["name"], "host": lobby["host"], "map": lobby["map"],
        "players": 1 + len(lobby["guests"]), "max": MAX_PLAYERS,
    }


async def list_lobbies(request):
    return web.json_response({"lobbies": [public_info(l) for l in lobbies.values()]})


async def send(ws, message):
    try:
        await ws.send_json(message)
    except (ConnectionError, RuntimeError):
        pass   # they have gone; their own handler cleans up


relay_used = 0   # bytes passed on so far


def backed_up(ws):
    """Is this connection too far behind to be worth sending to?"""
    if isinstance(ws, HttpSocket):
        return ws.backlog > RELAY_BACKLOG
    try:
        return ws._writer.transport.get_write_buffer_size() > RELAY_BACKLOG
    except AttributeError:
        return False


async def relay(lobby, peer_id, ws, text, meter):
    """Pass a game frame between the host and one guest: "~" + channel (s or c) + payload.
    A guest sends "~s..." and the host hears "~s<guest>|..."; the host sends "~s<guest>|..."."""
    global relay_used
    if lobby is None or len(text) > RELAY_FRAME or len(text) < 2 or text[1] not in "sc":
        return
    now = time.monotonic()
    if now - meter[0] > 1:
        meter[0], meter[1] = now, 0
    meter[1] += len(text)
    if meter[1] > RELAY_RATE:
        return   # one sender cannot use up the budget
    if lobby["ws"] is ws:
        cut = text.find("|")
        guest = lobby["guests"].get(int(text[2:cut])) if 2 < cut < 8 and text[2:cut].isdigit() else None
        if not guest:
            return
        target, frame = guest[0], text[:2] + text[cut + 1:]
    elif peer_id is not None:
        target, frame = lobby["ws"], f"{text[:2]}{peer_id}|{text[2:]}"
    else:
        return
    if relay_used >= RELAY_MB * 1_000_000:
        if peer_id not in lobby.setdefault("warned", set()):
            lobby["warned"].add(peer_id)
            await send(ws, {"type": "relay_full"})
        return
    if backed_up(target):
        return
    relay_used += len(frame)
    try:
        await target.send_str(frame)
    except (ConnectionError, RuntimeError):
        pass


tunnels = {}   # tunnel id -> HttpSocket


class Frame:
    """Looks like a websocket message to the lobby code."""
    type = WSMsgType.TEXT

    def __init__(self, data):
        self.data = data


class HttpSocket:
    """Acts like a websocket for a player whose messages travel in HTTP requests: they POST
    what they send, and a long poll fetches what is waiting for them. Frames the player has
    not fetched yet are replaced by newer ones about the same thing, so a slow player costs
    nothing extra, and nothing is lost if an answer goes missing (the next poll asks again)."""
    http = True

    def __init__(self, sid):
        self.sid = sid
        self.incoming = asyncio.Queue()
        self.out = []         # frames the player has not acknowledged
        self.base = 0         # the number of the first frame in out
        self.sent = 0         # frames below this number have been answered at least once
        self.size = 0         # bytes in out
        self.latest = {}      # what a frame is about -> its number, for replacing it
        self.waiter = None    # the poll that is waiting, if any
        self.seq = 0          # the last batch from the player that was taken
        self.seen = time.monotonic()
        self.closed = False
        self.tasks = []

    @property
    def backlog(self):
        return self.size

    def push(self, text):
        if self.closed:
            return
        key = None
        if text[:2] == "~s":   # state frames: only the newest position of each thing matters
            body, prefix = text[2:], ""
            if body[:1].isdigit() and "|" in body[:8]:
                cut = body.index("|") + 1
                prefix, body = body[:cut], body[cut:]
            if body.startswith('{"people"'):
                key = prefix + "people"
            elif body.startswith('{"id"') and "," in body:
                key = prefix + body[:body.index(",")]
            else:
                key = prefix + "own"
        if key is not None:
            at = self.latest.get(key)
            if at is not None and at >= max(self.sent, self.base) and at - self.base < len(self.out):
                self.size += len(text) - len(self.out[at - self.base])
                self.out[at - self.base] = text
                self.wake()
                return
        if len(self.out) >= MAX_OUTBOX:
            self.size -= len(self.out.pop(0))
            self.base += 1
        self.out.append(text)
        self.size += len(text)
        if key is not None:
            self.latest[key] = self.base + len(self.out) - 1
        self.wake()

    def wake(self):
        if self.waiter is not None:
            self.waiter.set()

    def acknowledge(self, upto):
        count = upto - self.base
        if 0 < count <= len(self.out):
            self.size -= sum(len(frame) for frame in self.out[:count])
            del self.out[:count]
            self.base = upto
        self.sent = max(self.sent, self.base)

    def feed(self, seq, frames):
        self.seen = time.monotonic()
        if seq <= self.seq:
            return   # a batch that was already taken (the answer to it went missing)
        self.seq = seq
        for frame in frames:
            self.incoming.put_nowait(Frame(frame))

    # What the lobby code uses, as for a websocket:
    async def send_json(self, message):
        self.push(json.dumps(message, separators=(",", ":")))

    async def send_str(self, text):
        self.push(text)

    def __aiter__(self):
        return self

    async def __anext__(self):
        item = await self.incoming.get()
        if item is None:
            raise StopAsyncIteration
        return item

    async def receive_json(self, timeout=None):
        item = await asyncio.wait_for(self.incoming.get(), timeout)
        if item is None:
            raise asyncio.TimeoutError
        return json.loads(item.data)

    async def close(self):
        if not self.closed:
            self.closed = True
            tunnels.pop(self.sid, None)
            self.wake()
            self.incoming.put_nowait(None)
            for task in self.tasks:
                if task is not asyncio.current_task():
                    task.cancel()


async def watch(sock):
    """Close a tunnel whose player has stopped asking."""
    while not sock.closed:
        await asyncio.sleep(5)
        if time.monotonic() - sock.seen > TUNNEL_IDLE:
            await sock.close()


async def tunnel_open(request):
    if too_many("tunnel|" + client_ip(request), 12, 60):
        return error("Too many connections. Try again shortly.", 429)
    if len(tunnels) >= MAX_TUNNELS:
        return error("The server is busy. Try again shortly.", 503)
    sock = HttpSocket(secrets.token_urlsafe(16))
    tunnels[sock.sid] = sock
    sock.tasks = [asyncio.ensure_future(serve(sock)), asyncio.ensure_future(watch(sock))]
    return web.json_response({"s": sock.sid})


def tunnel_for(request):
    return tunnels.get(request.query.get("s", ""))


async def tunnel_send(request):
    sock = tunnel_for(request)
    if sock is None:
        return web.Response(status=410)
    try:
        seq = int(request.query["q"])
    except (KeyError, ValueError):
        return error("Bad request")
    body = await request.text()
    sock.feed(seq, [t for t in body.split("\n") if t and len(t) <= MAX_MESSAGE])
    return web.Response(status=204)


async def tunnel_poll(request):
    """Answers with the number of the next frame, a new line, then the waiting frames one to a line."""
    global relay_used
    sock = tunnel_for(request)
    if sock is None:
        return web.Response(status=410)
    try:
        start = int(request.query["f"])
    except (KeyError, ValueError):
        return error("Bad request")
    sock.seen = time.monotonic()
    sock.acknowledge(start)
    mine = asyncio.Event()
    if sock.waiter is not None:
        sock.waiter.set()   # an older poll that is still waiting gives way
    sock.waiter = mine
    loop = asyncio.get_running_loop()
    deadline = loop.time() + TUNNEL_WAIT
    current = True
    try:
        while not sock.out and not sock.closed and sock.waiter is mine:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                await asyncio.wait_for(mine.wait(), remaining)
            except asyncio.TimeoutError:
                break
            mine.clear()
        current = sock.waiter is mine
        # Only game frames waiting? Give a few more a moment to join them.
        if current and sock.out and all(f[:1] == "~" for f in sock.out):
            await asyncio.sleep(TUNNEL_BATCH)
    finally:
        if sock.waiter is mine:
            sock.waiter = None
    sock.seen = time.monotonic()
    if sock.closed and not sock.out:
        return web.Response(status=410)
    frames = list(sock.out) if current else []
    if current:
        sock.sent = sock.base + len(sock.out)
    body = f"{sock.base + len(frames)}\n" + "\n".join(frames)
    relay_used += TUNNEL_OVERHEAD
    response = web.Response(text=body, content_type="text/plain", headers={"Cache-Control": "no-store"})
    if len(body) > 300:
        response.enable_compression()
    return response


async def tunnel_close(request):
    sock = tunnel_for(request)
    if sock is not None:
        await sock.close()
    return web.Response(status=204)


async def hand_over(lobby):
    peer_id = min(lobby["guests"])
    ws, name = lobby["guests"].pop(peer_id)
    lobby.update(ws=ws, host=name, ping=None)
    others = lobby["guests"]
    # The new host hears first, so it is ready before anyone tries to connect to it.
    await send(ws, {"type": "promote", "guests": [{"id": i, "name": n} for i, (_, n) in others.items()]})
    for guest, _ in list(others.values()):
        await send(guest, {"type": "rehost", "host": name})


def make_lobby(data, name, ws):
    title = data.get("name")
    title = " ".join(title.split())[:40] if isinstance(title, str) else ""
    rules = data.get("rules") if isinstance(data.get("rules"), dict) else {}
    difficulty = rules.get("difficulty")
    map_id = data.get("map")
    if not isinstance(map_id, str) or map_id not in MAPS:
        return None
    return {
        "id": secrets.token_hex(4), "name": title or f"{name}'s game", "host": name, "ws": ws, "map": map_id,
        "rules": {
            "npcs": rules.get("npcs") is not False,
            "police": rules.get("police") is not False,
            "difficulty": difficulty if isinstance(difficulty, str) and difficulty in DIFFICULTIES else "easy",
        },
        "guests": {},   # peer id -> (websocket, name)
        "next_id": 1,   # the host is 0
    }


async def signaling(request):
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=MAX_MESSAGE)
    await ws.prepare(request)
    await serve(ws)
    return ws


async def serve(ws):
    """One player's connection, a websocket or an HttpSocket, from logging in to leaving."""
    name = lobby = peer_id = None
    meter = [0.0, 0]   # when this sender's current second began, and what it has relayed in it
    try:
        # The token comes as the first message so it never appears in a URL or log.
        first = await ws.receive_json(timeout=10)
        name = user_for(first.get("token"))
        if not name:
            await send(ws, {"type": "error", "message": "Please log in again"})
            return
        await send(ws, {"type": "ready"})

        async for message in ws:
            if message.type != WSMsgType.TEXT:
                continue
            if message.data[:1] == "~":
                await relay(lobby, peer_id, ws, message.data, meter)
                continue
            data = json.loads(message.data)
            kind = data.get("type")

            if kind == "ping":
                await send(ws, {"type": "pong", "t": data.get("t")})

            elif kind == "latency" and lobby is not None and lobby["ws"] is ws:
                ms = data.get("ms")
                if isinstance(ms, int) and 0 <= ms < 10_000:
                    lobby["ping"] = ms

            elif kind == "host" and lobby is None:
                made = make_lobby(data, name, ws)
                if not made or len(lobbies) >= MAX_LOBBIES or any(l["host"] == name for l in lobbies.values()):
                    await send(ws, {"type": "error", "message": "Could not create the lobby (are you already hosting one?)"})
                    continue
                lobby, peer_id = made, 0
                lobbies[lobby["id"]] = lobby
                await send(ws, {"type": "hosting", "id": lobby["id"], "map": lobby["map"], "rules": lobby["rules"]})

            elif kind == "join" and lobby is None:
                found = lobbies.get(str(data.get("id")))
                if not found or 1 + len(found["guests"]) >= MAX_PLAYERS:
                    await send(ws, {"type": "error", "message": "That lobby is full" if found else "That lobby has closed"})
                    continue
                lobby, peer_id = found, found["next_id"]
                lobby["next_id"] += 1
                lobby["guests"][peer_id] = (ws, name)
                await send(ws, {"type": "joined", "you": peer_id, "host": lobby["host"],
                                "map": lobby["map"], "rules": lobby["rules"]})
                await send(lobby["ws"], {"type": "peer", "id": peer_id, "name": name})

            elif kind == "signal" and lobby is not None and lobbies.get(lobby["id"]) is lobby:
                # Guests may only talk to the host; the host says which guest.
                if lobby["ws"] is ws:
                    to = data.get("to")
                    guest = lobby["guests"].get(to) if isinstance(to, int) else None
                    if guest:
                        await send(guest[0], {"type": "signal", "data": data.get("data")})
                else:
                    await send(lobby["ws"], {"type": "signal", "from": peer_id, "data": data.get("data")})
    except (asyncio.TimeoutError, ValueError, TypeError, AttributeError):
        pass   # a silent or garbled client: drop it
    finally:
        if lobby is not None and lobby["ws"] is ws:
            if lobby["guests"]:
                await hand_over(lobby)
            else:
                lobbies.pop(lobby["id"], None)
        elif lobby is not None:
            lobby["guests"].pop(peer_id, None)
            if lobbies.get(lobby["id"]) is lobby:
                await send(lobby["ws"], {"type": "left", "id": peer_id})
        await ws.close()


# ---------------------------------------------------------------- app

@web.middleware
async def cors(request, handler):
    # Any origin is allowed (the game can be opened straight from a file). This is
    # safe because logins use a token the page sends itself, never cookies.
    response = web.Response() if request.method == "OPTIONS" else await handler(request)
    if not response.prepared:
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


async def who_online(request):
    """The usernames of everyone in a lobby right now, and which lobby. Names only: the same
    thing the lobby list already shows about the host."""
    people = []
    for lobby in lobbies.values():
        people.append({"name": lobby["host"], "lobby": lobby["name"], "host": True})
        people.extend({"name": name, "lobby": lobby["name"], "host": False} for _, name in lobby["guests"].values())
    people.sort(key=lambda p: p["name"].lower())
    return web.json_response({"players": people[:200]})


async def health(request):
    players = sum(1 + len(lobby["guests"]) for lobby in lobbies.values())   # everyone in a lobby right now
    return web.json_response({"ok": True, "players": players, "lobbies": len(lobbies), "tunnels": len(tunnels), "relayed_mb": round(relay_used / 1_000_000, 1)})


def make_app():
    app = web.Application(middlewares=[cors], client_max_size=256 * 1024)
    app.on_startup.append(load_accounts)
    app.router.add_get("/", health)
    app.router.add_get("/api/online", who_online)
    app.router.add_post("/api/register", register)
    app.router.add_post("/api/login", login)
    app.router.add_post("/api/logout", logout)
    app.router.add_get("/api/lobbies", list_lobbies)
    app.router.add_get("/api/friends", friends_list)
    app.router.add_post("/api/friends", friends_act)
    app.router.add_get("/ws", signaling)
    app.router.add_post("/api/tunnel/open", tunnel_open)
    app.router.add_post("/api/tunnel/send", tunnel_send)
    app.router.add_get("/api/tunnel/poll", tunnel_poll)
    app.router.add_post("/api/tunnel/close", tunnel_close)
    return app


if __name__ == "__main__":
    web.run_app(make_app(), port=int(os.environ.get("PORT", 8080)))
