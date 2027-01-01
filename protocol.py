"""KDC, Resource Server and Client App. Each actor runs in its own TCP process."""

import copy
import hmac
import json
import os
import re
import secrets
import signal
import socket
import socketserver
import threading
import time

from crypto_utils import ProtocolError, decode, encode, open_packet, seal

LIFETIME = 300


def nonce():
    return secrets.token_hex(16)


def valid_nonce(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def require(condition, code, message):
    if not condition:
        raise ProtocolError(code, message)


def rpc(address, message):
    with socket.create_connection(address, timeout=1.0) as connection:
        connection.settimeout(4.0)
        connection.sendall((json.dumps(message) + "\n").encode("utf-8"))
        with connection.makefile("rb") as stream:
            line = stream.readline(65536)
    if not line:
        raise ConnectionError("Socket closed before a reply arrived.")
    response = json.loads(line)
    if "error" in response:
        error = response["error"]
        raise ProtocolError(error["code"], error["message"])
    return response


class Actor:
    def __init__(self, role, config, events):
        self.role, self.config, self.events = role, config, events
        self.lock = threading.RLock()
        self.stop = threading.Event()

    def log(self, text):
        self.events.put({"time": time.monotonic(), "source": self.role, "text": text})

    def handle(self, message):
        if message.get("type") in ("STATE", "SHUTDOWN", "CONNECT", "CALL", "REPLAY", "TAMPER"):
            token = message.get("control", "")
            require(isinstance(token, str) and hmac.compare_digest(token, self.config["control"]),
                    "CONTROL", "Không có quyền điều khiển actor.")
            if message["type"] == "STATE":
                return {"role": self.role, "pid": os.getpid(), **self.state()}
            if message["type"] == "SHUTDOWN":
                self.stop.set()
                return {"ok": True}
        return self.dispatch(message)


class KDC(Actor):
    def __init__(self, config, events):
        super().__init__("KDC", config, events)
        self.issued = 0

    def state(self):
        return {"issued": self.issued}

    def dispatch(self, message):
        require(message.get("type") == "ISSUE" and message.get("client") == "Alice"
                and message.get("server") == "Bob" and valid_nonce(message.get("nonce")),
                "IDENTITY", "Yêu cầu cấp vé không hợp lệ.")
        session_id, session_key = nonce(), secrets.token_bytes(32)
        issued = time.time()
        ticket_data = {"client": "Alice", "server": "Bob", "session_id": session_id,
                       "session_key": encode(session_key), "issued_at": issued, "expires_at": issued + LIFETIME}
        ticket = seal(self.config["key_b"], "TICKET", ticket_data,
                      {"kind": "TICKET", "session_id": session_id})
        response = {**ticket_data, "nonce_a": message["nonce"], "ticket": ticket}
        self.issued += 1
        self.log(f"ISSUE: Ticket_Bob generated, fresh K_AB created; session {session_id[:8]}; lifetime {LIFETIME}s")
        return {"packet": seal(self.config["key_a"], "KDC_REPLY", response, {"kind": "KDC_REPLY"})}


class ResourceServer(Actor):
    def __init__(self, config, events):
        super().__init__("SERVER", config, events)
        self.pending = {}
        self.sessions = {}
        self.balance = 0
        self.executed = 0
        self.writes = 0
        self.rejected_replay = 0
        self.rejected_integrity = 0

    def prune(self):
        now = time.time()
        for cache in (self.pending, self.sessions):
            for sid in list(cache):
                if cache[sid]["expires_at"] <= now:
                    del cache[sid]

    def state(self):
        self.prune()
        return {"balance": self.balance, "executed": self.executed, "writes": self.writes,
                "sessions": len(self.sessions), "seen_nonces": sum(len(s["seen"]) for s in self.sessions.values()),
                "rejected_replay": self.rejected_replay, "rejected_integrity": self.rejected_integrity}

    def dispatch(self, message):
        self.prune()
        kind = message.get("type")
        if kind == "AUTH_INIT":
            ticket = open_packet(self.config["key_b"], "TICKET", message["ticket"])
            sid = ticket["session_id"]
            require(ticket["client"] == "Alice" and ticket["server"] == "Bob"
                    and message["ticket"]["header"] == {"kind": "TICKET", "session_id": sid},
                    "IDENTITY", "Vé không thuộc Alice và Bob.")
            require(ticket["issued_at"] <= time.time() < ticket["expires_at"]
                    and ticket["expires_at"] - ticket["issued_at"] <= LIFETIME,
                    "EXPIRED", "Vé đã hết hạn hoặc có thời gian không hợp lệ.")
            require(sid not in self.pending and sid not in self.sessions, "REPLAY", "Vé này đã được sử dụng.")
            key = decode(ticket["session_key"])
            auth = open_packet(key, "AUTH_INIT", message["authenticator"])
            require(message["authenticator"]["header"] == {"kind": "AUTH_INIT", "session_id": sid}
                    and auth.get("client") == "Alice" and valid_nonce(auth.get("nonce_a")),
                    "IDENTITY", "Authenticator không hợp lệ.")
            challenge = secrets.randbits(128) + 1
            self.pending[sid] = {"key": key, "nonce_b": challenge, "expires_at": ticket["expires_at"]}
            self.log(f"Ticket_Bob decrypted; challenge R_B generated for session {sid[:8]}")
            return {"packet": seal(key, "CHALLENGE", {"nonce_a": auth["nonce_a"], "nonce_b": challenge, "server": "Bob"},
                                   {"kind": "CHALLENGE", "session_id": sid})}
        if kind == "AUTH_PROOF":
            sid = message["packet"]["header"]["session_id"]
            require(sid in self.pending, "AUTH", "Không có thử thách đang chờ.")
            pending = self.pending[sid]
            proof = open_packet(pending["key"], "AUTH_PROOF", message["packet"])
            require(message["packet"]["header"] == {"kind": "AUTH_PROOF", "session_id": sid}
                    and proof.get("nonce_b_minus_one") == pending["nonce_b"] - 1,
                    "AUTH", "Phản hồi R_B - 1 không đúng.")
            self.sessions[sid] = {"key": pending["key"], "expires_at": pending["expires_at"], "seen": set()}
            del self.pending[sid]
            self.log(f"R_B - 1 verified; Alice authenticated; session {sid[:8]} established")
            return {"packet": seal(pending["key"], "AUTH_OK", {"server": "Bob", "nonce_b": pending["nonce_b"]},
                                   {"kind": "AUTH_OK", "session_id": sid})}
        if kind == "RPC":
            return self.secure_rpc(message["packet"])
        raise ProtocolError("BAD_REQUEST", "Loại thông điệp không hợp lệ.")

    def secure_rpc(self, packet):
        sid = packet.get("header", {}).get("session_id")
        require(sid in self.sessions, "NO_SESSION", "Chưa có phiên đã xác thực hoặc phiên đã hết hạn.")
        session = self.sessions[sid]
        request_nonce = packet.get("header", {}).get("nonce")
        try:
            payload = open_packet(session["key"], "RPC_REQ", packet)
            self.log(f"HMAC verified OK; AES-CBC decrypted RPC for session {sid[:8]}")
            require(packet["header"] == {"kind": "RPC_REQ", "session_id": sid, "nonce": request_nonce}
                    and valid_nonce(request_nonce) and payload.get("request_nonce") == request_nonce,
                    "BAD_REQUEST", "Nonce hoặc header không hợp lệ.")
            require(request_nonce not in session["seen"], "REPLAY", "Nonce đã dùng: từ chối gói RPC phát lại.")
            operation = payload.get("operation")
            value = payload.get("value")
            require(payload.get("key") == "Balance" and operation in ("read", "write"),
                    "BAD_REQUEST", "RPC chỉ hỗ trợ Read/Write key Balance.")
            if operation == "write":
                require(type(value) is int and 0 <= value <= 1000000, "BAD_REQUEST", "Balance phải từ 0 đến 1000000.")
            # The handler's mutex makes check + remember + execute one atomic step.
            session["seen"].add(request_nonce)
            if operation == "write":
                self.balance = value
                self.writes += 1
            self.executed += 1
            self.log(f"ACCEPT {operation.upper()} Balance={self.balance}; fresh nonce {request_nonce[:8]}; executions={self.executed}")
            result = {"ok": True, "code": "OK", "message": "RPC hợp lệ, đã thực thi.", "balance": self.balance,
                      "executed": self.executed, "request_nonce": request_nonce}
        except ProtocolError as error:
            if error.code == "REPLAY":
                self.rejected_replay += 1
            if error.code == "INTEGRITY":
                self.rejected_integrity += 1
            self.log(f"REJECT {error.code}: {error}; Balance unchanged={self.balance}")
            result = {"ok": False, "code": error.code, "message": str(error), "request_nonce": request_nonce}
        # Even known-session rejection replies are encrypted and authenticated.
        return {"packet": seal(session["key"], "RPC_RESP", result,
                               {"kind": "RPC_RESP", "session_id": sid, "nonce": nonce()})}


class ClientApp(Actor):
    def __init__(self, config, events):
        super().__init__("CLIENT", config, events)
        self.session = None
        self.last_packet = None
        self.last_wire = None
        self.last_plaintext = None
        self.last_result = None
        self.server_nonces = set()

    def state(self):
        return {"connected": bool(self.session and self.session["expires_at"] > time.time()),
                "session_id": self.session["id"] if self.session else None,
                "expires_in": max(0, int(self.session["expires_at"] - time.time())) if self.session else 0,
                "can_replay": self.last_packet is not None,
                "last_wire": self.last_wire, "last_plaintext": self.last_plaintext, "last_result": self.last_result}

    def connect(self):
        self.session = None
        self.last_packet = self.last_wire = self.last_plaintext = self.last_result = None
        self.server_nonces.clear()
        nonce_a = nonce()
        self.log(f"1. Requesting K_AB for Bob from KDC; fresh R_A={nonce_a[:8]}...")
        response = rpc(self.config["kdc"], {"type": "ISSUE", "client": "Alice", "server": "Bob", "nonce": nonce_a})
        reply = open_packet(self.config["key_a"], "KDC_REPLY", response["packet"])
        require(reply["nonce_a"] == nonce_a and reply["server"] == "Bob" and reply["expires_at"] > time.time(),
                "AUTH", "KDC trả sai nonce, server hoặc vé hết hạn.")
        key, sid = decode(reply["session_key"]), reply["session_id"]
        self.log("2. KDC reply decrypted; R_A verified; forwarding encrypted Ticket_Bob")
        authenticator = seal(key, "AUTH_INIT", {"client": "Alice", "nonce_a": nonce_a}, {"kind": "AUTH_INIT", "session_id": sid})
        response = rpc(self.config["resource"], {"type": "AUTH_INIT", "ticket": reply["ticket"], "authenticator": authenticator})
        challenge = open_packet(key, "CHALLENGE", response["packet"])
        require(response["packet"]["header"] == {"kind": "CHALLENGE", "session_id": sid}
                and challenge["nonce_a"] == nonce_a and challenge["server"] == "Bob",
                "AUTH", "Thử thách không thuộc phiên đang bắt tay.")
        self.log("3. Bob's encrypted challenge decrypted; returning R_B - 1")
        proof = seal(key, "AUTH_PROOF", {"nonce_b_minus_one": challenge["nonce_b"] - 1}, {"kind": "AUTH_PROOF", "session_id": sid})
        response = rpc(self.config["resource"], {"type": "AUTH_PROOF", "packet": proof})
        confirmation = open_packet(key, "AUTH_OK", response["packet"])
        require(response["packet"]["header"] == {"kind": "AUTH_OK", "session_id": sid}
                and confirmation == {"server": "Bob", "nonce_b": challenge["nonce_b"]},
                "AUTH", "Xác nhận phiên không hợp lệ.")
        self.session = {"id": sid, "key": key, "expires_at": reply["expires_at"]}
        self.log("4. Secure channel established: Alice <-> Bob (AES-CBC + HMAC-SHA256)")
        return {"connected": True}

    def verify_response(self, packet, request_nonce):
        payload = open_packet(self.session["key"], "RPC_RESP", packet)
        header = packet["header"]
        require(header.get("kind") == "RPC_RESP" and header.get("session_id") == self.session["id"]
                and valid_nonce(header.get("nonce")) and payload.get("request_nonce") == request_nonce,
                "AUTH", "RPC response không thuộc yêu cầu hiện tại.")
        require(header["nonce"] not in self.server_nonces, "REPLAY", "RPC response đã được nhận trước đó.")
        self.server_nonces.add(header["nonce"])
        return payload

    def dispatch(self, message):
        kind = message.get("type")
        if kind == "CONNECT":
            return self.connect()
        require(kind in ("CALL", "REPLAY", "TAMPER"), "BAD_REQUEST", "Lệnh client không hợp lệ.")
        require(self.session is not None and self.session["expires_at"] > time.time(), "NO_SESSION", "Hãy bắt tay KDC trước khi gửi RPC.")
        if kind == "CALL":
            operation, value = message.get("operation"), message.get("value")
            require(operation in ("read", "write"), "BAD_REQUEST", "RPC chỉ hỗ trợ đọc/ghi.")
            if operation == "write":
                require(type(value) is int and 0 <= value <= 1000000, "BAD_REQUEST", "Balance phải từ 0 đến 1000000.")
            request_nonce = nonce()
            payload = {"operation": operation, "key": "Balance", "value": value if operation == "write" else None,
                       "request_nonce": request_nonce}
            packet = seal(self.session["key"], "RPC_REQ", payload,
                          {"kind": "RPC_REQ", "session_id": self.session["id"], "nonce": request_nonce})
            self.last_packet = copy.deepcopy(packet)
            self.last_plaintext = payload
            self.log(f"SEND secure RPC {operation.upper()} Balance; nonce={request_nonce[:8]}; ciphertext + HMAC")
        else:
            require(self.last_packet is not None, "NO_PACKET", "Hãy gửi một RPC hợp lệ trước.")
            packet = copy.deepcopy(self.last_packet)
            if kind == "TAMPER":
                ciphertext = bytearray(decode(packet["ciphertext"]))
                ciphertext[0] ^= 1
                packet["ciphertext"] = encode(ciphertext)  # Attacker cannot recompute the HMAC.
                self.log("ATTACK TAMPER: flipped one ciphertext bit; original HMAC retained")
            else:
                self.log("ATTACK REPLAY: retransmitting the exact original nonce/IV/ciphertext/HMAC")
        self.last_wire = packet
        response = rpc(self.config["resource"], {"type": "RPC", "packet": packet})
        payload = self.verify_response(response["packet"], packet["header"]["nonce"])
        self.last_result = {**payload, "scenario": kind, "response_protected": True}
        self.log(f"RESPONSE HMAC verified; {payload['code']}: {payload['message']}")
        return self.last_result


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        try:
            message = json.loads(self.rfile.readline(65536))
            actor = self.server.actor
            with actor.lock:
                reply = actor.handle(message)
        except ProtocolError as error:
            reply = {"error": {"code": error.code, "message": str(error)}}
        except (ValueError, TypeError, KeyError, AttributeError):
            reply = {"error": {"code": "BAD_REQUEST", "message": "Gói tin không hợp lệ."}}
        except OSError:
            reply = {"error": {"code": "NETWORK", "message": "Không kết nối được actor."}}
        try:
            self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))
        except OSError:
            pass


def run_actor(role, config, ready_pipe, events):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    actor = {"KDC": KDC, "SERVER": ResourceServer, "CLIENT": ClientApp}[role](config, events)
    server = TCPServer(("127.0.0.1", 0), Handler)
    server.actor = actor
    server.timeout = 0.1
    ready_pipe.send({"address": server.server_address, "pid": os.getpid()})
    ready_pipe.close()
    actor.log(f"BOOT: PID {os.getpid()}, TCP port {server.server_address[1]}")
    try:
        while not actor.stop.is_set():
            server.handle_request()
    finally:
        server.server_close()
