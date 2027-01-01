"""Run python -m unittest -v. Includes three-process TCP integration tests."""

import concurrent.futures
import copy
import json
import multiprocessing
import os
import queue
import secrets
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from crypto_utils import ProtocolError, decode, encode, open_packet, seal
from lab import Lab
from protocol import ClientApp, Handler, KDC, ResourceServer, TCPServer, nonce, rpc
from server import create_server


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.header = {"kind": "RPC_REQ", "session_id": nonce(), "nonce": nonce()}
        self.payload = {"operation": "write", "key": "Balance", "value": 500, "note": "Xin chào"}

    def test_aes_cbc_round_trip_and_packet_structure(self):
        packet = seal(self.key, "RPC_REQ", self.payload, self.header)
        self.assertEqual(open_packet(self.key, "RPC_REQ", packet), self.payload)
        self.assertEqual(set(packet), {"header", "iv", "ciphertext", "hmac"})
        self.assertEqual(len(decode(packet["iv"])), 16)
        self.assertEqual(len(decode(packet["ciphertext"])) % 16, 0)
        self.assertEqual(len(packet["hmac"]), 64)
        self.assertNotIn("operation", packet)

    def test_random_iv_changes_ciphertext_for_same_message(self):
        a = seal(self.key, "RPC_REQ", self.payload, self.header)
        b = seal(self.key, "RPC_REQ", self.payload, self.header)
        self.assertNotEqual(a["iv"], b["iv"])
        self.assertNotEqual(a["ciphertext"], b["ciphertext"])

    def test_hmac_binds_header_iv_and_ciphertext_before_decryption(self):
        packet = seal(self.key, "RPC_REQ", self.payload, self.header)
        for field in ("header", "iv", "ciphertext", "hmac"):
            damaged = copy.deepcopy(packet)
            if field == "header":
                damaged[field]["nonce"] = nonce()
            else:
                damaged[field] = "X" + damaged[field][1:]
            with self.subTest(field=field), patch("crypto_utils.Cipher", side_effect=AssertionError("Must not decrypt")):
                with self.assertRaises(ProtocolError) as error:
                    open_packet(self.key, "RPC_REQ", damaged)
                self.assertEqual(error.exception.code, "INTEGRITY")

    def test_wrong_key_and_wrong_message_direction_are_rejected(self):
        packet = seal(self.key, "RPC_REQ", self.payload, self.header)
        with self.assertRaises(ProtocolError):
            open_packet(secrets.token_bytes(32), "RPC_REQ", packet)
        with self.assertRaises(ProtocolError):
            open_packet(self.key, "RPC_RESP", packet)

    def test_malformed_envelopes_are_rejected(self):
        for packet in (None, [], {}, {"hmac": "wrong"}):
            with self.subTest(packet=packet), self.assertRaises(ProtocolError):
                open_packet(self.key, "RPC_REQ", packet)


class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.key_a, self.key_b = secrets.token_bytes(32), secrets.token_bytes(32)
        self.events = queue.Queue()
        self.kdc = KDC({"key_a": self.key_a, "key_b": self.key_b, "control": "admin-a"}, self.events)
        self.server = ResourceServer({"key_b": self.key_b, "control": "admin-b"}, self.events)

    def issue(self):
        ra = nonce()
        reply = self.kdc.dispatch({"type": "ISSUE", "client": "Alice", "server": "Bob", "nonce": ra})
        data = open_packet(self.key_a, "KDC_REPLY", reply["packet"])
        self.assertEqual(data["nonce_a"], ra)
        return data

    def authenticate(self):
        data = self.issue()
        self.sid, self.key = data["session_id"], decode(data["session_key"])
        self.ticket = data["ticket"]
        self.auth = seal(self.key, "AUTH_INIT", {"client": "Alice", "nonce_a": nonce()},
                         {"kind": "AUTH_INIT", "session_id": self.sid})
        response = self.server.dispatch({"type": "AUTH_INIT", "ticket": self.ticket, "authenticator": self.auth})
        challenge = open_packet(self.key, "CHALLENGE", response["packet"])
        self.proof = seal(self.key, "AUTH_PROOF", {"nonce_b_minus_one": challenge["nonce_b"] - 1},
                          {"kind": "AUTH_PROOF", "session_id": self.sid})
        response = self.server.dispatch({"type": "AUTH_PROOF", "packet": self.proof})
        self.assertEqual(open_packet(self.key, "AUTH_OK", response["packet"])["nonce_b"], challenge["nonce_b"])

    def packet(self, value=500):
        n = nonce()
        return seal(self.key, "RPC_REQ", {"operation": "write", "key": "Balance", "value": value, "request_nonce": n},
                    {"kind": "RPC_REQ", "session_id": self.sid, "nonce": n})

    def test_needham_schroeder_handshake_and_ticket_contents(self):
        self.authenticate()
        self.assertIn(self.sid, self.server.sessions)
        self.assertNotIn(self.sid, self.server.pending)
        ticket = open_packet(self.key_b, "TICKET", self.ticket)
        self.assertEqual(ticket["client"], "Alice")
        self.assertEqual(ticket["server"], "Bob")
        self.assertEqual(decode(ticket["session_key"]), self.key)
        self.assertLessEqual(ticket["expires_at"] - ticket["issued_at"], 300)

    def test_kdc_rejects_unknown_identity(self):
        with self.assertRaises(ProtocolError):
            self.kdc.dispatch({"type": "ISSUE", "client": "Mallory", "server": "Bob", "nonce": nonce()})
        self.assertEqual(self.kdc.issued, 0)

    def test_client_checks_kdc_echoed_nonce(self):
        response = seal(self.key_a, "KDC_REPLY", {"nonce_a": nonce(), "server": "Bob", "expires_at": time.time()+300}, {"kind": "KDC_REPLY"})
        client = ClientApp({"key_a": self.key_a, "kdc": (), "resource": (), "control": "admin"}, self.events)
        with patch("protocol.rpc", return_value={"packet": response}), self.assertRaises(ProtocolError) as error:
            client.connect()
        self.assertEqual(error.exception.code, "AUTH")
        self.assertIsNone(client.session)

    def test_tampered_ticket_is_rejected(self):
        data = self.issue()
        ticket = data["ticket"]
        ticket["hmac"] = "0" * 64
        with self.assertRaises(ProtocolError) as error:
            self.server.dispatch({"type": "AUTH_INIT", "ticket": ticket})
        self.assertEqual(error.exception.code, "INTEGRITY")
        self.assertFalse(self.server.sessions)

    def test_expired_and_wrong_server_tickets_are_rejected(self):
        for failure in ("expired", "server"):
            data = self.issue()
            ticket = open_packet(self.key_b, "TICKET", data["ticket"])
            if failure == "expired":
                ticket["issued_at"] = time.time() - 600
                ticket["expires_at"] = time.time() - 300
            else:
                ticket["server"] = "Other"
            encoded = seal(self.key_b, "TICKET", ticket, data["ticket"]["header"])
            with self.subTest(failure=failure), self.assertRaises(ProtocolError) as error:
                self.server.dispatch({"type": "AUTH_INIT", "ticket": encoded})
            self.assertEqual(error.exception.code, "EXPIRED" if failure == "expired" else "IDENTITY")

    def test_wrong_challenge_response_cannot_establish_session(self):
        data = self.issue()
        key, sid = decode(data["session_key"]), data["session_id"]
        auth = seal(key, "AUTH_INIT", {"client": "Alice", "nonce_a": nonce()}, {"kind": "AUTH_INIT", "session_id": sid})
        self.server.dispatch({"type": "AUTH_INIT", "ticket": data["ticket"], "authenticator": auth})
        proof = seal(key, "AUTH_PROOF", {"nonce_b_minus_one": -1}, {"kind": "AUTH_PROOF", "session_id": sid})
        with self.assertRaises(ProtocolError) as error:
            self.server.dispatch({"type": "AUTH_PROOF", "packet": proof})
        self.assertEqual(error.exception.code, "AUTH")
        self.assertFalse(self.server.sessions)

    def test_reusing_ticket_does_not_reset_replay_cache(self):
        self.authenticate()
        packet = self.packet()
        self.server.dispatch({"type": "RPC", "packet": packet})
        with self.assertRaises(ProtocolError) as error:
            self.server.dispatch({"type": "AUTH_INIT", "ticket": self.ticket, "authenticator": self.auth})
        self.assertEqual(error.exception.code, "REPLAY")
        self.assertIn(packet["header"]["nonce"], self.server.sessions[self.sid]["seen"])

    def test_replay_is_rejected_without_executing_twice(self):
        self.authenticate()
        packet = self.packet()
        first = self.server.dispatch({"type": "RPC", "packet": packet})
        second = self.server.dispatch({"type": "RPC", "packet": packet})
        self.assertTrue(open_packet(self.key, "RPC_RESP", first["packet"])["ok"])
        self.assertEqual(open_packet(self.key, "RPC_RESP", second["packet"])["code"], "REPLAY")
        self.assertEqual((self.server.balance, self.server.executed, self.server.writes), (500, 1, 1))
        self.assertEqual(len(self.server.sessions[self.sid]["seen"]), 1)

    def test_tamper_is_rejected_before_execution_or_nonce_consumption(self):
        self.authenticate()
        packet = self.packet()
        data = bytearray(decode(packet["ciphertext"]))
        data[0] ^= 1
        packet["ciphertext"] = encode(data)
        reply = self.server.dispatch({"type": "RPC", "packet": packet})
        self.assertEqual(open_packet(self.key, "RPC_RESP", reply["packet"])["code"], "INTEGRITY")
        self.assertEqual((self.server.balance, self.server.executed), (0, 0))
        self.assertFalse(self.server.sessions[self.sid]["seen"])

    def test_client_rejects_replayed_and_mismatched_responses(self):
        self.authenticate()
        client = ClientApp({"control": "admin"}, self.events)
        client.session = {"id": self.sid, "key": self.key, "expires_at": time.time()+300}
        packet = self.packet()
        response = self.server.dispatch({"type": "RPC", "packet": packet})["packet"]
        n = packet["header"]["nonce"]
        with self.assertRaises(ProtocolError):
            client.verify_response(response, nonce())
        self.assertTrue(client.verify_response(response, n)["ok"])
        with self.assertRaises(ProtocolError) as error:
            client.verify_response(response, n)
        self.assertEqual(error.exception.code, "REPLAY")

    def test_expired_session_is_not_usable(self):
        self.authenticate()
        packet = self.packet()
        self.server.sessions[self.sid]["expires_at"] = time.time() - 1
        with self.assertRaises(ProtocolError) as error:
            self.server.dispatch({"type": "RPC", "packet": packet})
        self.assertEqual(error.exception.code, "NO_SESSION")
        self.assertEqual(self.server.executed, 0)

    def test_parallel_identical_packets_execute_only_once_over_tcp(self):
        self.authenticate()
        server = TCPServer(("127.0.0.1", 0), Handler)
        server.actor = self.server
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            packet = self.packet()
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(rpc, server.server_address, {"type": "RPC", "packet": packet}) for _ in range(2)]
                codes = [open_packet(self.key, "RPC_RESP", f.result()["packet"])["code"] for f in futures]
            self.assertCountEqual(codes, ["OK", "REPLAY"])
            self.assertEqual(self.server.executed, 1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = Lab()

    @classmethod
    def tearDownClass(cls):
        cls.lab.close()
        assert all(not process.is_alive() for process in cls.lab.processes.values())

    def setUp(self):
        self.lab.reset()

    def test_three_distinct_socket_processes(self):
        nodes = self.lab.state()["nodes"]
        self.assertEqual(len({node["pid"] for node in nodes}), 3)
        self.assertEqual(len({node["address"] for node in nodes}), 3)
        self.assertTrue(all(node["online"] and node["pid"] != os.getpid() for node in nodes))

    def test_no_rpc_before_authentication(self):
        with self.assertRaises(ProtocolError) as error:
            self.lab.call("write", 500)
        self.assertEqual(error.exception.code, "NO_SESSION")
        self.assertEqual(self.lab.control("SERVER", "STATE")["executed"], 0)

    def test_full_socket_handshake_write_read_and_no_secret_in_state(self):
        self.lab.connect()
        self.assertTrue(self.lab.call("write", 500)["ok"])
        self.assertEqual(self.lab.call("read")["balance"], 500)
        state = self.lab.state()
        self.assertEqual(state["nodes"][2]["executed"], 2)
        self.assertEqual(state["nodes"][2]["writes"], 1)
        for forbidden in ("session_key", "key_a", "key_b", "control"):
            self.assertNotIn('"' + forbidden + '"', json.dumps(state))

    def test_replay_and_tamper_buttons_use_real_wire_packets(self):
        self.lab.connect()
        self.lab.call("write", 500)
        original = self.lab.control("CLIENT", "STATE")["last_wire"]
        self.assertEqual(self.lab.attack("replay")["code"], "REPLAY")
        self.assertEqual(self.lab.control("CLIENT", "STATE")["last_wire"], original)
        self.assertEqual(self.lab.attack("tamper")["code"], "INTEGRITY")
        modified = self.lab.control("CLIENT", "STATE")["last_wire"]
        self.assertEqual(modified["hmac"], original["hmac"])
        self.assertNotEqual(modified["ciphertext"], original["ciphertext"])
        server = self.lab.control("SERVER", "STATE")
        self.assertEqual((server["balance"], server["executed"], server["writes"]), (500, 1, 1))
        self.assertEqual((server["rejected_replay"], server["rejected_integrity"]), (1, 1))

    def test_new_handshake_has_new_session_and_clears_client_capture(self):
        self.lab.connect()
        self.lab.call("write", 500)
        old = self.lab.control("CLIENT", "STATE")["session_id"]
        self.lab.connect()
        client = self.lab.control("CLIENT", "STATE")
        self.assertNotEqual(old, client["session_id"])
        self.assertFalse(client["can_replay"])
        self.assertEqual(self.lab.control("SERVER", "STATE")["balance"], 500)

    def test_reset_invalidates_old_packet_and_requires_control_token(self):
        self.lab.connect()
        self.lab.call("write", 500)
        old = self.lab.control("CLIENT", "STATE")["last_wire"]
        self.lab.reset()
        with self.assertRaises(ProtocolError) as error:
            rpc(self.lab.addresses["SERVER"], {"type": "RPC", "packet": old})
        self.assertEqual(error.exception.code, "NO_SESSION")
        with self.assertRaises(ProtocolError) as error:
            rpc(self.lab.addresses["SERVER"], {"type": "STATE"})
        self.assertEqual(error.exception.code, "CONTROL")
        self.assertEqual(self.lab.control("SERVER", "STATE")["balance"], 0)


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server(port=0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        cls.server.lab.close()

    def post(self, data):
        with urlopen(Request(self.base + "/api/action", data=json.dumps(data).encode(),
                             headers={"Content-Type": "application/json"})) as response:
            return json.load(response)["state"]

    def test_browser_api_flow_and_static_assets(self):
        for path in ("/", "/static/style.css", "/static/app.js", "/design_report.md", "/sample_trace.log", "/api/state", "/api/log"):
            with urlopen(self.base + path) as response:
                self.assertEqual(response.status, 200)
                self.assertTrue(response.read())
        self.post({"action": "connect"})
        state = self.post({"action": "call", "operation": "write", "value": 500})
        self.assertEqual(state["nodes"][2]["balance"], 500)
        state = self.post({"action": "replay"})
        self.assertEqual(state["nodes"][0]["last_result"]["code"], "REPLAY")
        state = self.post({"action": "tamper"})
        self.assertEqual(state["nodes"][0]["last_result"]["code"], "INTEGRITY")
        state = self.post({"action": "reset"})
        self.assertEqual(state["nodes"][2]["balance"], 0)
        self.assertFalse(state["nodes"][0]["connected"])

    def test_invalid_http_requests_are_rejected(self):
        for data in ([], {"action": "unknown"}, {"action": "call", "operation": "write", "value": -1}):
            with self.subTest(data=data), self.assertRaises(HTTPError) as error:
                self.post(data)
            self.assertEqual(error.exception.code, 400)
            error.exception.close()
        with self.assertRaises(HTTPError) as error:
            urlopen(self.base + "/missing")
        self.assertEqual(error.exception.code, 404)
        error.exception.close()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    unittest.main()
