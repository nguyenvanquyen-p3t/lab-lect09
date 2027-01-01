"""Start three socket processes. This controller only drives and observes the lab."""

import multiprocessing
import queue
import secrets
import threading
import time

from protocol import rpc, run_actor


class EventLog:
    def __init__(self, events, console=False):
        self.queue, self.console = events, console
        self.started = time.monotonic()
        self.events = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.collect, daemon=True)
        self.thread.start()

    def collect(self):
        while not self.stop.is_set():
            try:
                event = self.queue.get(timeout=0.1)
            except queue.Empty:
                continue
            with self.lock:
                self.events.append(event)
                self.events = self.events[-1000:]
            if self.console:
                print(f"{event['time'] - self.started:.3f}s [{event['source']}] {event['text']}", flush=True)

    def snapshot(self):
        with self.lock:
            return [{"time": round(e["time"] - self.started, 3), "source": e["source"], "text": e["text"]}
                    for e in sorted(self.events, key=lambda e: e["time"])[-250:]]

    def close(self):
        self.stop.set()
        self.thread.join(timeout=1)


class Lab:
    def __init__(self, console=False):
        self.context = multiprocessing.get_context("spawn")
        self.event_queue = self.context.Queue()
        self.log = EventLog(self.event_queue, console)
        self.processes = {}
        self.addresses = {}
        self.controls = {}
        try:
            self.start_all()
        except Exception:
            self.close()
            raise

    def start_all(self):
        key_a, key_b = secrets.token_bytes(32), secrets.token_bytes(32)
        self.start("KDC", {"key_a": key_a, "key_b": key_b})
        self.start("SERVER", {"key_b": key_b})
        self.start("CLIENT", {"key_a": key_a, "kdc": self.addresses["KDC"], "resource": self.addresses["SERVER"]})

    def start(self, role, config):
        self.controls[role] = secrets.token_hex(32)
        parent_pipe, child_pipe = self.context.Pipe(duplex=False)
        process = self.context.Process(target=run_actor,
                                       args=(role, {**config, "control": self.controls[role]}, child_pipe, self.event_queue),
                                       name=f"Lab09-{role}", daemon=True)
        process.start()
        self.processes[role] = process
        child_pipe.close()
        try:
            if not parent_pipe.poll(10):
                raise OSError(f"Actor {role} did not become ready.")
            ready = parent_pipe.recv()
        except EOFError as error:
            raise OSError(f"Actor {role} could not start.") from error
        finally:
            parent_pipe.close()
        self.addresses[role] = tuple(ready["address"])

    def control(self, role, kind, **fields):
        return rpc(self.addresses[role], {"type": kind, "control": self.controls[role], **fields})

    def connect(self):
        return self.control("CLIENT", "CONNECT")

    def call(self, operation, value=None):
        return self.control("CLIENT", "CALL", operation=operation, value=value)

    def attack(self, kind):
        if kind not in ("replay", "tamper"):
            raise ValueError("Chỉ hỗ trợ ví dụ replay hoặc tamper.")
        return self.control("CLIENT", kind.upper())

    def state(self):
        nodes = []
        for role in ("CLIENT", "KDC", "SERVER"):
            process = self.processes[role]
            node = {"role": role, "pid": process.pid, "online": False,
                    "address": f"{self.addresses[role][0]}:{self.addresses[role][1]}"}
            if process.is_alive():
                try:
                    node.update(self.control(role, "STATE"), online=True)
                except (OSError, ValueError):
                    pass
            nodes.append(node)
        return {"nodes": nodes, "events": self.log.snapshot()}

    def stop_actors(self):
        for role in ("CLIENT", "SERVER", "KDC"):
            process = self.processes.get(role)
            if process is None:
                continue
            if process.is_alive() and role in self.addresses:
                try:
                    self.control(role, "SHUTDOWN")
                except (OSError, ValueError):
                    pass
            process.join(timeout=2)
            if process.is_alive():
                process.terminate()
                process.join(timeout=2)

    def reset(self):
        self.stop_actors()
        self.processes.clear()
        self.addresses.clear()
        self.start_all()

    def close(self):
        self.stop_actors()
        self.log.close()
        self.event_queue.close()
        self.event_queue.join_thread()
