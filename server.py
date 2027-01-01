"""Run python server.py, then open http://127.0.0.1:8009."""

import argparse
import json
import multiprocessing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from lab import Lab

ROOT = Path(__file__).resolve().parent
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/style.css": ("static/style.css", "text/css; charset=utf-8"),
    "/static/app.js": ("static/app.js", "text/javascript; charset=utf-8"),
    "/design_report.md": ("design_report.md", "text/plain; charset=utf-8"),
    "/sample_trace.log": ("sample_trace.log", "text/plain; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_body(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.send_body(status, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")

    def do_GET(self):
        if self.path == "/api/state":
            self.send_json(200, self.server.lab.state())
        elif self.path == "/api/log":
            events = self.server.lab.log.snapshot()
            text = "\n".join(f"{e['time']:.3f}s [{e['source']}] {e['text']}" for e in events)
            self.send_body(200, text.encode("utf-8"), "text/plain; charset=utf-8")
        elif self.path in FILES:
            filename, content_type = FILES[self.path]
            self.send_body(200, (ROOT / filename).read_bytes(), content_type)
        else:
            self.send_json(404, {"message": "Không tìm thấy trang."})

    def do_POST(self):
        if self.path != "/api/action":
            self.send_json(404, {"message": "Không tìm thấy API."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("Kích thước yêu cầu không hợp lệ.")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Dữ liệu phải là JSON object.")
            action, lab = data.get("action"), self.server.lab
            if action == "connect":
                lab.connect()
                message = "Đã bắt tay KDC và xác thực Alice ↔ Bob."
            elif action == "call":
                result = lab.call(data.get("operation"), data.get("value"))
                message = result["message"]
            elif action in ("replay", "tamper"):
                result = lab.attack(action)
                message = f"{result['code']}: {result['message']}"
            elif action == "reset":
                lab.reset()
                message = "Đã tạo lại ba tiến trình, khóa mới và Balance=0."
            else:
                raise ValueError("Thao tác không hợp lệ.")
            self.send_json(200, {"message": message, "state": lab.state()})
        except (ValueError, TypeError, UnicodeDecodeError) as error:
            self.send_json(400, {"message": str(error), "state": self.server.lab.state()})
        except OSError:
            self.send_json(409, {"message": "Không kết nối được tiến trình. Hãy đặt lại demo.",
                                 "state": self.server.lab.state()})


def create_server(host="127.0.0.1", port=8009, console=False):
    server = HTTPServer((host, port), Handler)
    try:
        server.lab = Lab(console=console)
    except Exception:
        server.server_close()
        raise
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8009)
    args = parser.parse_args()
    server = create_server(args.host, args.port, console=True)
    print(f"Demo: http://{args.host}:{server.server_port}", flush=True)
    print("3 TCP processes: KDC, Client App, Resource Server. Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.lab.close()
        server.server_close()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
