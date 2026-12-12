from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from vault import register, login, create_jwt, verify_jwt
import json

signals = []
lock = Lock()


class Gateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_json(self, status: int, data):
        body = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "online"})

        elif self.path == "/identity":
            self.send_json(200, {"name": "GATEWAY"})

        elif self.path == "/signals":
            with lock:
                snapshot = signals.copy()

            self.send_json(200, snapshot)

        elif self.path.startswith("/signals/"):
            try:
                signal_id = int(self.path.split("/")[-1])
            except ValueError:
                self.send_json(400, {"error": "Invalid ID"})
                return

            with lock:
                snapshot = signals.copy()

            for signal in snapshot:
                if signal["id"] == signal_id:
                    self.send_json(200, signal)
                    break
            else:
                self.send_json(404, {"error": "Signal not found"})

        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length"))
        body = self.rfile.read(length)

        try:
            data = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Invalid JSON"})
            return

        if not isinstance(data, dict):
            self.send_json(422, {"error": "Expected JSON object"})
            return

        if self.path == "/login":
            self.handle_login(data)
            return

        if self.path != "/signals":
            self.send_json(404, {"error": "Not found"})
            return

        source = data.get("source")

        if not isinstance(source, str) or not source.strip():
            self.send_json(422, {"error": "Invalid source"})
            return

        with lock:
            signal = {
                "id": len(signals) + 1,
                "source": source
            }
            signals.append(signal)

        self.send_json(201, signal)

    def handle_login(self, data):
        username = data.get("username")
        password = data.get("password")

        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or not username
            or not password
        ):
            self.send_json(422, {"error": "Invalid input"})
            return

        if not login(username, password):
            self.send_json(401, {"error": "Invalid credentials"})
            return

        token = create_jwt(username)

        self.send_json(200, {
            "access_token": token,
            "token_type": "bearer"
        })


if __name__ == "__main__":
    register("Kit", "demo-password")

    server = ThreadingHTTPServer(("127.0.0.1", 8080), Gateway)
    server.serve_forever()