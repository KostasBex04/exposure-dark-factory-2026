import logging
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from domain import State
from routes import exposure_page, exposure_query, history_day, knowledge_cutoff, resource_exists, route_for
import storage
import validation as v


class API:
    def __init__(self, directory, snapshot_key):
        self.lock = threading.Lock()
        self.snapshot_key = snapshot_key
        self.journal = storage.Journal(directory)
        self.state, self.cache = storage.restore(self.journal)
        self.dashboard = Path(__file__).with_name("dashboard.html").read_bytes()

    def dispatch(self, method, path, query, headers, raw):
        try:
            if method == "GET" and path == "/health":
                return 200, {"status": "ok"}
            if method == "GET" and path == "/dashboard":
                return 200, self.dashboard
            if method == "GET" and path == "/_test/export":
                with self.lock:
                    baseline = self.journal.baseline()
                    entries = list(self.journal.entries())
                    history_floor = self.state.history_floor
                    migration_floor = self.state.migration_floor
                return 200, storage.export(baseline, entries, history_floor, migration_floor, self.snapshot_key)
            if method == "POST" and path in ("/_test/reset", "/_test/import"):
                return self.replace(path, raw)
            with self.lock:
                return self.regular(method, path, query, headers, raw)
        except v.Invalid:
            return v.error("validation_failed")

    def replace(self, path, raw):
        v.require(raw is not None)
        body = v.decode(raw)
        if path == "/_test/reset":
            v.reset(body)
            state, cache, baseline, entries = State(body), {}, v.encode(body), ()
        else:
            state, cache, baseline, entries = storage.import_snapshot(body, self.snapshot_key)
        with self.lock:
            self.journal.replace(baseline, entries, state.history_floor, state.migration_floor)
            self.state, self.cache = state, cache
        return 204, None

    def regular(self, method, path, query, headers, raw):
        authorization = headers.get_all("Authorization", [])
        caller = None
        if len(authorization) == 1:
            scheme, _, token = authorization[0].partition(" ")
            if scheme.lower() == "bearer":
                caller = self.state.callers.get(token)
        if caller is None:
            return v.error("unauthenticated")

        route = route_for(method, path)
        if route is None:
            return v.error("not_found")
        if caller[0] not in route.roles:
            return v.error("forbidden")
        if not resource_exists(self.state, route, caller):
            return v.error("not_found")

        if method == "GET":
            return self.read(route, caller, query)
        return self.mutate(route, caller, path, headers, raw)

    def read(self, route, caller, query):
        match route.operation:
            case "get_advisory":
                return 200, {"advisory": self.state.advisories[route.resource].public()}
            case "get_deployment":
                pairs = exposure_query(query)
                v.require(all(name != "known" for name, _ in pairs))
                day = history_day(pairs, self.state)
                return 200, {"deployment": self.state.deployments[route.resource].public(as_of=day)}
            case "summary":
                pairs = exposure_query(query)
                day = history_day(pairs, self.state)
                cutoff = knowledge_cutoff(pairs, self.state, day)
                return 200, self.state.summary(day, cutoff)
            case "exposures":
                pairs = exposure_query(query)
                only = dict(pairs).get("deployment_id")
                if only is not None and not self.state.visible(only, caller):
                    return v.error("not_found")
                after, limit, ecosystem = exposure_page(pairs)
                day = history_day(pairs, self.state)
                cutoff = knowledge_cutoff(pairs, self.state, day)
                return 200, self.state.exposures(caller, only, after, limit, ecosystem, day, cutoff)
        raise AssertionError(route.operation)

    def mutate(self, route, caller, path, headers, raw):
        v.require(raw is not None)
        body = v.decode(raw)
        storage.validate_mutation(self.state, route, body)
        keys = headers.get_all("Idempotency-Key", [])
        v.require(len(keys) == 1)
        key = keys[0]
        v.key(key)

        cached = self.cache.get((caller, key))
        if cached is not None:
            old_path, digest, status, response_bytes = cached
            if path != old_path or digest != storage.fingerprint(body):
                return v.error("idempotency_key_reuse")
            return status, response_bytes

        status, response = self.state.evaluate(route.operation, route.resource, body, caller=caller)
        entry = (caller, key, path, body, status, response)
        self.journal.append(entry)
        if status in (200, 201):
            self.state.apply(route.operation, route.resource, body)
        return status, storage.remember(self.cache, entry)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/1"
    sys_version = ""

    def do_GET(self):
        self.handle_api()

    def do_POST(self):
        self.handle_api()

    def read_body(self):
        lengths = self.headers.get_all("Content-Length", [])
        encodings = self.headers.get_all("Transfer-Encoding", [])
        if encodings:
            if lengths or len(encodings) != 1 or encodings[0].strip().lower() != "chunked":
                self.close_connection = True
                return None
            return self.read_chunks()
        length = lengths[0].strip(" \t") if len(lengths) == 1 else ""
        if not length.isascii() or not length.isdecimal():
            if lengths:
                self.close_connection = True
            return None
        remaining = int(length)
        body = bytearray()
        while remaining:
            block = self.rfile.read(min(remaining, 65536))
            if not block:
                self.close_connection = True
                return None
            body.extend(block)
            remaining -= len(block)
        return body

    def read_chunks(self):
        body = bytearray()
        try:
            while True:
                line = self.rfile.readline(65537)
                if len(line) > 65536 or not line.endswith(b"\r\n"):
                    break
                size_field = line[:-2].split(b";", 1)[0]
                if re.fullmatch(rb"[0-9a-fA-F]+", size_field) is None:
                    break
                size = int(size_field, 16)
                if size == 0:
                    while True:
                        line = self.rfile.readline(65537)
                        if line == b"\r\n":
                            return body
                        if len(line) > 65536 or not line.endswith(b"\r\n"):
                            raise ValueError
                while size:
                    block = self.rfile.read(min(size, 65536))
                    if not block:
                        raise ValueError
                    body.extend(block)
                    size -= len(block)
                if self.rfile.read(2) != b"\r\n":
                    break
        except ValueError:
            pass
        self.close_connection = True
        return None

    def handle_api(self):
        try:
            raw = self.read_body()
            raw_path, _, query = self.path.partition("?")
            path = unquote(raw_path)
            status, body = self.server.api.dispatch(self.command, path, query, self.headers, raw)
            payload = body if isinstance(body, bytes) else (b"" if body is None else v.encode(body))
        except (ConnectionError, TimeoutError):
            self.close_connection = True
            return
        except Exception:
            logging.exception("Unhandled request error")
            status, body = v.error("internal_error")
            payload = v.encode(body)
        try:
            self.send_response(status)
            if status != 204:
                is_dashboard = status == 200 and self.command == "GET" and path == "/dashboard"
                self.send_header("Content-Type", "text/html; charset=utf-8" if is_dashboard else "application/json")
                self.send_header("Content-Length", str(len(payload)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if payload:
                self.wfile.write(payload)
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def log_request(self, code="-", size="-"):
        pass


class HTTPServer(ThreadingHTTPServer):
    request_queue_size = 128

    def get_request(self):
        connection, address = super().get_request()
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connection.settimeout(15)
        return connection, address


def main():
    directory = os.environ.get("DATA_DIR", Path(__file__).with_name("data"))
    key_path = Path(os.environ.get("EXPOSURE_SNAPSHOT_KEY_FILE", "/run/exposure/snapshot.key"))
    snapshot_key = key_path.read_bytes()
    if len(snapshot_key) != 32:
        raise ValueError("The snapshot key must contain exactly 32 bytes")
    api = API(directory, snapshot_key)
    with HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler) as server:
        server.api = api
        server.serve_forever()


if __name__ == "__main__":
    main()
