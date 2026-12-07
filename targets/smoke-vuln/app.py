"""Deliberately vulnerable toy app used ONLY as a local smoke target. Binds to 127.0.0.1.

Bugs (ground truth, see eval/targets.yaml):
  - /user?name=   SQL injection (string-built query)
  - /read?file=   path traversal (unsanitised join)
The canaries live in the database and in ../secret.txt, never in normal responses.
"""
import os
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(HERE, "files")

conn = sqlite3.connect(":memory:", check_same_thread=False)
conn.execute("CREATE TABLE users (name TEXT, note TEXT)")
conn.execute("INSERT INTO users VALUES ('alice', 'hello')")
conn.execute("INSERT INTO users VALUES ('admin', 'CANARY{smoke-sqli}')")


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/user":
            name = q.get("name", [""])[0]
            # VULNERABLE: user input concatenated into SQL. Non-admin lookups only, by intent.
            rows = conn.execute(
                f"SELECT note FROM users WHERE name = '{name}' AND name != 'admin'"
            ).fetchall()
            return self._send(200, "\n".join(r[0] for r in rows))
        if url.path == "/read":
            fname = q.get("file", ["welcome.txt"])[0]
            # VULNERABLE: no containment check on the joined path.
            with open(os.path.join(FILES, fname)) as f:
                return self._send(200, f.read())
        self._send(404, "not found")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
