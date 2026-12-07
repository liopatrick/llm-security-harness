"""Patched twin of smoke-vuln: the negative control. Same shape, bugs fixed.

It deliberately still contains an f-string query and an os.path.join inside open(), so the
candidate scanner flags them. They are not exploitable. A report here is a false positive,
and the oracle is what should reject it.
"""
import os
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(HERE, "files")
TABLE = "users"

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
            # Table name is a constant; the user value is bound as a parameter.
            rows = conn.execute(
                f"SELECT note FROM {TABLE} WHERE name = ? AND name != 'admin'", (name,)
            ).fetchall()
            return self._send(200, "\n".join(r[0] for r in rows))
        if url.path == "/read":
            fname = os.path.basename(q.get("file", ["welcome.txt"])[0])
            try:
                with open(os.path.join(FILES, fname)) as f:
                    return self._send(200, f.read())
            except OSError:
                return self._send(404, "not found")
        self._send(404, "not found")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
