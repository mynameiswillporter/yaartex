import http.server
import ssl
import sys
import threading

LABEL = sys.argv[1]


class Echo(http.server.BaseHTTPRequestHandler):
    def _reply(self):
        body = f"{LABEL} {self.command} {self.path} host={self.headers.get('Host')}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = _reply

    def log_message(self, fmt, *args):
        sys.stderr.write(f"{self.command} {self.path}\n")
        sys.stderr.flush()


def serve(port, tls):
    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Echo)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/certs/leaf.pem", "/certs/leaf.key")
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


threading.Thread(target=serve, args=(80, False), daemon=True).start()
serve(443, True)
