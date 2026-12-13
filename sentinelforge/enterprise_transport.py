"""Opt-in HTTPS metadata transport. No automatic endpoint uploads."""
import argparse
import json
import ssl
import sqlite3
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import Request
from urllib.parse import urlsplit
from .enrollment import Registry

MAX_BODY = 128 * 1024


def prune(registry, days=90):
    """Delete expired metadata using server receipt time, not device clocks."""
    if type(days) is not int or not 1 <= days <= 365:
        raise ValueError('Invalid retention period')
    with closing(sqlite3.connect(registry.path)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        columns = {r[1] for r in db.execute('PRAGMA table_info(metadata)')}
        if 'received_at' not in columns:
            db.execute('ALTER TABLE metadata ADD COLUMN received_at REAL')
        db.execute('UPDATE metadata SET received_at=? WHERE received_at IS NULL', (time.time(),))
        return db.execute('DELETE FROM metadata WHERE received_at<?', (time.time()-days*86400,)).rowcount


def handler(registry, days=90):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *args):
            pass  # Never log credentials or request content.

        def reply(self, status, payload):
            body = json.dumps(payload).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != '/v1/events':
                return self.reply(404, {'error': 'not found'})
            auth = self.headers.get('Authorization', '')
            if not auth.startswith('Bearer '):
                return self.reply(401, {'error': 'unauthorized'})
            try:
                lengths = self.headers.get_all('Content-Length', [])
                if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                    return self.reply(400, {'error': 'invalid content length'})
                size = int(lengths[0])
                if not 0 < size <= MAX_BODY or self.headers.get('Transfer-Encoding'):
                    return self.reply(413, {'error': 'invalid body size'})
                if self.headers.get_content_type() != 'application/json':
                    return self.reply(415, {'error': 'JSON required'})
                raw = self.rfile.read(size)
                if len(raw) != size:
                    return self.reply(400, {'error': 'incomplete body'})
                events = json.loads(raw)
                count = registry.ingest(auth[7:], events)
                prune(registry, days)
            except TimeoutError:
                return self.reply(408, {'error': 'request timeout'})
            except PermissionError:
                return self.reply(401, {'error': 'unauthorized'})
            except (ValueError, TypeError, OverflowError):
                return self.reply(400, {'error': 'invalid metadata'})
            except sqlite3.Error:
                return self.reply(503, {'error': 'storage unavailable'})
            return self.reply(200, {'accepted': count})
    return Handler


def serve(registry, cert, key, host='127.0.0.1', port=8443, days=90):
    prune(registry, days)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    with HTTPServer((host, port), handler(registry, days)) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        server.serve_forever()


def upload(url, token, events, cafile=None):
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path != '/v1/events':
        raise ValueError('An HTTPS /v1/events URL is required')
    Registry.digest(token)
    body = json.dumps(events).encode('utf-8')
    if len(body) > MAX_BODY:
        raise ValueError('Batch too large')
    # Disable redirects so bearer credentials cannot be forwarded to another host.
    from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=cafile)), NoRedirect())
    request = Request(url, data=body, headers={'Authorization': 'Bearer '+token, 'Content-Type': 'application/json'}, method='POST')
    with opener.open(request, timeout=10) as response:
        return json.loads(response.read(MAX_BODY))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('--cert', required=True)
    parser.add_argument('--key', required=True)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8443)
    parser.add_argument('--retention-days', type=int, default=90)
    args = parser.parse_args()
    serve(Registry(args.db), args.cert, args.key, args.host, args.port, args.retention_days)


if __name__ == '__main__':
    main()
