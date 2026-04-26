import sys
import json
import argparse
from http.server import SimpleHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from urllib import request, error

from waf import WAFEngine, MLDetector


class ReverseProxy(SimpleHTTPRequestHandler):
    upstream_base: str = 'http://localhost:80'
    waf_engine: WAFEngine = None
    protocol_version = 'HTTP/1.1'  

    def do_GET(self):
        self._handle_request('GET')

    def do_POST(self):
        self._handle_request('POST')

    def do_PUT(self):
        self._handle_request('PUT')

    def do_DELETE(self):
        self._handle_request('DELETE')

    def do_PATCH(self):
        self._handle_request('PATCH')

    def do_HEAD(self):
        self._handle_request('HEAD')

    def do_OPTIONS(self):

        self._forward('OPTIONS', self.path, '')

    def _handle_request(self, method: str):
        content_length = int(self.headers.get('Content-Length', 0))
        body = (
            self.rfile.read(content_length).decode('utf-8', errors='replace')
            if content_length else ''
        )
        path = self.path

        result = self.waf_engine.inspect(path, body)

        if result.action == 'BLOCK':
            print(f'[BLOCK] {method} {path}  (score={result.score:.4f})')
            self._send_block_response()
            return

        print(f'[ALLOW] {method} {path}  (score={result.score:.4f})')
        self._forward(method, path, body)

    def _send_block_response(self):
        body = b"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>403 Forbidden</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #1a1a2e;
            color: #eee;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
        }
        .container {
            text-align: center;
            padding: 40px;
            max-width: 600px;
        }
        .shield {
            font-size: 80px;
            margin-bottom: 20px;
        }
        .code {
            font-size: 72px;
            font-weight: 800;
            color: #e94560;
            letter-spacing: 4px;
        }
        .title {
            font-size: 28px;
            font-weight: 600;
            margin: 10px 0 20px;
            color: #e94560;
        }
        .message {
            font-size: 16px;
            color: #aaa;
            line-height: 1.6;
            margin-bottom: 30px;
        }
        .badge {
            display: inline-block;
            background: rgba(233, 69, 96, 0.15);
            border: 1px solid #e94560;
            color: #e94560;
            padding: 8px 20px;
            border-radius: 20px;
            font-size: 13px;
            font-weight: 600;
            letter-spacing: 1px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="shield">&#128737;</div>
        <div class="code">403</div>
        <div class="title">Forbidden</div>
        <p class="message">
            Your request has been blocked by the Web Application Firewall.<br>
            The request was identified as potentially malicious.
        </p>
        <span class="badge">BLOCKED BY WAF</span>
    </div>
</body>
</html>"""
        self.send_response(403)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    _HOP_BY_HOP = frozenset([
        'transfer-encoding', 'connection', 'keep-alive',
        'proxy-authenticate', 'proxy-authorization', 'te',
        'trailers', 'upgrade',
    ])

    def _forward(self, method: str, path: str, body: str):
        url = self.upstream_base.rstrip('/') + path
        try:
            data = body.encode('utf-8') if (body and method in ('POST', 'PUT', 'DELETE', 'PATCH')) else None
            req = request.Request(url, data=data, method=method)
            for name, value in self.headers.items():
                if name.lower() not in self._HOP_BY_HOP and name.lower() != 'host':
                    req.add_header(name, value)

            response = request.urlopen(req, timeout=10)
        except error.HTTPError as e:
            self.send_response(e.code)
            for name, value in e.headers.items():
                if name.lower() not in self._HOP_BY_HOP:
                    self.send_header(name, value)
            self.end_headers()
            err_body = e.read()
            if err_body:
                self.wfile.write(err_body)
            return
        except Exception as e:
            print(f'[ERR] Upstream error: {e}')
            self.send_response(502)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return

        resp_body = response.read()
        self.send_response(response.status)
        for name, value in response.headers.items():
            if name.lower() not in self._HOP_BY_HOP:
                self.send_header(name, value)
        self.send_header('Content-Length', str(len(resp_body)))
        self.end_headers()
        self.wfile.write(resp_body)

    def log_message(self, format, *args):
        pass


def main():
    parser = argparse.ArgumentParser(
        description='WAF Reverse Proxy - Inspect and forward HTTP traffic'
    )
    parser.add_argument('--host', default='0.0.0.0',
                        help='Address to bind the proxy on (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, default=8080,
                        help='Port to listen on (default: 8080)')
    parser.add_argument('--upstream', default='http://localhost:80',
                        help='Upstream server URL to protect (default: http://localhost:80)')
    args = parser.parse_args()

    try:
        detector = MLDetector()
    except FileNotFoundError as e:
        print(f'[ERROR] Model/scaler file not found: {e}')
        print('    Run  python train_model.py  first to train the model.')
        sys.exit(1)
    except Exception as e:
        print(f'[ERROR] Failed to load ML detector: {e}')
        sys.exit(1)

    waf_engine = WAFEngine(detector)

    ReverseProxy.upstream_base = args.upstream
    ReverseProxy.waf_engine = waf_engine

    with ThreadingHTTPServer((args.host, args.port), ReverseProxy) as httpd:
        host, port = httpd.socket.getsockname()
        print(f'\n[*] WAF Proxy listening on http://{host}:{port}')
        print(f'[*] Upstream target: {ReverseProxy.upstream_base}')
        print('[*] Press Ctrl+C to stop.\n')
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print('\n[*] Shutting down.')


if __name__ == '__main__':
    main()
