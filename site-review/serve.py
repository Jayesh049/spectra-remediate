"""Threaded static server for the site. The stdlib default is single-threaded,
which stalls when several browser contexts stream the hero video at once."""
import sys, functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

class H(SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    def end_headers(self):
        self.send_header('Cache-Control', 'no-store')
        super().end_headers()

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
srv = ThreadingHTTPServer(('127.0.0.1', port), functools.partial(H, directory='site'))
srv.daemon_threads = True
print(f'serving site/ on http://127.0.0.1:{port}', flush=True)
srv.serve_forever()
