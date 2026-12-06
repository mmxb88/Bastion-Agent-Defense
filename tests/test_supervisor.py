import select
import socket
import subprocess
import sys
import unittest
from bastion.supervisor import probe


CHILD = '''from http.server import HTTPServer, BaseHTTPRequestHandler
import sys
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(int(sys.argv[1]) if self.path == '/healthz' else 404)
        self.end_headers()
    def log_message(self, *args): pass
server = HTTPServer(('127.0.0.1', 0), Handler)
print(server.server_port, flush=True)
server.serve_forever()
'''


class SupervisorTests(unittest.TestCase):
    def child(self, status=204):
        process = subprocess.Popen([sys.executable, '-c', CHILD, str(status)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        def cleanup():
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            process.stdout.close()
        self.addCleanup(cleanup)
        self.assertTrue(select.select([process.stdout], [], [], 5)[0], 'child not ready')
        return process, int(process.stdout.readline())

    def test_healthy_child(self):
        process, port = self.child()
        self.assertEqual(probe(process, port).status, 'healthy')
        self.assertEqual(probe(process, port).http_status, 204)

    def test_unhealthy_child(self):
        process, port = self.child(503)
        result = probe(process, port)
        self.assertEqual((result.status, result.http_status), ('unexpected_status', 503))
        self.assertIsNone(process.poll())

    def test_child_terminated(self):
        process, port = self.child()
        process.terminate(); code = process.wait(timeout=5)
        result = probe(process, port)
        self.assertEqual((result.status, result.exit_code), ('process_exited', code))

    def test_unavailable_listener(self):
        process, _ = self.child()
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.assertEqual(probe(process, sock.getsockname()[1]).status, 'transport_unavailable')

    def test_invalid_port(self):
        process, _ = self.child()
        for port in (0, 65536, True, '80'):
            with self.assertRaises(ValueError): probe(process, port)

    def test_invalid_timeout(self):
        process, port = self.child()
        for timeout in (0, 6, True, float('nan')):
            with self.assertRaises(ValueError): probe(process, port, timeout=timeout)

    def test_invalid_process(self):
        with self.assertRaises(ValueError): probe(None, 80)
