import http.client
from pathlib import Path
import tempfile
import threading
import unittest
from directshare import Share, FileServer, byte_range, tunnel_url

class FileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'sample.txt'
        self.path.write_bytes(b'0123456789')
        self.share = Share(self.path)
        self.server = FileServer(self.share)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
    def tearDown(self):
        self.share.stop.set(); self.server.shutdown(); self.server.server_close(); self.temp.cleanup()
    def request(self, method='GET', path=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            conn.request(method, path or self.share.route, headers=headers or {})
            r=conn.getresponse(); return r.status, dict(r.getheaders()), r.read()
        finally: conn.close()
    def test_full(self):
        s,h,b=self.request(); self.assertEqual((s,b),(200,b'0123456789')); self.assertIn('attachment',h['Content-Disposition'])
    def test_head(self):
        s,h,b=self.request('HEAD'); self.assertEqual((s,h['Content-Length'],b),(200,'10',b''))
    def test_partial(self):
        s,h,b=self.request(headers={'Range':'bytes=2-5'}); self.assertEqual((s,h['Content-Range'],b),(206,'bytes 2-5/10',b'2345'))
    def test_suffix(self):
        self.assertEqual(self.request(headers={'Range':'bytes=-3'})[2],b'789')
    def test_invalid(self):
        self.assertEqual(self.request(headers={'Range':'bytes=100-101'})[0],416)
    def test_no_listing(self):
        self.assertEqual(self.request(path='/')[0],404)
    def test_no_upload(self):
        self.assertEqual(self.request('POST')[0],405)
    def test_revoke(self):
        self.share.stop.set(); self.assertEqual(self.request()[0],404)
    def test_changed(self):
        self.path.write_bytes(b'changed'); self.assertEqual(self.request()[0],409)
    def test_empty_range(self):
        self.assertEqual(byte_range(None,0),(0,-1,200))
        with self.assertRaises(ValueError): byte_range('bytes=0-0',0)
    def test_if_range(self):
        self.assertEqual(self.request(headers={'Range':'bytes=1-2','If-Range':'"other"'})[0],200)
    def test_traversal(self):
        self.assertEqual(self.request(path=self.share.route+'/../../sample.txt')[0],404)

class TunnelURLTests(unittest.TestCase):
    def test_success(self):
        self.assertEqual(tunnel_url('{"event":"tcpip-forward","status":"success","address":"abc123.lhr.life"}'), 'https://abc123.lhr.life')
    def test_https(self):
        self.assertEqual(tunnel_url('{"event":"tcpip-forward","address":"https://abc123.lhr.rocks"}'), 'https://abc123.lhr.rocks')
    def test_banner_before_event(self):
        self.assertEqual(tunnel_url('Visit https://admin.localhost.run/ for help\n{"event":"tcpip-forward","address":"abc123.lhr.life"}'), 'https://abc123.lhr.life')
    def test_banner_only(self):
        self.assertIsNone(tunnel_url('Visit https://admin.localhost.run/ for help'))
    def test_unrelated_event(self):
        self.assertIsNone(tunnel_url('{"event":"authn","address":"abc123.lhr.life"}'))
    def test_failed_forward(self):
        self.assertIsNone(tunnel_url('{"event":"tcpip-forward","status":"failure","address":"abc123.lhr.life"}'))
    def test_untrusted(self):
        self.assertIsNone(tunnel_url('{"event":"tcpip-forward","address":"abc123.lhr.life.example.org"}'))
        self.assertIsNone(tunnel_url('{"event":"tcpip-forward","address":"admin.localhost.run"}'))

class CloudEventTests(unittest.TestCase):
    def test_registered(self):
        self.assertEqual(tunnel_url('{"specversion":"1.0","type":"run.localhost.tunnel.registered","data":{"domain":"abc123.lhr.life"}}'), 'https://abc123.lhr.life')
    def test_nested(self):
        self.assertEqual(tunnel_url('{"type":"run.localhost.tunnel.registered","data":{"tunnel":{"address":"abc123.lhr.rocks:80"}}}'), 'https://abc123.lhr.rocks')
    def test_source_ignored(self):
        self.assertIsNone(tunnel_url('{"type":"run.localhost.tunnel.registered","source":"https://abc.lhr.life","data":{}}'))
    def test_other_event_ignored(self):
        self.assertIsNone(tunnel_url('{"type":"run.localhost.session.created","data":{"domain":"abc.lhr.life"}}'))
    def test_lookalike_rejected(self):
        self.assertIsNone(tunnel_url('{"type":"run.localhost.tunnel.registered","data":{"domain":"abc.lhr.life.example.org"}}'))

class RegistrationMessageTests(unittest.TestCase):
    def test_documented_text(self):
        self.assertEqual(tunnel_url('937b45dd3c3a58.lhr.life tunneled with tls termination, https://937b45dd3c3a58.lhr.life'), 'https://937b45dd3c3a58.lhr.life')
    def test_json_message(self):
        self.assertEqual(tunnel_url('{"type":"run.localhost.tunnel.registered","data":{"address":"","message":"abc123.lhr.life tunneled with tls termination, https://abc123.lhr.life","port":80,"requested_address":""}}'), 'https://abc123.lhr.life')
    def test_mismatched_message(self):
        self.assertIsNone(tunnel_url('abc.lhr.life tunneled with tls termination, https://other.lhr.life'))
    def test_unrelated_banner(self):
        self.assertIsNone(tunnel_url('Visit https://abc.lhr.life for help'))
    def test_lookalike_message(self):
        self.assertIsNone(tunnel_url('abc.lhr.life tunneled with tls termination, https://abc.lhr.life.example.org'))

if __name__ == '__main__': unittest.main()
