"""DirectShare: share an explicitly selected file using a temporary HTTPS link."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPRedirectHandler

HOST = 'localhost.run'
HOST_KEYS = {
    'ssh-ed25519': 'pG6qrBxubYfWa1Zadu/V0NUgjEDiBds/7e2xzte/QNM',
    'ssh-rsa': 'FV8IMJ4IYjYUTnd6on7PqbRjaZf4c1EhhEBgeUdE94I',
}
URL_PATTERN = re.compile(r'https://[a-zA-Z0-9-]+\.(?:lhr\.life|lhr\.rocks|localhost\.run)\b')
CHUNK = 256 * 1024


def byte_range(value, size):
    if value is None:
        return 0, size - 1, 200
    m = re.fullmatch(r'bytes=(\d*)-(\d*)', value.strip())
    if not m or size == 0 or not any(m.groups()):
        raise ValueError('Invalid range')
    left, right = m.groups()
    if not left:
        n = int(right)
        if n <= 0:
            raise ValueError('Invalid suffix')
        return max(0, size - n), size - 1, 206
    start = int(left)
    end = min(int(right), size - 1) if right else size - 1
    if start >= size or end < start:
        raise ValueError('Unsatisfiable range')
    return start, end, 206


class Share:
    def __init__(self, path, lifetime=3600):
        self.path = Path(path).resolve(strict=True)
        if not self.path.is_file():
            raise ValueError('Select a regular file.')
        # Keep the original file identity, even if the pathname is replaced.
        self.signature = self.identity(self.path.stat())
        self.size = self.signature[-1]
        self.token = secrets.token_urlsafe(24)
        self.route = '/d/' + self.token
        self.deadline = time.monotonic() + lifetime
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.active = self.sent = self.completed = 0
        self.slots = threading.BoundedSemaphore(16)

    @staticmethod
    def identity(st):
        return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size

    def valid(self):
        return not self.stop.is_set() and time.monotonic() < self.deadline

    def snapshot(self):
        with self.lock:
            return self.active, self.sent, self.completed


class DownloadHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'DirectShare'
    sys_version = ''

    def log_message(self, *args):
        pass  # Never log access tokens.

    def setup(self):
        super().setup()
        self.connection.settimeout(20)

    def do_GET(self):
        self.serve_file(False)

    def do_HEAD(self):
        self.serve_file(True)

    def do_POST(self):
        self.send_error(405)

    do_PUT = do_DELETE = do_PATCH = do_POST

    def serve_file(self, head):
        share = self.server.share
        self.close_connection = True
        if not hmac.compare_digest(urlsplit(self.path).path.encode(), share.route.encode()) or not share.valid():
            self.send_error(404)
            return
        if not share.slots.acquire(blocking=False):
            self.send_error(503)
            return
        counted = False
        try:
            try:
                f = share.path.open('rb')
            except OSError:
                self.send_error(404)
                return
            with f:
                if Share.identity(os.fstat(f.fileno())) != share.signature:
                    self.send_error(409, 'File changed; share it again')
                    return
                etag = '"' + hashlib.sha256(repr(share.signature).encode()).hexdigest() + '"'
                rng = self.headers.get('Range')
                if self.headers.get('If-Range', etag) != etag:
                    rng = None
                try:
                    start, end, status = byte_range(rng, share.size)
                except (ValueError, OverflowError):
                    self.send_response(416)
                    self.send_header('Content-Range', f'bytes */{share.size}')
                    self.send_header('Content-Length', '0')
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    return
                length = max(0, end - start + 1)
                name = quote(share.path.name, safe='')
                self.send_response(status)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Disposition', "attachment; filename=download; filename*=UTF-8''" + name)
                self.send_header('Content-Length', str(length))
                self.send_header('Accept-Ranges', 'bytes')
                self.send_header('ETag', etag)
                self.send_header('Cache-Control', 'private, no-store')
                self.send_header('Referrer-Policy', 'no-referrer')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('X-DirectShare', share.token)
                self.send_header('Connection', 'close')
                if status == 206:
                    self.send_header('Content-Range', f'bytes {start}-{end}/{share.size}')
                self.end_headers()
                if head:
                    return
                with share.lock:
                    share.active += 1
                counted = True
                f.seek(start)
                remaining = length
                while remaining and share.valid():
                    data = f.read(min(CHUNK, remaining))
                    if not data:
                        break
                    self.wfile.write(data)
                    remaining -= len(data)
                    with share.lock:
                        share.sent += len(data)
                if remaining == 0 and status == 200 and share.valid():
                    with share.lock:
                        share.completed += 1
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            if counted:
                with share.lock:
                    share.active -= 1
            share.slots.release()


class FileServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, share):
        self.share = share
        super().__init__(('127.0.0.1', 0), DownloadHandler)


def tunnel_url(text):
    """Parse documented text output and registered JSON events."""
    clean = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
    domain = r'[A-Za-z0-9-]+\.(?:lhr\.life|lhr\.rocks|localhost\.run)'
    blocked = {'admin.localhost.run', 'www.localhost.run', 'nextfe.localhost.run', 'cd.localhost.run'}

    def endpoint(value):
        if not isinstance(value, str):
            return None
        match = re.fullmatch(r'(?:https?://)?(' + domain + r')(?::(?:80|443))?/?', value.strip())
        if match and match.group(1).lower() not in blocked:
            return 'https://' + match.group(1).lower()
        return None

    def registration_message(value):
        if not isinstance(value, str):
            return None
        # Official text example: HOST tunneled with tls termination, https://HOST
        # Require the two hostnames to match. Do not trust links in banners.
        match = re.search(r'(?<![A-Za-z0-9./-])(' + domain +
                          r')(?::80)?\s+tunneled with tls termination,\s*https://(' +
                          domain + r')(?::443)?/?(?![A-Za-z0-9./:-])', value, re.I)
        if match and match.group(1).lower() == match.group(2).lower():
            return endpoint(match.group(2))
        return None

    def addresses(value, depth=0):
        if depth > 8:
            return None
        if isinstance(value, str):
            return endpoint(value) or registration_message(value)
        if isinstance(value, dict):
            # Prefer the actual registered address and message over other fields.
            for key in ('address', 'domain', 'hostname', 'url', 'message', 'tunnel'):
                if key in value:
                    candidate = addresses(value[key], depth + 1)
                    if candidate:
                        return candidate
        return None

    for line in clean.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            candidate = registration_message(line)
            if candidate:
                return candidate
            continue
        if not isinstance(event, dict):
            continue
        if event.get('type') == 'run.localhost.tunnel.registered':
            payload = event.get('data')
        elif event.get('event') == 'tcpip-forward' and event.get('status', 'success') == 'success':
            payload = event.get('address')
        else:
            continue
        candidate = addresses(payload)
        if candidate:
            return candidate
    return None


class NativeTunnel:
    """Use Windows' existing OpenSSH, without installing anything."""
    def __init__(self, port, stopped, executable):
        self.port, self.stopped, self.executable = port, stopped, executable
        self.proc = None
        self.temp = None
        self.output = queue.Queue()

    def close(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if self.temp:
            self.temp.cleanup()

    def connect(self, progress=lambda message: None):
        import paramiko
        progress('1/4 • Verifying SSH server key…')
        # Pin a host key from the documented fingerprints before giving it
        # to OpenSSH; strict checking remains enabled for the real connection.
        with socket.create_connection((HOST, 22), timeout=10) as sock:
            t = paramiko.Transport(sock)
            try:
                t.banner_timeout = 10
                t.start_client(timeout=10)
                key = t.get_remote_server_key()
                fp = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
                if not hmac.compare_digest(HOST_KEYS.get(key.get_name(), ''), fp):
                    raise RuntimeError('Tunnel host key verification failed.')
                record = HOST + ' ' + key.get_name() + ' ' + key.get_base64() + '\n'
            finally:
                t.close()
        if self.stopped.is_set():
            raise RuntimeError('Cancelled')
        self.temp = tempfile.TemporaryDirectory(prefix='DirectShare-')
        known = Path(self.temp.name) / 'known_hosts'
        known.write_text(record, encoding='ascii')
        config = Path(self.temp.name) / 'ssh_config'
        config.write_text('', encoding='ascii')
        progress('2/4 • Opening native SSH tunnel…')
        args = [str(self.executable), '-F', str(config), '-T',
                '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile="' + known.as_posix() + '"',
                '-o', 'GlobalKnownHostsFile=none',
                '-o', 'HostKeyAlgorithms=' + ('ssh-ed25519' if key.get_name() == 'ssh-ed25519' else 'rsa-sha2-512,rsa-sha2-256'),
                '-o', 'ConnectTimeout=15', '-o', 'ExitOnForwardFailure=yes',
                '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=2',
                '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no',
                '-o', 'IdentityAgent=none', '-o', 'IdentitiesOnly=yes',
                '-o', 'IdentityFile=none', '-o', 'NumberOfPasswordPrompts=0',
                '-R', f'80:127.0.0.1:{self.port}', 'nokey@' + HOST,
                '--', '--output', 'text']
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding='utf-8', errors='replace',
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        def reader():
            try:
                for line in self.proc.stdout:
                    self.output.put(line)
            finally:
                self.output.put(None)
        threading.Thread(target=reader, daemon=True).start()
        progress('3/4 • Waiting for public URL…')
        deadline = time.monotonic() + 30
        last = ''
        while time.monotonic() < deadline and not self.stopped.is_set():
            try:
                line = self.output.get(timeout=.25)
            except queue.Empty:
                continue
            if line is None:
                break
            try:
                event = json.loads(line)
                if isinstance(event, dict):
                    data = event.get('data')
                    keys = ', '.join(str(k)[:40] for k in data) if isinstance(data, dict) else type(data).__name__
                    last = f"Event: {event.get('type', event.get('event', 'unknown'))}; data fields: {keys}"[:180]
            except (ValueError, TypeError):
                last = 'Text response received; no recognized registration line'
            result = tunnel_url(line)
            if result:
                return result
        raise RuntimeError('Native SSH did not return a URL. ' + last)

    def is_active(self):
        return self.proc is not None and self.proc.poll() is None

    def changed(self, base):
        while True:
            try:
                line = self.output.get_nowait()
            except queue.Empty:
                return False
            if line is None:
                return True
            found = tunnel_url(line)
            if found and found != base:
                return True


class ReverseTunnel:
    """SSH reverse HTTP forwarding; no external SSH executable needed."""
    def __init__(self, port, stopped):
        self.port, self.stopped = port, stopped
        self.transport = None
        self.sock = None
        self.session = None
        self.slots = threading.BoundedSemaphore(24)

    def close(self):
        if self.transport:
            self.transport.close()
        if self.sock:
            self.sock.close()

    def forward(self, channel, _origin, _server):
        if not self.slots.acquire(False):
            channel.close()
            return
        threading.Thread(target=self.bridge, args=(channel,), daemon=True).start()

    def bridge(self, channel):
        local = None
        try:
            if self.stopped.is_set():
                return
            local = socket.create_connection(('127.0.0.1', self.port), timeout=10)
            local.settimeout(30)
            channel.settimeout(30)
            def pump(src, dst):
                try:
                    while not self.stopped.is_set():
                        data = src.recv(CHUNK)
                        if not data:
                            break
                        dst.sendall(data)
                except (OSError, EOFError):
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except (OSError, EOFError):
                        pass
            incoming = threading.Thread(target=pump, args=(channel, local), daemon=True)
            incoming.start()
            pump(local, channel)
            # HTTP uses Connection: close; the response has finished here.
        except (OSError, EOFError):
            pass
        finally:
            if local:
                local.close()
            channel.close()
            self.slots.release()

    def connect(self, progress=lambda message: None):
        import paramiko  # Bundled by PyInstaller for Windows release.
        progress('1/5 • Connecting to SSH server…')
        self.sock = socket.create_connection((HOST, 22), timeout=15)
        if self.stopped.is_set():
            self.sock.close()
            raise RuntimeError('Cancelled')
        t = self.transport = paramiko.Transport(self.sock)
        t.banner_timeout = 15
        t.auth_timeout = 15
        t.channel_timeout = 15
        progress('2/5 • SSH handshake and host verification…')
        t.start_client(timeout=15)
        key = t.get_remote_server_key()
        fingerprint = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
        if not hmac.compare_digest(HOST_KEYS.get(key.get_name(), ''), fingerprint):
            raise RuntimeError('Tunnel host key changed. Check official documentation before updating.')
        progress('3/5 • Authenticating with tunnel provider…')
        t.auth_none('nokey')
        t.set_keepalive(20)
        progress('4/5 • Requesting public forwarding…')
        # Paramiko global and shell requests may wait indefinitely. The GUI's
        # independent watchdog closes the transport on a startup timeout.
        t.request_port_forward('localhost', 80, self.forward)
        progress('5/5 • Reading public URL…')
        session = self.session = t.open_session(timeout=15)
        session.exec_command('--output text')
        deadline = time.monotonic() + 30
        output = ''
        while time.monotonic() < deadline and t.is_active() and not self.stopped.is_set():
            for ready, recv in ((session.recv_ready, session.recv), (session.recv_stderr_ready, session.recv_stderr)):
                if ready():
                    output = (output + recv(4096).decode('utf-8', 'replace'))[-16000:]
            found = tunnel_url(output)
            if found:
                return found
            time.sleep(.1)
        raise RuntimeError('No recognized registered tunnel URL. Check provider compatibility.')


    def is_active(self):
        return self.transport is not None and self.transport.is_active()

    def changed(self, base):
        s = self.session
        for ready, recv in ((s.recv_ready, s.recv), (s.recv_stderr_ready, s.recv_stderr)):
            if ready():
                msg = recv(8192).decode('utf-8', 'replace')
                found = tunnel_url(msg)
                if found and found != base:
                    return True
        return False


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def public_check(url, token):
    # Do not follow unexpected redirects or accept a proxy's error page.
    opener = build_opener(NoRedirect())
    try:
        with opener.open(Request(url, method='HEAD'), timeout=8) as res:
            if res.status != 200:
                raise RuntimeError(f'HTTP {res.status}')
            if not hmac.compare_digest(res.headers.get('X-DirectShare', ''), token):
                raise RuntimeError('HTTP 200 but origin verification header missing or incorrect')
            return True
    except HTTPError as exc:
        raise RuntimeError(f'HTTP {exc.code}: {exc.reason}') from None
    except URLError as exc:
        raise RuntimeError(f'Network/TLS error: {exc.reason}') from None




def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox
    root = tk.Tk()
    root.title('DirectShare 0.1.5 • Personal file sharing')
    root.geometry('660x420')
    root.minsize(560, 390)
    root.configure(bg='#111827')
    state = {'share': None, 'server': None, 'tunnel': None, 'id': 0, 'last': 0, 'tick': time.monotonic()}
    events = queue.Queue()
    status = tk.StringVar(value='Select a file you want to share with others.')
    filename = tk.StringVar(value='No file selected')
    url = tk.StringVar()
    metrics = tk.StringVar(value='0 active • 0 MB/s • 0 full transfers')
    def label(text=None, var=None, size=12, color='#cbd5e1'):
        return tk.Label(root, text=text, textvariable=var, bg='#111827', fg=color,
                        font=('Segoe UI', size), wraplength=600, justify='left')
    label('DirectShare', size=28, color='#f8fafc').pack(anchor='w', padx=24, pady=(18, 2))
    label('Read-only • Temporary HTTPS • No cloud storage').pack(anchor='w', padx=26)
    label(var=filename, color='#f8fafc').pack(anchor='w', padx=26, pady=(22, 4))
    label(var=status, size=11).pack(anchor='w', padx=26, pady=(2, 12))
    entry = tk.Entry(root, textvariable=url, state='readonly', readonlybackground='#1f2937',
                     fg='#93c5fd', font=('Consolas', 11), relief='flat')
    entry.pack(fill='x', padx=26, ipady=10)
    bar = tk.Frame(root, bg='#111827'); bar.pack(fill='x', padx=26, pady=16)
    def button(text, command, color='#334155'):
        b = tk.Button(bar, text=text, command=command, bg=color, fg='white', activebackground=color,
                      activeforeground='white', relief='flat', font=('Segoe UI', 11), padx=14, pady=8)
        b.pack(side='left', padx=(0, 10)); return b
    def stop(message='Sharing stopped.'):
        state['id'] += 1
        share, server, tunnel = state['share'], state['server'], state['tunnel']
        state.update(share=None, server=None, tunnel=None, last=0, tick=time.monotonic())
        if share: share.stop.set()
        if tunnel: threading.Thread(target=tunnel.close, daemon=True).start()
        if server:
            def close_server():
                server.shutdown(); server.server_close()
            threading.Thread(target=close_server, daemon=True).start()
        url.set(''); status.set(message); copy.configure(state='disabled'); stop_btn.configure(state='disabled')
        choose.configure(state='normal'); metrics.set('0 active • 0 MB/s • 0 full transfers')
    def start():
        path = filedialog.askopenfilename(title='Choose the file to share')
        if not path: return
        if not messagebox.askokcancel('Share this file?', 'Anyone with the link can download this file for up to one hour. Do not share personal or confidential files. Continue?'):
            return
        stop('Connecting to public tunnel…')
        try:
            share = Share(path); server = FileServer(share)
        except (OSError, ValueError) as exc:
            status.set(str(exc)); return
        native = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'OpenSSH' / 'ssh.exe'
        tunnel = NativeTunnel(server.server_port, share.stop, native) if os.name == 'nt' and native.is_file() else ReverseTunnel(server.server_port, share.stop)
        state.update(share=share, server=server, tunnel=tunnel, startup_deadline=time.monotonic()+95)
        ident = state['id']
        filename.set(f'{share.path.name}  •  {share.size / 1_000_000:.2f} MB')
        choose.configure(state='disabled'); stop_btn.configure(state='normal')
        threading.Thread(target=server.serve_forever, daemon=True).start()
        def connect():
            try:
                public_check(f'http://127.0.0.1:{server.server_port}' + share.route, share.token)
                base = tunnel.connect(lambda message: events.put((ident, 'progress', message)))
                link = base + share.route
                events.put((ident, 'progress', 'Checking public download link…'))
                last_error = 'No response'
                for attempt in range(4):
                    if share.stop.is_set(): return
                    try:
                        if public_check(link, share.token):
                            events.put((ident, 'ready', link)); break
                    except (OSError, ValueError, RuntimeError) as exc:
                        last_error = str(exc).replace(share.token, '[redacted]')[:160]
                        events.put((ident, 'progress', f'Verifying {base} ({attempt+1}/4): {last_error}'))
                    if share.stop.wait(2): return
                else:
                    raise RuntimeError(f'{base}: {last_error}')
                while not share.stop.wait(.5):
                    if not share.valid() or not tunnel.is_active():
                        events.put((ident, 'error', 'Link expired or tunnel disconnected. Select file again.')); break
                    # Drain provider output; if its temporary hostname changes, revoke the old link.
                    if tunnel.changed(base):
                        events.put((ident, 'error', 'Provider changed the link. Share again.')); return
            except Exception as exc:
                events.put((ident, 'error', f'Connection failed: {type(exc).__name__}: {exc}'))
            finally:
                tunnel.close()
        threading.Thread(target=connect, daemon=True).start()
    choose = button('Select & share', start, '#2563eb')
    def copy_link():
        if url.get():
            root.clipboard_clear(); root.clipboard_append(url.get()); status.set('Link copied. Keep this app open.')
    copy = button('Copy link', copy_link); copy.configure(state='disabled')
    stop_btn = button('Stop', lambda: stop()); stop_btn.configure(state='disabled')
    label(var=metrics, size=12, color='#93c5fd').pack(anchor='w', padx=26, pady=5)
    label('Only the chosen file is served. Keep this window open. Free tunnel speed and availability vary. Anyone with the link can download.', size=10).pack(anchor='w', padx=26, pady=7)
    def update():
        while not events.empty():
            ident, kind, value = events.get_nowait()
            if ident != state['id']: continue
            if kind == 'ready':
                state['startup_deadline'] = None
                url.set(value); copy.configure(state='normal'); status.set('Online • Direct download link ready')
            elif kind == 'progress':
                status.set(value)
            else: stop(value)
        share = state['share']
        if share:
            if not share.valid(): stop('Link expired.')
            elif state.get('startup_deadline') and time.monotonic() >= state['startup_deadline']:
                stage = status.get()
                stop('Connection timed out: ' + stage + ' Select & share to retry.')
            else:
                active, sent, completed = share.snapshot(); now = time.monotonic()
                rate = (sent-state['last']) / max(.01, now-state['tick']) / 1_000_000
                state.update(last=sent, tick=now)
                metrics.set(f'{active} active requests • {rate:.2f} MB/s • {completed} full transfers')
        root.after(500, update)
    def exit_app():
        stop(); root.destroy()
    root.protocol('WM_DELETE_WINDOW', exit_app)
    update(); root.mainloop()


if __name__ == '__main__':
    run_gui()
