#!/usr/bin/env python3
"""Invoke the installed T3's authenticated local preview API at image build time.

No download URLs or browser versions are chosen here. T3 owns the installer,
including its pinned archive length/SHA-256 validation and atomic cache publish.
All auth/server state lives inside one TemporaryDirectory in this RUN layer.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from t3_sandbox.browser import sha256, version


class CompatibilityError(ValueError):
    pass


def t3_files(t3):
    launcher = t3.resolve()
    # Native installs and the official npm package are both supported. Resolve
    # the npm platform package through Node, never by scraping executable bytes.
    if launcher.suffix != '.js':
        return [launcher]
    script = '''const {createRequire}=require('node:module');
const path=require('node:path'); const req=createRequire(process.argv[1]);
console.log(path.join(path.dirname(req.resolve('@t3code/t3-'+process.platform+'-'+process.arch+'/package.json')),'t3'));'''
    result = subprocess.run(['node', '-e', script, str(launcher)], capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise CompatibilityError('Installed T3 npm package lacks its supported native platform executable')
    binary = Path(result.stdout.strip()).resolve(strict=True)
    if version(binary) != version(t3):
        raise CompatibilityError('Installed T3 launcher and native executable versions differ')
    return [launcher, binary]


def materialize(t3, base, destination):
    """Replace npm's home-dependent launcher with its verified release binary."""
    launcher = t3.resolve()
    if launcher.suffix not in ('.js', '.mjs'):
        return [launcher]
    if launcher.suffix == '.js':
        binary = t3_files(t3)[-1]
        observed = version(t3)
    else:
        package = launcher.parent.parent / 'package.json'
        if launcher.name != 't3.mjs' or not package.is_file():
            raise CompatibilityError('Unsupported installed T3 npm package layout')
        release = json.loads(package.read_text()).get('version', '')
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?', release):
            raise CompatibilityError('Unsupported installed T3 npm package version')
        state = base / 'native-state'
        home = base / 'native-home'
        home.mkdir(parents=True)
        env = {key: value for key, value in os.environ.items() if not key.startswith(('T3CODE_', 'XDG_'))}
        env.update(HOME=str(home), T3CODE_HOME=str(state))
        result = subprocess.run([str(t3), '--version'], env=env, capture_output=True, text=True, timeout=900)
        if result.returncode:
            raise CompatibilityError('Installed T3 npm launcher could not provision its exact native release')
        observed = result.stdout.strip()
        directory = state / 'runtime/versions' / release
        binary = directory / 't3'
        if not binary.is_file() or not (directory / '.install-complete').is_file() or (directory / '.install-complete').read_text().strip() != release:
            raise CompatibilityError('Installed T3 npm runtime cache layout/completion marker is incompatible')
        if observed != 't3 v' + release:
            raise CompatibilityError('Installed T3 npm release and native version differ')
    if version(binary) != observed:
        raise CompatibilityError('Installed T3 native binary version mismatch')
    # The release includes client assets, native modules and resource-monitor
    # sidecars. Copy the verified release directory, never the enclosing HOME.
    shutil.copytree(binary.parent, destination.parent, dirs_exist_ok=True, symlinks=True)
    # The official launcher makes its private cache directory mode 0700. The
    # immutable image release must also be traversable by the runtime user.
    destination.parent.chmod(0o755)
    if destination.name != binary.name:
        (destination.parent / binary.name).rename(destination)
    destination.chmod(0o755)
    t3.unlink()
    t3.symlink_to(destination)
    return [launcher, destination]


def publish(cache, destination, t3, binaries):
    entries = list(cache.glob('*/*/chrome-headless-shell'))
    if len(entries) != 1:
        raise CompatibilityError('Installed T3 did not publish exactly one supported browser cache entry')
    executable = entries[0]
    platform, browser_version, _ = executable.relative_to(cache).parts
    if not re.fullmatch(r'\d+\.\d+\.\d+\.\d+', browser_version) or browser_version not in version(executable):
        raise ValueError('Installed browser version does not match its T3 cache directory')
    assets = {}
    for path in executable.parent.rglob('*'):
        if path.is_symlink():
            raise ValueError('Unexpected symlink in installed browser assets')
        if path.is_file():
            assets[str(path.relative_to(cache))] = sha256(path)
    manifest = {'schema': 1, 't3_version': version(t3),
                't3_files': {str(path.resolve()): sha256(path) for path in binaries},
                'platform': platform, 'browser_version': browser_version,
                'executable': str(executable.relative_to(cache)), 'assets': assets}
    destination.mkdir(parents=True, exist_ok=False)
    shutil.copytree(executable.parent, destination / platform / browser_version)
    # Archive extraction under the build server's private umask can leave
    # resources mode 0600. Assets are immutable and shared by the runtime user.
    for asset in destination.rglob('*'):
        asset.chmod(0o755 if asset.is_dir() or asset.stat().st_mode & 0o111 else 0o644)
    (destination / 'executable').symlink_to(manifest['executable'])
    (destination / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')
    print(f"Provisioned {manifest['t3_version']} browser {platform}/{browser_version} ({len(assets)} verified files)")


def request(port, token, path, *, timeout=60):
    headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}
    req = urllib.request.Request(f'http://127.0.0.1:{port}{path}', headers=headers)
    # Explicitly bypass inherited build proxies for the disposable local server.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as error:
        # /ws advertises its protocol in an HTTP 426 response to a plain GET.
        if error.code != 426:
            raise
        response = error
    with response:
        return json.load(response)


def preview_socket(port, token, protocol):
    if type(protocol) is not int:
        raise CompatibilityError('Installed T3 does not advertise an integer orchestration protocol')
    connection = socket.create_connection(('127.0.0.1', port), timeout=30)
    key = base64.b64encode(os.urandom(16)).decode()
    connection.sendall((f'GET /ws?orchestrationProtocol={protocol} HTTP/1.1\r\n'
        f'Host: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
        f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n'
        f'Authorization: Bearer {token}\r\n\r\n').encode())
    header = bytearray()
    while not header.endswith(b'\r\n\r\n') and len(header) < 16384:
        chunk = connection.recv(1)
        if not chunk:
            break
        header.extend(chunk)
    accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
    if not header.startswith(b'HTTP/1.1 101 ') or accept not in header:
        connection.close()
        raise CompatibilityError('Installed T3 rejected the authenticated local preview WebSocket')
    payload = json.dumps({'_tag': 'Request', 'id': '1', 'tag': 'preview.open',
        'payload': {'threadId': str(uuid.uuid4()), 'runtime': 'server'},
        'headers': []}).encode()
    mask = os.urandom(4)
    connection.sendall(b'\x81\xfe' + struct.pack('!H', len(payload)) + mask +
        bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload)))
    connection.settimeout(1)
    return connection


def trigger_preview(port, token, *, process=None):
    # T3 binds its port before the API is serving, returning 503 meanwhile.
    deadline = time.monotonic() + 60
    while True:
        if process is not None and (status := process.poll()) is not None:
            raise CompatibilityError(f'Installed T3 local build server exited with status {status} before readiness')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CompatibilityError('Installed T3 local build server did not become ready within 60 seconds')
        delay = .2
        try:
            protocol = request(port, token, '/ws', timeout=min(5, remaining)).get('orchestrationProtocolVersion')
            break
        except urllib.error.HTTPError as error:
            if error.code != 503:
                raise
            retry_after = error.headers.get('Retry-After', '1')
            delay = min(5, int(retry_after)) if retry_after.isdecimal() else 1
            error.close()
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(min(delay, max(0, deadline - time.monotonic())))
    return preview_socket(port, token, protocol)


def auth_diagnostic(output):
    """Keep error context, removing credential fields and token-like output."""
    output = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', output)
    output = ''.join(char for char in output if char.isprintable() or char in '\n\t')
    output = re.sub(r'(?im)(\b(?:authorization|(?:set-)?cookie)\s*:\s*).*$',
                    r'\1[redacted]', output)
    output = re.sub(r'(?i)\bBearer\s+[^\s,;"\']+', 'Bearer [redacted]', output)
    output = re.sub(
        r'''(?ix)(["']?\b[\w-]*(?:token|secret|password|cookie|authorization)["']?\s*[:=]\s*)
            (?:"[^"\n]*"|'[^'\n]*'|[^\s,;]+)''',
        r'\1[redacted]', output)
    output = re.sub(r'(?i)(https?://)[^\s/@]+:[^\s/@]+@', r'\1[redacted]@', output)
    output = re.sub(r'(?m)^\s*[A-Za-z0-9._~+/-]+={0,2}\s*$', '[redacted token-like line]', output)
    output = re.sub(r'[A-Za-z0-9_~+/=-]{32,}', '[redacted opaque value]', output)
    if len(output) > 4000:
        output = output[:4000] + '\n[truncated]'
    return output.strip() or '(empty)'


def issue_session(t3, state, env, subject):
    result = subprocess.run([str(t3), 'auth', 'session', 'issue', '--base-dir', str(state),
        '--subject', subject, '--ttl', '20m', '--token-only'], env=env, capture_output=True,
        text=True, timeout=30)
    if result.returncode:
        raise CompatibilityError(f'T3 auth session issue failed with exit status {result.returncode}\n'
                                 f'stdout: {auth_diagnostic(result.stdout)}\n'
                                 f'stderr: {auth_diagnostic(result.stderr)}')
    token = result.stdout.strip()
    if not token:
        raise CompatibilityError('T3 auth session issue succeeded but returned an empty token')
    return token


def provision(t3, destination):
    with tempfile.TemporaryDirectory(prefix='t3-browser-build-') as temporary:
        base = Path(temporary)
        binaries = materialize(t3, base, Path('/opt/t3-runtime/t3'))
        env = {key: value for key, value in os.environ.items() if not key.startswith(('T3CODE_', 'XDG_'))}
        env.update(HOME=str(base / 'home'), XDG_CONFIG_HOME=str(base / 'config'),
                   XDG_CACHE_HOME=str(base / 'cache'), XDG_DATA_HOME=str(base / 'data'))
        Path(env['HOME']).mkdir()
        state = base / 't3'
        # This initializes/migrates the disposable database before serve owns it.
        token = issue_session(t3, state, env, 'browser-build-client')
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        process = subprocess.Popen([str(t3), 'serve', '--base-dir', str(state), '--host',
            '127.0.0.1', '--port', str(port), '--no-browser'], env=env, cwd=base,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        connection = None
        try:
            connection = trigger_preview(port, token, process=process)
            cache = state / 'tools/chrome-headless-shell'
            deadline = time.monotonic() + 900
            while not list(cache.glob('*/*/chrome-headless-shell')):
                if time.monotonic() >= deadline or process.poll() is not None:
                    raise CompatibilityError('Installed T3 preview API did not publish a verified browser within 15 minutes')
                if connection:
                    try:
                        data = connection.recv(65536)
                        if not data:
                            raise CompatibilityError('Installed T3 closed preview RPC before browser installation')
                        if b'"_tag":"Failure"' in data or b'"_tag":"Defect"' in data:
                            raise CompatibilityError('Installed T3 rejected the public preview.open RPC')
                    except socket.timeout:
                        pass
                else:
                    time.sleep(1)
            # T3 atomically renames the extracted release only after verifying it.
            # Browser launch may fail under build sandbox policies; --version and
            # asset integrity remain mandatory, and no sandbox flag is disabled.
            publish(cache, destination, t3, binaries)
        finally:
            if connection:
                connection.close()
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--t3', type=Path, required=True)
    parser.add_argument('--destination', type=Path, required=True)
    args = parser.parse_args()
    try:
        provision(args.t3, args.destination)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        # Auth failure output is sanitized; never include raw logs or credentials.
        print(f'T3 browser provisioning failed: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
