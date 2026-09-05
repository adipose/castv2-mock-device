#!/usr/bin/env python3
"""A mock Google Cast (CastV2) device, for testing Cast senders without hardware.

It advertises _googlecast._tcp.local over mDNS, terminates TLS on 8009, speaks
the length-prefixed CastMessage protobuf protocol (device auth, virtual
connections, heartbeat, receiver LAUNCH, media LOAD/PLAY/PAUSE/SEEK/STOP) and
actually fetches the contentId URL over HTTP, Range request included, so the
sender's media server is exercised rather than assumed.

Written from the CastV2 protocol notes (cast_channel.proto field numbers, the
bring-up order and the IDLE/idleReason table) rather than from any particular
sender, and every adversarial behaviour is an individually selectable switch so
one failure mode can be walked at a time.

By default it is scoped to this machine: the SRV/A records point at 127.0.0.1
and the TLS port is bound to loopback, so nothing on the LAN can reach the
mock even if it sees the announcement, and answers only go out in reply to a
query.
"""
import argparse
import base64
import io
import json
import os
import socket
import ssl
import subprocess
import struct
import sys
import threading
import time
import urllib.parse

MDNS_ADDR = '224.0.0.251'
MDNS_PORT = 5353
SERVICE = '_googlecast._tcp.local'

NS_DEVICEAUTH = 'urn:x-cast:com.google.cast.tp.deviceauth'
NS_CONNECTION = 'urn:x-cast:com.google.cast.tp.connection'
NS_HEARTBEAT = 'urn:x-cast:com.google.cast.tp.heartbeat'
NS_RECEIVER = 'urn:x-cast:com.google.cast.receiver'
NS_MEDIA = 'urn:x-cast:com.google.cast.media'

RECEIVER_ID = 'receiver-0'
APP_ID = 'CC1AD845'
TRANSPORT_ID = 'web-13'
SESSION_ID = '7E2FB0E6-6BBB-4AAA-9A16-000000000001'

# ---------------------------------------------------------------- protobuf --


def pb_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            return bytes(out)


def pb_varint_field(field, v):
    return pb_varint((field << 3) | 0) + pb_varint(v)


def pb_bytes_field(field, data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    return pb_varint((field << 3) | 2) + pb_varint(len(data)) + data


def pb_read_varint(data, pos):
    """Hand-rolled varint reader, bounds checked; returns (value, newpos)."""
    v = 0
    shift = 0
    while shift < 64:
        if pos >= len(data):
            raise ValueError('truncated varint')
        b = data[pos]
        pos += 1
        v |= (b & 0x7F) << shift
        if not (b & 0x80):
            return v, pos
        shift += 7
    raise ValueError('varint too long')


def parse_cast_message(body):
    """cast_channel.proto CastMessage, proto2: 1 protocol_version,
    2 source_id, 3 destination_id, 4 namespace, 5 payload_type,
    6 payload_utf8, 7 payload_binary."""
    msg = {'protocol_version': 0, 'source_id': '', 'destination_id': '',
           'namespace': '', 'payload_type': 0, 'payload_utf8': '',
           'payload_binary': b''}
    pos = 0
    while pos < len(body):
        tag, pos = pb_read_varint(body, pos)
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            v, pos = pb_read_varint(body, pos)
            if field == 1:
                msg['protocol_version'] = v
            elif field == 5:
                msg['payload_type'] = v
        elif wire == 2:
            n, pos = pb_read_varint(body, pos)
            if pos + n > len(body):
                raise ValueError('truncated field')
            data = body[pos:pos + n]
            pos += n
            if field == 2:
                msg['source_id'] = data.decode('utf-8', 'replace')
            elif field == 3:
                msg['destination_id'] = data.decode('utf-8', 'replace')
            elif field == 4:
                msg['namespace'] = data.decode('utf-8', 'replace')
            elif field == 6:
                msg['payload_utf8'] = data.decode('utf-8', 'replace')
            elif field == 7:
                msg['payload_binary'] = data
        else:
            raise ValueError('wire type %d' % wire)
    return msg


def build_cast_message(source, dest, ns, payload, binary=False):
    body = pb_varint_field(1, 0)
    body += pb_bytes_field(2, source)
    body += pb_bytes_field(3, dest)
    body += pb_bytes_field(4, ns)
    body += pb_varint_field(5, 1 if binary else 0)
    body += pb_bytes_field(7 if binary else 6, payload)
    return struct.pack('>I', len(body)) + body



def ensure_certificate():
    """Returns (cert_path, key_path), generating a self-signed pair on the
    first run. Cast senders do not verify the device certificate -- they
    cannot: a real device's is issued by Google and rotates -- so any
    certificate will do. Requires openssl on PATH."""
    here = os.path.dirname(os.path.abspath(__file__))
    cert = os.path.join(here, 'cert.pem')
    key = os.path.join(here, 'key.pem')
    if os.path.exists(cert) and os.path.exists(key):
        return cert, key
    cmd = ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
           '-keyout', key, '-out', cert, '-days', '3650',
           '-subj', '/CN=MockCast/O=castv2-mock-device']
    print('generating a self-signed certificate for the TLS port')
    try:
        subprocess.check_call(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError) as exc:
        print('could not generate a certificate (%s).' % exc)
        print('Install openssl, or put cert.pem and key.pem beside this script.')
        raise SystemExit(2)
    return cert, key


def der_certificate():
    """The DER bytes of our self-signed certificate, so the auth response
    carries something a verifier can actually parse. It is not chained to
    Google's CA, which is why Google's own senders reject it."""
    try:
        cert, _ = ensure_certificate()
        text = io.open(cert, encoding='ascii').read()
        body = text.split('-----BEGIN CERTIFICATE-----')[1]
        body = body.split('-----END CERTIFICATE-----')[0]
        return base64.b64decode(''.join(body.split()))
    except Exception:
        return b'mock-device-certificate'


# -------------------------------------------------------------------- mDNS --


def dns_name(name):
    out = b''
    for label in name.split('.'):
        if label:
            out += bytes([len(label)]) + label.encode('utf-8')
    return out + b'\x00'


def dns_record(name, rtype, rclass, ttl, rdata):
    return dns_name(name) + struct.pack('>HHIH', rtype, rclass, ttl, len(rdata)) + rdata


def local_ipv4_addresses():
    addrs = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except socket.gaierror:
        pass
    return sorted(addrs)


class MdnsResponder(threading.Thread):
    """Answers PTR queries for _googlecast._tcp.local. Replies go out both
    unicast to the querier and multicast on the interface the query arrived
    on: a socket bound to INADDR_ANY sends multicast through whichever adapter
    the routing table picks, which on this multi-homed machine is regularly a
    virtual switch."""

    daemon = True

    def __init__(self, mock):
        threading.Thread.__init__(self)
        self.mock = mock
        self.stop_flag = threading.Event()
        self.sock = None

    def open_socket(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('0.0.0.0', MDNS_PORT))
        joined = []
        for addr in local_ipv4_addresses() + ['127.0.0.1']:
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                socket.inet_aton(MDNS_ADDR) + socket.inet_aton(addr))
                joined.append(addr)
            except OSError:
                pass
        # TTL 1: an answer never leaves the local segment, and the records it
        # carries point at 127.0.0.1 anyway
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.settimeout(0.3)
        self.mock.log('mdns: listening on 5353, joined %s' % ', '.join(joined))
        return sock

    def build_response(self, query_id):
        m = self.mock
        instance = '%s.%s' % (m.dev_id, SERVICE)
        host = '%s.local' % m.dev_id
        txt = []
        for k, v in (('id', m.dev_id), ('cd', m.dev_id.upper()), ('rm', ''), ('ve', '05'),
                     ('md', m.model), ('ic', '/setup/icon.png'), ('fn', m.name),
                     ('ca', str(m.capabilities)), ('st', '0'), ('bs', 'FA8FCA000001'),
                     ('nf', '1'), ('rs', '')):
            entry = ('%s=%s' % (k, v)).encode('utf-8')
            txt.append(bytes([len(entry)]) + entry)
        records = b''
        records += dns_record(SERVICE, 12, 0x0001, 120, dns_name(instance))
        records += dns_record(instance, 33, 0x8001, 120,
                              struct.pack('>HHH', 0, 0, m.port) + dns_name(host))
        records += dns_record(instance, 16, 0x8001, 4500, b''.join(txt))
        records += dns_record(host, 1, 0x8001, 120, socket.inet_aton(m.advertise_ip))
        # answers = PTR, additional = SRV + TXT + A
        header = struct.pack('>HHHHHH', query_id, 0x8400, 0, 1, 0, 3)
        return header + records

    def wants_googlecast(self, packet):
        if len(packet) < 12 or (packet[2] & 0x80):
            return False, 0  # a response, not a query
        qid = struct.unpack('>H', packet[0:2])[0]
        qdcount = struct.unpack('>H', packet[4:6])[0]
        pos = 12
        for _ in range(qdcount):
            labels = []
            while pos < len(packet):
                n = packet[pos]
                if n == 0:
                    pos += 1
                    break
                if n & 0xC0:
                    pos += 2
                    break
                labels.append(packet[pos + 1:pos + 1 + n].decode('utf-8', 'replace'))
                pos += 1 + n
            if pos + 4 > len(packet):
                return False, 0
            qtype = struct.unpack('>H', packet[pos:pos + 2])[0]
            pos += 4
            if '.'.join(labels).lower() == SERVICE and qtype in (12, 255):
                return True, qid
        return False, 0

    def run(self):
        try:
            self.sock = self.open_socket()
        except OSError as exc:
            self.mock.log('mdns: cannot bind 5353 (%s); point the sender at the '
                          'IP directly instead' % exc)
            return
        next_announce = time.time() + 1 if self.mock.opts.announce else None
        while not self.stop_flag.is_set():
            packet, src = None, None
            try:
                packet, src = self.sock.recvfrom(4096)
            except socket.timeout:
                pass
            except OSError:
                break
            if packet:
                wanted, qid = False, 0
                try:
                    wanted, qid = self.wants_googlecast(packet)
                except Exception:
                    wanted = False
                if wanted:
                    self.mock.check('mdns query received', True,
                                    'PTR %s from %s:%d' % (SERVICE, src[0], src[1]))
                    self.send_response(qid, src)
            if next_announce and time.time() >= next_announce:
                self.send_response(0, None)
                next_announce = time.time() + 10
        self.sock.close()

    def send_response(self, qid, unicast_to):
        packet = self.build_response(qid)
        if unicast_to:
            try:
                self.sock.sendto(packet, unicast_to)
            except OSError:
                pass
        # per-interface multicast: the send is bound to the interface the
        # query came in on, never to whatever INADDR_ANY resolves to
        ifaces = [unicast_to[0]] if unicast_to else []
        ifaces += local_ipv4_addresses() + ['127.0.0.1']
        sent = set()
        for addr in ifaces:
            if addr in sent:
                continue
            sent.add(addr)
            try:
                self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                     socket.inet_aton(addr))
                self.sock.sendto(packet, (MDNS_ADDR, MDNS_PORT))
            except OSError:
                pass
        self.mock.log('mdns: answered with "%s" at %s:%d (ca=%d)'
                      % (self.mock.name, self.mock.advertise_ip, self.mock.port,
                         self.mock.capabilities))


# -------------------------------------------------------------- the device --


class MockCast(object):

    def __init__(self, opts):
        self.opts = opts
        self.name = opts.name
        self.model = opts.model
        self.dev_id = opts.id
        self.capabilities = opts.ca
        self.advertise_ip = opts.ip
        self.port = opts.port
        self.lock = threading.Lock()
        self.checks = []
        self.seen = set()
        self.started = time.time()
        self.commands = []          # media commands the sender issued, in order
        self.http_requests = []     # (method, path, range, status, bytes)
        self.pending_load_rid = None
        self.last_load_rid = 0
        self.reset_connection()

    def reset_connection(self):
        self.sock = None
        self.peer_id = 'sender-0'
        self.app_running = False
        self.media_session_id = 0
        self.player_state = 'IDLE'
        self.idle_reason = None
        self.current_time = 0.0
        self.clock = time.time()
        self.duration = 0.0
        self.content_id = ''
        self.content_type = ''
        self.load_time = None
        self.silent = False
        self.connected_receiver = False
        self.auth_answered = False
        self.connected_transport = False
        self.pending_load_rid = None
        self.last_load_rid = 0

    # ---------------------------------------------------------- reporting --

    def log(self, text):
        sys.stdout.write('%7.2f  %s\n' % (time.time() - self.started, text))
        sys.stdout.flush()

    def check(self, name, ok, detail=''):
        with self.lock:
            if name in self.seen:
                return
            self.seen.add(name)
            self.checks.append((name, ok, detail))
        self.log('CHECK %-44s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))

    # ------------------------------------------------------------ sending --

    def send(self, dest, ns, payload, binary=False):
        if self.silent or not self.sock:
            return
        frame = build_cast_message(RECEIVER_ID, dest, ns, payload, binary)
        try:
            with self.lock:
                self.sock.sendall(frame)
        except OSError:
            return
        if not binary:
            self.log('-> [%s] %s' % (dest, payload))

    def send_json(self, dest, ns, obj):
        self.send(dest, ns, json.dumps(obj, separators=(',', ':')))

    def request_id(self, requested):
        """The requestId a response carries. --bad-requestid answers with a
        superseded one, which a correct sender has to drop."""
        if self.opts.bad_requestid and requested:
            return requested + 1000
        return requested

    # ------------------------------------------------------- media status --

    def advance_clock(self):
        now = time.time()
        if self.player_state == 'PLAYING':
            self.current_time += now - self.clock
            if self.duration and self.current_time >= self.duration:
                self.current_time = self.duration
                self.player_state = 'IDLE'
                self.idle_reason = 'FINISHED'
        self.clock = now

    def media_status_payload(self, request_id=0):
        self.advance_clock()
        if not self.media_session_id and not self.idle_reason:
            return {'type': 'MEDIA_STATUS', 'status': [],
                    'requestId': self.request_id(request_id)}
        status = {
            'mediaSessionId': self.media_session_id,
            'playbackRate': 1,
            'playerState': self.player_state,
            'currentTime': round(self.current_time, 3),
            'supportedMediaCommands': 274447,
            'volume': {'level': 1.0, 'muted': False},
        }
        if self.idle_reason:
            status['idleReason'] = self.idle_reason
        if self.content_id:
            status['media'] = {
                'contentId': self.content_id,
                'streamType': 'BUFFERED',
                'contentType': self.content_type,
                'duration': self.duration,
            }
        return {'type': 'MEDIA_STATUS', 'status': [status],
                'requestId': self.request_id(request_id)}

    def push_media_status(self, request_id=0):
        self.send_json(self.peer_id, NS_MEDIA, self.media_status_payload(request_id))

    def receiver_status_payload(self, request_id=0):
        status = {'userEq': {}, 'volume': {'controlType': 'attenuation', 'level': 1.0,
                                           'muted': False, 'stepInterval': 0.05}}
        if self.app_running:
            status['applications'] = [{
                'appId': APP_ID,
                'appType': 'WEB',
                'displayName': 'Default Media Receiver',
                'iconUrl': '',
                'isIdleScreen': False,
                'launchedFromCloud': False,
                'namespaces': [{'name': NS_MEDIA}, {'name': NS_HEARTBEAT},
                               {'name': NS_CONNECTION}],
                'sessionId': SESSION_ID,
                'statusText': 'Default Media Receiver',
                'transportId': TRANSPORT_ID,
                'universalAppId': APP_ID,
            }]
        return {'type': 'RECEIVER_STATUS', 'requestId': self.request_id(request_id),
                'status': status}

    # ------------------------------------------------------- the HTTP pull --

    def fetch_media(self, url):
        """Actually pulls the contentId: a plain GET first and then a Range
        request, the way a receiver probes a moov-at-end MP4."""
        try:
            parts = urllib.parse.urlsplit(url)
            host, port = parts.hostname, parts.port or 80
            path = parts.path + (('?' + parts.query) if parts.query else '')
        except Exception as exc:
            self.check('media URL is parsable', False, '%s: %s' % (url, exc))
            return
        self.check('media URL is parsable', True, url)

        def one(req_range):
            headers = 'GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: MockCast/1.0\r\n' % (
                path, host, port)
            if req_range:
                headers += 'Range: %s\r\n' % req_range
            headers += 'Connection: close\r\n\r\n'
            body_len = 0
            status_line = ''
            resp_headers = ''
            try:
                sock = socket.create_connection((host, port), 5)
                sock.settimeout(5)
                sock.sendall(headers.encode('ascii'))
                buf = b''
                while b'\r\n\r\n' not in buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                head, _, rest = buf.partition(b'\r\n\r\n')
                status_line = head.split(b'\r\n')[0].decode('ascii', 'replace')
                resp_headers = head.decode('ascii', 'replace')
                body_len = len(rest)
                deadline = time.time() + 3
                while time.time() < deadline and body_len < 512 * 1024:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    body_len += len(chunk)
                sock.close()
            except OSError as exc:
                status_line = 'connection failed: %s' % exc
            self.http_requests.append(('GET', path, req_range or '-', status_line, body_len))
            self.log('http: GET %s %s -> %s (%d bytes)'
                     % (path, ('Range: ' + req_range) if req_range else '', status_line,
                        body_len))
            return status_line, resp_headers, body_len

        status, headers, length = one(None)
        self.check('media server serves the file', status.startswith('HTTP/1.1 200'), status)
        self.check('media server advertises Accept-Ranges',
                   'accept-ranges: bytes' in headers.lower(), '')
        self.check('media server returns a body', length > 0, '%d bytes' % length)

        status, headers, length = one(self.opts.range_header)
        ok = status.startswith('HTTP/1.1 206')
        detail = status
        for line in headers.split('\r\n'):
            if line.lower().startswith('content-range:'):
                detail = line.strip()
        self.check('media server honours a Range request', ok, detail)

    # -------------------------------------------------------- the protocol --

    def on_message(self, msg):
        ns = msg['namespace']
        if msg['source_id']:
            self.peer_id = msg['source_id']

        if ns == NS_DEVICEAUTH:
            self.on_deviceauth(msg)
            return

        if msg['payload_type'] != 0:
            self.check('non-auth payloads are strings', False, ns)
            return
        try:
            payload = json.loads(msg['payload_utf8'])
        except ValueError:
            self.check('payload is valid JSON', False, msg['payload_utf8'][:80])
            return
        mtype = payload.get('type', '')
        rid = payload.get('requestId', 0)
        self.log('<- [%s->%s] %s' % (msg['source_id'], msg['destination_id'],
                                     msg['payload_utf8']))

        if ns == NS_CONNECTION:
            self.on_connection(msg, mtype)
        elif ns == NS_HEARTBEAT:
            self.on_heartbeat(mtype)
        elif ns == NS_RECEIVER:
            self.on_receiver(msg, mtype, payload, rid)
        elif ns == NS_MEDIA:
            self.on_media(msg, mtype, payload, rid)

    def on_deviceauth(self, msg):
        """DeviceAuthMessage: 1 challenge, 2 response, 3 error.

        AuthResponse: 1 signature, 2 client_auth_certificate,
        3 intermediate_certificate, 4 signature_algorithm, 5 sender_nonce,
        6 hash_algorithm. A real device signs the challenge with a key whose
        certificate chains to Google's CA; we cannot, so the signature here is
        plausible rather than valid. The switches below deliberately damage the
        response, so a sender that DOES verify can have its rejection paths
        tested - the part that cannot be exercised against real hardware.
        """
        self.check('device auth challenge comes first', not self.connected_receiver,
                   '%d bytes' % len(msg['payload_binary']))
        self.check('device auth challenge is BINARY', msg['payload_type'] == 1, '')
        self.auth_answered = True

        nonce = self.challenge_nonce(msg['payload_binary'])
        if nonce:
            self.check('the challenge carries a sender nonce', True,
                       '%d bytes' % len(nonce))

        o = self.opts
        if o.auth_no_response:
            self.log('-> deviceauth: no answer at all (adversarial)')
            return
        if o.auth_error:
            body = pb_bytes_field(3, pb_varint_field(1, 1))   # AuthError.error_type
            self.log('-> deviceauth ERROR (adversarial)')
            self.send(msg['source_id'] or 'sender-0', NS_DEVICEAUTH, body, binary=True)
            return

        response = b''
        if not o.auth_no_signature:
            sig = b'\x00' * 256 if o.auth_bad_signature else b'\x30\x82' + b'\xa5' * 254
            response += pb_bytes_field(1, sig)
        if not o.auth_no_cert:
            cert = b'not-a-certificate' if o.auth_garbage_cert else der_certificate()
            response += pb_bytes_field(2, cert)
        response += pb_varint_field(4, 1)   # signature_algorithm RSASSA_PKCS1v15
        if not o.auth_no_nonce:
            echoed = nonce
            if o.auth_wrong_nonce and nonce:
                echoed = bytes((nonce[0] ^ 0xFF,)) + nonce[1:]
            if echoed:
                response += pb_bytes_field(5, echoed)
        response += pb_varint_field(6, 1)   # hash_algorithm SHA256

        body = pb_bytes_field(2, response)
        if o.auth_truncated:
            body = body[:len(body) // 2]
        damaged = [n for n, on in (
            ('no signature', o.auth_no_signature),
            ('bad signature', o.auth_bad_signature),
            ('no certificate', o.auth_no_cert),
            ('garbage certificate', o.auth_garbage_cert),
            ('no nonce echo', o.auth_no_nonce),
            ('wrong nonce echo', o.auth_wrong_nonce),
            ('truncated', o.auth_truncated),
            ('STRING payload', o.auth_string_payload)) if on]
        if damaged:
            self.log('-> deviceauth response, damaged: %s' % ', '.join(damaged))
        self.send(msg['source_id'] or 'sender-0', NS_DEVICEAUTH, body,
                  binary=not o.auth_string_payload)

    @staticmethod
    def challenge_nonce(payload):
        """AuthChallenge.sender_nonce: field 2 inside field 1 of the outer
        DeviceAuthMessage. Absent on senders that do not send one."""
        try:
            pos = 0
            while pos < len(payload):
                tag, pos = pb_read_varint(payload, pos)
                field, wire = tag >> 3, tag & 7
                if wire == 2:
                    n, pos = pb_read_varint(payload, pos)
                    data, pos = payload[pos:pos + n], pos + n
                    if field != 1:
                        continue
                    inner = 0
                    while inner < len(data):
                        t2, inner = pb_read_varint(data, inner)
                        if (t2 & 7) == 2:
                            n2, inner = pb_read_varint(data, inner)
                            v, inner = data[inner:inner + n2], inner + n2
                            if (t2 >> 3) == 2:
                                return v
                        else:
                            _, inner = pb_read_varint(data, inner)
                elif wire == 0:
                    _, pos = pb_read_varint(payload, pos)
                else:
                    break
        except Exception:
            pass
        return b''

    def on_connection(self, msg, mtype):
        if mtype == 'CONNECT':
            if msg['destination_id'] == RECEIVER_ID:
                self.connected_receiver = True
                self.check('CONNECT to receiver-0', True, '')
            else:
                self.connected_transport = True
                self.check('CONNECT to the app transportId',
                           msg['destination_id'] == TRANSPORT_ID, msg['destination_id'])
        elif mtype == 'CLOSE':
            self.check('CLOSE on teardown', True, 'to %s' % msg['destination_id'])
            self.commands.append('CLOSE-app' if msg['destination_id'] == TRANSPORT_ID
                                 else 'CLOSE-receiver')

    def on_heartbeat(self, mtype):
        if mtype == 'PING':
            self.check('sender probes with its own PING when we go quiet', True, '')
            self.send_json(self.peer_id, NS_HEARTBEAT, {'type': 'PONG'})
        elif mtype == 'PONG':
            self.check('sender answers our PING with a PONG', True, '')

    def on_receiver(self, msg, mtype, payload, rid):
        if mtype == 'GET_STATUS':
            self.check('receiver GET_STATUS', True, 'requestId=%d' % rid)
            self.send_json(self.peer_id, NS_RECEIVER, self.receiver_status_payload(rid))
        elif mtype == 'LAUNCH':
            self.check('LAUNCH of the default media receiver',
                       payload.get('appId') == APP_ID, str(payload.get('appId', '')))
            if self.opts.launch_error:
                self.send_json(self.peer_id, NS_RECEIVER,
                               {'type': 'LAUNCH_ERROR', 'requestId': self.request_id(rid),
                                'reason': 'CANCELLED'})
                return
            self.app_running = True
            self.send_json(self.peer_id, NS_RECEIVER, self.receiver_status_payload(rid))
        elif mtype == 'STOP':
            # closing the application unloads whatever it was playing, which
            # is how a sender returns the device to its idle screen when it
            # has no mediaSessionId to stop with
            self.check('the receiver app is stopped by session id',
                       payload.get('sessionId') == SESSION_ID,
                       str(payload.get('sessionId', '')))
            self.app_running = False
            self.player_state = 'IDLE'
            self.idle_reason = 'CANCELLED'
            self.media_session_id = 0
            self.content_id = ''
            # the app is gone, so the load it had not started yet never will
            self.pending_load_rid = None
            self.load_time = None
            self.commands.append('APP-STOP')
            self.send_json(self.peer_id, NS_RECEIVER, self.receiver_status_payload(rid))
        elif mtype == 'SET_VOLUME':
            self.check('sender never touches the volume unasked', False, str(payload))
            self.commands.append('SET_VOLUME')

    def on_media(self, msg, mtype, payload, rid):
        self.commands.append(mtype)
        if not self.connected_transport:
            self.check('media namespace only after the app CONNECT', False, mtype)

        if mtype == 'LOAD':
            self.on_load(payload, rid)
            return

        if mtype in ('PLAY', 'PAUSE', 'SEEK', 'STOP'):
            given = payload.get('mediaSessionId', 0)
            self.check('%s carries our mediaSessionId' % mtype,
                       given == self.media_session_id,
                       'got %s, ours %s' % (given, self.media_session_id))
            if given != self.media_session_id:
                self.send_json(self.peer_id, NS_MEDIA,
                               {'type': 'INVALID_REQUEST', 'requestId': self.request_id(rid),
                                'reason': 'INVALID_MEDIA_SESSION_ID'})
                return

        self.advance_clock()
        if mtype == 'PLAY':
            self.player_state = 'PLAYING'
            self.idle_reason = None
        elif mtype == 'PAUSE':
            self.player_state = 'PAUSED'
        elif mtype == 'SEEK':
            self.check('SEEK carries a resumeState', 'resumeState' in payload,
                       str(payload.get('resumeState', '')))
            self.current_time = max(0.0, float(payload.get('currentTime', 0.0)))
            self.log('media: seeked to %.3f' % self.current_time)
        elif mtype == 'STOP':
            self.player_state = 'IDLE'
            self.idle_reason = 'CANCELLED'
            self.media_session_id = 0
            self.content_id = ''
        self.push_media_status(rid)

    def on_load(self, payload, rid):
        # a receiver that already has media loaded interrupts it before the
        # new load, and can report the previous LOAD as superseded
        if self.media_session_id:
            if self.opts.cancel_previous_load and self.last_load_rid:
                self.send_json(self.peer_id, NS_MEDIA,
                               {'type': 'LOAD_CANCELLED',
                                'requestId': self.request_id(self.last_load_rid)})
            self.advance_clock()
            self.player_state = 'IDLE'
            self.idle_reason = 'INTERRUPTED'
            self.push_media_status(0)
            self.media_session_id = 0
        self.last_load_rid = rid

        media = payload.get('media', {})
        self.content_id = media.get('contentId', '')
        self.content_type = media.get('contentType', '')
        self.duration = float(media.get('duration', 0.0) or 0.0)
        metadata = media.get('metadata', {}) or {}
        self.check('LOAD names a contentId', bool(self.content_id), self.content_id)
        self.check('LOAD streamType is BUFFERED', media.get('streamType') == 'BUFFERED',
                   str(media.get('streamType')))
        self.check('LOAD carries a contentType', bool(self.content_type), self.content_type)
        self.check('LOAD carries a duration', self.duration > 0, '%.3f' % self.duration)
        self.check('LOAD carries metadata with a title', bool(metadata.get('title')),
                   str(metadata.get('title', '')))

        rejects = [c.strip() for c in (self.opts.reject_content or '').split(',') if c.strip()]
        if rejects and any(c in self.content_type for c in rejects):
            self.log('-> LOAD_FAILED (reject-content matched "%s")' % self.content_type)
            self.send_json(self.peer_id, NS_MEDIA,
                           {'type': 'LOAD_FAILED', 'requestId': self.request_id(rid)})
            return
        if self.opts.load_failed:
            self.send_json(self.peer_id, NS_MEDIA,
                           {'type': 'LOAD_FAILED', 'requestId': self.request_id(rid)})
            return
        if self.opts.load_cancelled:
            self.send_json(self.peer_id, NS_MEDIA,
                           {'type': 'LOAD_CANCELLED', 'requestId': self.request_id(rid)})
            return
        if self.opts.invalid_request:
            self.send_json(self.peer_id, NS_MEDIA,
                           {'type': 'INVALID_REQUEST', 'requestId': self.request_id(rid),
                            'reason': 'INVALID_PARAMS'})
            return

        if self.content_id and not self.opts.no_http:
            threading.Thread(target=self.fetch_media, args=(self.content_id,),
                             daemon=True).start()

        self.load_time = time.time()
        if self.opts.load_delay > 0:
            # the sender is left without a mediaSessionId for a while: an
            # empty status array is exactly what a receiver answers while it
            # has nothing loaded
            self.send_json(self.peer_id, NS_MEDIA,
                           {'type': 'MEDIA_STATUS', 'status': [],
                            'requestId': self.request_id(rid)})
            self.pending_load_rid = rid
            return
        self.start_playback(rid)

    def start_playback(self, rid=0):
        self.opts.media_session_id += 1
        self.media_session_id = self.opts.media_session_id
        self.player_state = 'BUFFERING'
        self.idle_reason = None
        self.current_time = 0.0
        self.clock = time.time()
        self.push_media_status(rid)
        self.player_state = 'PLAYING'
        self.clock = time.time()
        self.push_media_status(0)

    # ------------------------------------------------------------ the loop --

    def serve(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert, key = ensure_certificate()
        ctx.load_cert_chain(cert, key)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.opts.bind, self.port))
        listener.listen(4)
        listener.settimeout(0.5)
        self.log('cast: TLS listening on %s:%d' % (self.opts.bind, self.port))

        deadline = self.started + self.opts.run_secs
        while time.time() < deadline:
            try:
                raw, peer = listener.accept()
            except socket.timeout:
                self.tick_offline()
                continue
            self.check('sender opened a TLS connection', True, '%s:%d' % peer)
            try:
                conn = ctx.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                self.check('TLS handshake completes', False, str(exc))
                raw.close()
                continue
            self.check('TLS handshake completes', True,
                       '%s %s' % (conn.version(), conn.cipher()[0]))
            self.handle_connection(conn, deadline)
        listener.close()

    def tick_offline(self):
        """Media a receiver has been handed does not stop playing because the
        sender went away: only a STOP unloads it. Whatever the sender left
        behind therefore keeps running with nobody attached."""
        if (self.pending_load_rid is not None and self.load_time
                and time.time() - self.load_time >= self.opts.load_delay):
            self.pending_load_rid = None
            self.log('media: the delayed load starts with no sender attached')
            self.start_playback(0)
        self.advance_clock()

    def handle_connection(self, conn, deadline):
        self.reset_connection()
        self.sock = conn
        conn.settimeout(0.2)
        buf = b''
        last_ping = time.time()
        base = time.time()
        oversize_at = base + self.opts.oversize_after if self.opts.oversize_after else None
        silent_at = base + self.opts.silent_after if self.opts.silent_after else None
        idle_at = base + self.opts.idle_after if self.opts.idle_after else None
        close_at = base + self.opts.app_close_after if self.opts.app_close_after else None

        while time.time() < deadline:
            try:
                chunk = conn.recv(16384)
                if not chunk:
                    self.log('cast: the sender closed the connection')
                    break
                buf += chunk
            except (socket.timeout, ssl.SSLWantReadError):
                pass
            except OSError as exc:
                self.log('cast: connection lost (%s)' % exc)
                break

            while len(buf) >= 4:
                n = struct.unpack('>I', buf[0:4])[0]
                if len(buf) - 4 < n:
                    break
                body, buf = buf[4:4 + n], buf[4 + n:]
                try:
                    self.on_message(parse_cast_message(body))
                except Exception as exc:
                    self.check('the mock could parse the frame', False, str(exc))

            now = time.time()

            if silent_at and now >= silent_at and not self.silent:
                self.silent = True
                self.check('the device goes silent', True, 'no further traffic')

            if oversize_at and now >= oversize_at:
                oversize_at = None
                huge = 11 * 1024
                self.log('-> oversized frame, %d bytes declared' % huge)
                try:
                    with self.lock:
                        conn.sendall(struct.pack('>I', huge) + b'\x00' * huge)
                except OSError:
                    pass

            if idle_at and now >= idle_at:
                idle_at = None
                self.advance_clock()
                self.player_state = 'IDLE'
                self.idle_reason = self.opts.idle_reason
                self.log('-> going IDLE, idleReason=%s' % self.idle_reason)
                self.push_media_status(0)
                if self.opts.idle_reason == 'INTERRUPTED':
                    # a takeover: the usurper's session gets a new id and
                    # pushes its own statuses, which we must see refused
                    self.media_session_id = self.opts.media_session_id + 1
                    self.player_state = 'PLAYING'
                    self.idle_reason = None
                    self.current_time = 0.0
                    self.clock = now
                    self.content_id = 'http://usurper.invalid/other.mp4'
                    self.duration = 600.0
                    self.push_media_status(0)

            if close_at and now >= close_at:
                close_at = None
                self.log('-> the app closes our virtual connection')
                self.send_json(self.peer_id, NS_CONNECTION, {'type': 'CLOSE'})
                self.app_running = False
                self.media_session_id = 0

            if (self.pending_load_rid is not None and self.load_time
                    and now - self.load_time >= self.opts.load_delay):
                rid = self.pending_load_rid
                self.pending_load_rid = None
                self.log('media: the delayed first status finally arrives')
                self.start_playback(rid)

            if now - last_ping >= 5.0:
                last_ping = now
                self.send_json(self.peer_id, NS_HEARTBEAT, {'type': 'PING'})

            was_playing = self.player_state == 'PLAYING'
            self.advance_clock()
            if was_playing and self.player_state == 'IDLE' and self.idle_reason == 'FINISHED':
                self.log('media: reached the end of the media')
                self.push_media_status(0)
                self.media_session_id = 0

        try:
            conn.close()
        except OSError:
            pass
        self.sock = None

    # ------------------------------------------------------------ verdict --

    def verdict(self):
        if self.opts.expect_auth_rejected:
            # a sender that verifies must not carry on past a damaged response
            self.check('the sender refused a damaged auth response',
                       self.auth_answered and not self.connected_receiver,
                       'CONNECT seen' if self.connected_receiver
                       else 'no CONNECT followed')
        if self.opts.expect_idle_at_end:
            # nothing of ours may be left playing once the sender has gone
            self.check('the device is left idle',
                       self.player_state == 'IDLE' and not self.media_session_id,
                       'playerState=%s mediaSessionId=%d'
                       % (self.player_state, self.media_session_id))
        print('')
        print('=== mock cast device verdict ===')
        failures = 0
        for name, ok, detail in self.checks:
            print('  [%s] %-46s %s' % ('PASS' if ok else 'FAIL', name, detail))
            failures += 0 if ok else 1
        print('  media commands, in order: %s' % (self.commands or ['(none)']))
        for req in self.http_requests:
            print('  http: %s' % (req,))
        if not self.http_requests:
            print('  http: (none)')
        print('%d checks, %d failed' % (len(self.checks), failures))
        return 1 if failures else 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--name', default='Mock Cast Device')
    p.add_argument('--model', default='Chromecast Ultra')
    p.add_argument('--id', default='mockcast0000000000000000000000ff')
    p.add_argument('--ca', type=int, default=5, help='capability bitmask: 0x01 video, 0x04 audio')
    p.add_argument('--ip', default='127.0.0.1', help='address put in the A and SRV records')
    p.add_argument('--bind', default='127.0.0.1', help='address the TLS port is bound to')
    p.add_argument('--port', type=int, default=8009)
    p.add_argument('--run-secs', type=float, default=45.0)
    p.add_argument('--announce', action='store_true',
                   help='also send unsolicited announcements; off by default, since '
                        'only answering queries keeps the mock invisible to the LAN')
    p.add_argument('--no-mdns', action='store_true')
    p.add_argument('--media-session-id', type=int, default=1)
    p.add_argument('--range-header', default='bytes=1048576-1049599')
    # adversarial switches, each individually selectable
    p.add_argument('--auth-error', action='store_true',
                   help='answer the challenge with an AuthError')
    p.add_argument('--auth-no-response', action='store_true',
                   help='never answer the auth challenge at all')
    p.add_argument('--auth-no-signature', action='store_true')
    p.add_argument('--auth-bad-signature', action='store_true')
    p.add_argument('--auth-no-cert', action='store_true')
    p.add_argument('--auth-garbage-cert', action='store_true')
    p.add_argument('--auth-no-nonce', action='store_true')
    p.add_argument('--auth-wrong-nonce', action='store_true')
    p.add_argument('--auth-truncated', action='store_true')
    p.add_argument('--auth-string-payload', action='store_true',
                   help='send the response as STRING instead of BINARY')
    p.add_argument('--expect-auth-rejected', action='store_true',
                   help='fail unless the sender stops after a damaged response')
    p.add_argument('--launch-error', action='store_true')
    p.add_argument('--load-failed', action='store_true')
    p.add_argument('--reject-content', default='', dest='reject_content',
                   help='comma-separated contentType substrings answered with LOAD_FAILED, '
                        'to model a device that plays some formats but refuses others')
    p.add_argument('--load-cancelled', action='store_true')
    p.add_argument('--invalid-request', action='store_true')
    p.add_argument('--bad-requestid', action='store_true')
    p.add_argument('--cancel-previous-load', action='store_true')
    p.add_argument('--load-delay', type=float, default=0.0)
    p.add_argument('--idle-after', type=float, default=0.0, dest='idle_after')
    p.add_argument('--idle-reason', default='FINISHED',
                   choices=['INTERRUPTED', 'ERROR', 'FINISHED', 'CANCELLED'])
    p.add_argument('--oversize-after', type=float, default=0.0)
    p.add_argument('--silent-after', type=float, default=0.0)
    p.add_argument('--app-close-after', type=float, default=0.0)
    p.add_argument('--no-http', action='store_true')
    p.add_argument('--expect-idle-at-end', action='store_true',
                   help='fail unless the sender left the device with nothing loaded')
    opts = p.parse_args()

    mock = MockCast(opts)
    responder = None
    if not opts.no_mdns:
        responder = MdnsResponder(mock)
        responder.start()
    try:
        mock.serve()
    except KeyboardInterrupt:
        pass
    if responder:
        responder.stop_flag.set()
    return mock.verdict()


if __name__ == '__main__':
    sys.exit(main())
