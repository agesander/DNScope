"""Минимальный DNS-клиент на стандартной библиотеке: запросы A/AAAA к заданному серверу.

Обычный DNS: UDP с повтором и переходом на TCP, если ответ обрезан (флаг TC).
DNS-over-HTTPS (RFC 8484): не перехватывается провайдером/роутером, в отличие от порта 53.
"""

import http.client
import ipaddress
import random
import socket
import ssl
import struct
import threading
from urllib.parse import urlsplit

TYPE_A, TYPE_AAAA, TYPE_CNAME = 1, 28, 5
RCODES = {
    1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
}


class DNSError(Exception):
    """Ошибка запроса. code: NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, NETWORK, BADRESPONSE …"""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def parse_server(text: str) -> tuple:
    """'8.8.8.8', '8.8.8.8:53', '2001:4860:4860::8888', '[2001:db8::1]:5353' -> (ip, port)."""
    s = text.strip()
    port = 53
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        if rest.startswith(":"):
            port = int(rest[1:])
    elif s.count(":") == 1:
        host, p = s.split(":")
        port = int(p)
    else:
        host = s
    ip = ipaddress.ip_address(host)          # ValueError, если не IP
    if not 0 < port < 65536:
        raise ValueError("некорректный порт")
    return str(ip), port


def _build_query(name: str, qtype: int) -> tuple:
    qid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)   # RD=1
    qname = b"".join(bytes([len(l)]) + l.encode("ascii") for l in name.split(".") if l) + b"\0"
    return qid, header + qname + struct.pack(">HH", qtype, 1)


def _skip_name(buf: bytes, off: int) -> int:
    while True:
        if off >= len(buf):
            raise DNSError("BADRESPONSE", "обрезанный ответ")
        ln = buf[off]
        if ln == 0:
            return off + 1
        if ln & 0xC0 == 0xC0:
            return off + 2
        off += ln + 1


def _parse(buf: bytes, qid: int, qtype: int) -> tuple:
    """-> (список IP, флаг truncated)."""
    if len(buf) < 12:
        raise DNSError("BADRESPONSE", "короткий ответ")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", buf[:12])
    if rid != qid:
        raise DNSError("BADRESPONSE", "чужой ID ответа")
    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F
    if rcode:
        raise DNSError(RCODES.get(rcode, f"RCODE{rcode}"))
    off = 12
    for _ in range(qd):
        off = _skip_name(buf, off) + 4
    ips = []
    for _ in range(an):
        off = _skip_name(buf, off)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        rdata = buf[off:off + rdlen]
        off += rdlen
        if rtype == qtype == TYPE_A and rdlen == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == qtype == TYPE_AAAA and rdlen == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return ips, truncated


def _udp(server: tuple, packet: bytes, timeout: float) -> bytes:
    fam = socket.AF_INET6 if ":" in server[0] else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, server)
        data, _ = s.recvfrom(65535)
        return data


def _tcp(server: tuple, packet: bytes, timeout: float) -> bytes:
    fam = socket.AF_INET6 if ":" in server[0] else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(server)
        s.sendall(struct.pack(">H", len(packet)) + packet)
        hdr = _recv_exact(s, 2)
        return _recv_exact(s, struct.unpack(">H", hdr)[0])


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise DNSError("NETWORK", "соединение закрыто")
        buf += chunk
    return buf


def query(name: str, qtype: int, server: tuple, timeout: float = 2.0, tries: int = 2) -> list:
    """Один запрос к одному серверу по UDP/TCP. Возвращает список IP (может быть пустым)."""
    last = DNSError("TIMEOUT", "нет ответа")
    for _ in range(tries):
        qid, packet = _build_query(name, qtype)
        try:
            ips, truncated = _parse(_udp(server, packet, timeout), qid, qtype)
            if truncated:
                ips, _ = _parse(_tcp(server, packet, timeout), qid, qtype)
            return ips
        except socket.timeout:
            last = DNSError("TIMEOUT", "нет ответа")
        except OSError as e:
            last = DNSError("NETWORK", f"сеть: {e.strerror or e}")
        except DNSError as e:
            if e.code != "BADRESPONSE":
                raise
            last = e
    raise last


# ---------- DNS-over-HTTPS (RFC 8484) ----------
_tls = threading.local()
_ssl_ctx = ssl.create_default_context()


def _doh_conn(host: str, port: int, timeout: float, fresh: bool = False) -> http.client.HTTPSConnection:
    pool = getattr(_tls, "pool", None)
    if pool is None:
        pool = _tls.pool = {}
    key = (host, port)
    if fresh or key not in pool:
        if key in pool:
            pool[key].close()
        pool[key] = http.client.HTTPSConnection(host, port, timeout=timeout, context=_ssl_ctx)
    return pool[key]


def query_doh(name: str, qtype: int, url: str, timeout: float = 3.0) -> list:
    """Запрос через DoH (POST application/dns-message), keep-alive соединение на поток."""
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise DNSError("NETWORK", "DoH-адрес должен начинаться с https://")
    _qid, packet = _build_query(name, qtype)
    packet = b"\0\0" + packet[2:]                 # RFC 8484: ID = 0
    path = (u.path or "/dns-query") + (f"?{u.query}" if u.query else "")
    last = None
    for attempt in range(2):                     # повтор — если keep-alive соединение «протухло»
        conn = _doh_conn(u.hostname, u.port or 443, timeout, fresh=attempt > 0)
        try:
            conn.request("POST", path, body=packet, headers={
                "Content-Type": "application/dns-message", "Accept": "application/dns-message"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise DNSError("NETWORK", f"DoH HTTP {resp.status}")
            return _parse(body, 0, qtype)[0]
        except socket.timeout:
            last = DNSError("TIMEOUT", "нет ответа")
        except (OSError, http.client.HTTPException) as e:
            last = DNSError("NETWORK", f"DoH: {getattr(e, 'strerror', None) or e or type(e).__name__}")
    raise last


# ---------- верхний уровень ----------
def server_label(server) -> str:
    kind, addr = server[0], server[1]
    if kind == "doh":
        return f"DoH {urlsplit(addr).hostname}"
    host, port = addr
    host = f"[{host}]" if ":" in host else host
    return host if port == 53 else f"{host}:{port}"


def _ask(name: str, qtype: int, server, timeout: float) -> list:
    if server[0] == "doh":
        return query_doh(name, qtype, server[1], timeout + 1)
    return query(name, qtype, server[1], timeout, tries=1)


def resolve(name: str, servers: list, timeout: float = 2.0) -> dict:
    """A + AAAA через список серверов: ("udp", (ip, port)) или ("doh", url).

    Следующий сервер спрашивается, только если предыдущий не ответил (таймаут/сеть/SERVFAIL).
    -> {"ipv4": [...], "ipv6": [...], "server": "метка"}; при ошибке — DNSError.
    """
    last = None
    for server in servers:
        out = {"ipv4": [], "ipv6": [], "server": server_label(server)}
        errors = []
        for qtype, key in ((TYPE_A, "ipv4"), (TYPE_AAAA, "ipv6")):
            try:
                out[key] = list(dict.fromkeys(_ask(name, qtype, server, timeout)))
            except DNSError as e:
                errors.append(e)
                if e.code in ("TIMEOUT", "NETWORK") and key == "ipv4":
                    break                        # сервер не отвечает — AAAA не ждём
        if out["ipv4"] or out["ipv6"]:
            return out
        # NXDOMAIN / пустой ответ — окончательный ответ сервера, дальше не спрашиваем
        if any(e.code == "NXDOMAIN" for e in errors):
            raise DNSError("NXDOMAIN")
        if not errors:
            raise DNSError("NODATA", "нет A/AAAA записей")
        last = errors[0]
        # один тип ответил пустым, второй — не сетевой ошибкой: сервер жив, записей нет
        if len(errors) == 1 and last.code not in ("TIMEOUT", "NETWORK", "SERVFAIL"):
            raise DNSError("NODATA", "нет A/AAAA записей")
    raise last or DNSError("NETWORK", "нет серверов")


def is_intercepted(timeout: float = 1.5) -> bool:
    """True, если сеть перехватывает DNS: отвечает адрес 192.0.2.1 (TEST-NET), где сервера быть не может."""
    try:
        query("example.com", TYPE_A, ("192.0.2.1", 53), timeout, tries=1)
        return True
    except DNSError as e:
        return e.code not in ("TIMEOUT", "NETWORK")
