"""Веб-приложение: список доменов -> IP-адреса.

Запуск:  python server.py [--port 8000] [--host 127.0.0.1]
         (или переменные окружения DOMAINS_IPS_HOST / DOMAINS_IPS_PORT)
Затем откройте http://127.0.0.1:8000 в браузере.

Только стандартная библиотека Python 3.8+, без зависимостей.
Резолвинг: системный резолвер (socket.getaddrinfo) или выбранный DNS-сервер
(обычный DNS или DNS-over-HTTPS, см. dnsclient.py) с откатом на системный.
"""

import argparse
import json
import os
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import dnsclient

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_DOMAINS_PER_REQUEST = 500
MAX_BODY_BYTES = 1_000_000
WORKERS = 32

_executor = ThreadPoolExecutor(max_workers=WORKERS)

# Пресеты резолверов. "doh" — DNS-over-HTTPS (не перехватывается провайдером), "udp" — обычный DNS (порт 53).
# Адреса можно поменять здесь.
RESOLVERS = {
    "local": {"label": "Локальный (системный)", "servers": None,
              "note": "DNS-настройки этого компьютера"},
    "google": {"label": "Google 8.8.8.8", "servers": [
        ("doh", "https://8.8.8.8/dns-query"), ("doh", "https://8.8.4.4/dns-query"),
        ("udp", ("8.8.8.8", 53))], "note": "DNS-over-HTTPS 8.8.8.8 / 8.8.4.4"},
    "cloudflare": {"label": "Cloudflare 1.1.1.1", "servers": [
        ("doh", "https://1.1.1.1/dns-query"), ("doh", "https://1.0.0.1/dns-query"),
        ("udp", ("1.1.1.1", 53))], "note": "DNS-over-HTTPS 1.1.1.1 / 1.0.0.1"},
    "yandex": {"label": "Яндекс 77.88.8.8", "servers": [
        ("udp", ("77.88.8.8", 53)), ("udp", ("77.88.8.1", 53))], "note": "DNS 77.88.8.8 / 77.88.8.1"},
    "uzbekistan": {"label": "Узбекистан (Uztelecom)", "servers": [
        ("udp", ("195.158.0.3", 53)), ("udp", ("195.158.0.4", 53))], "note": "DNS 195.158.0.3 / 195.158.0.4"},
    "custom": {"label": "Свой DNS-сервер", "servers": None,
               "note": "IP[:порт] или https://…/dns-query"},
}

ERRORS_RU = {
    "NXDOMAIN": "не найден (NXDOMAIN)",
    "NODATA": "нет A/AAAA записей",
    "SERVFAIL": "ошибка DNS-сервера (SERVFAIL)",
    "REFUSED": "сервер отказал (REFUSED)",
    "TIMEOUT": "DNS-сервер не отвечает",
}

_intercept_cache = {}


def network_intercepts_dns() -> bool:
    if "v" not in _intercept_cache:
        _intercept_cache["v"] = dnsclient.is_intercepted()
    return _intercept_cache["v"]


def parse_custom(text: str) -> list:
    """Свой сервер: '1.2.3.4', '1.2.3.4:5353', '[2001:db8::1]:53', 'https://host/dns-query'."""
    text = (text or "").strip()
    if text.lower().startswith("https://"):
        if not urlsplit(text).hostname:
            raise ValueError
        return [("doh", text)]
    return [("udp", dnsclient.parse_server(text))]
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize(raw: str) -> str:
    """Приводит строку к виду домена: убирает схему, путь, порт, пробелы, точку в конце."""
    s = raw.strip()
    if not s:
        return ""
    if "://" not in s:
        s = "//" + s
    try:
        host = urlsplit(s).hostname or ""
    except ValueError:
        host = ""
    return host.strip().rstrip(".").lower()


def to_ascii(domain: str) -> str:
    """Кириллические домены (пример.рф) -> punycode. Бросает ValueError при неверном имени."""
    ascii_name = domain.encode("idna").decode("ascii")
    labels = ascii_name.split(".")
    if len(ascii_name) > 253 or not all(_LABEL_RE.match(l) for l in labels):
        raise ValueError("некорректное доменное имя")
    return ascii_name


def resolve_local(ascii_name: str) -> dict:
    """Системный резолвер. -> {"ipv4", "ipv6"} или {"error"}."""
    try:
        infos = socket.getaddrinfo(ascii_name, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5), 11001):
            return {"error": ERRORS_RU["NXDOMAIN"]}
        return {"error": f"ошибка DNS: {e.strerror or e}"}
    except Exception as e:  # noqa: BLE001
        return {"error": f"ошибка: {e}"}
    out = {"ipv4": [], "ipv6": []}
    for family, *_rest, sockaddr in infos:
        key = {socket.AF_INET: "ipv4", socket.AF_INET6: "ipv6"}.get(family)
        if key and sockaddr[0] not in out[key]:
            out[key].append(sockaddr[0])
    if not out["ipv4"] and not out["ipv6"]:
        return {"error": ERRORS_RU["NODATA"]}
    return out


def is_local_zone(domain: str) -> bool:
    """Домены зоны .local — только локальный резолвер или свой сервер, введённый вручную."""
    return domain == "local" or domain.endswith(".local")


def resolve_one(raw: str, servers=None, fallback: bool = True, public: bool = False) -> dict:
    """servers=None — системный резолвер; иначе — внешний, с откатом на системный, если нет данных.

    public=True — servers это публичный пресет (Google, Cloudflare, …): домены .local через него
    не резолвятся, для них сразу используется локальный резолвер.
    """
    domain = normalize(raw)
    result = {"input": raw, "domain": domain, "ipv4": [], "ipv6": [], "error": None,
              "resolver": None, "fallback": False, "ext_error": None}
    if not domain:
        result["error"] = "пустая или некорректная строка"
        return result
    try:
        ascii_name = to_ascii(domain)
    except (UnicodeError, ValueError):
        result["error"] = "некорректное доменное имя"
        return result

    local_only = public and is_local_zone(ascii_name)
    if servers and not local_only:
        try:
            r = dnsclient.resolve(ascii_name, servers)
            result.update(ipv4=r["ipv4"], ipv6=r["ipv6"], resolver=r["server"])
            return result
        except dnsclient.DNSError as e:
            result["ext_error"] = ERRORS_RU.get(e.code, str(e))
        except Exception as e:  # noqa: BLE001
            result["ext_error"] = f"ошибка: {e}"
        if not fallback:
            result["error"] = result["ext_error"]
            return result
        result["fallback"] = True

    r = resolve_local(ascii_name)
    result["resolver"] = "локальный (.local)" if local_only else "локальный"
    if "error" in r:
        result["error"] = r["error"]
    else:
        result.update(ipv4=r["ipv4"], ipv6=r["ipv6"])
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "DomainIP/1.0"

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self):  # noqa: N802
        if self.path == "/api/resolvers":
            return self._json(200, {
                "resolvers": [{"id": k, "label": v["label"], "note": v["note"],
                               "plain_dns": bool(v["servers"]) and all(x[0] == "udp" for x in v["servers"])}
                              for k, v in RESOLVERS.items()],
                "intercepted": network_intercepts_dns(),
            })
        if self.path in ("/", "/index.html"):
            body = (STATIC_DIR / "index.html").read_bytes()
            self._send(200, body, "text/html; charset=utf-8")
        else:
            self._send(404, b"Not found", "text/plain; charset=utf-8")

    def do_POST(self):  # noqa: N802
        if self.path != "/api/resolve":
            return self._json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            return self._json(413, {"error": "слишком большой или пустой запрос"})
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            domains = payload["domains"]
            if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
                raise ValueError
        except Exception:  # noqa: BLE001
            return self._json(400, {"error": "ожидается JSON вида {\"domains\": [\"example.com\", ...]}"})
        if len(domains) > MAX_DOMAINS_PER_REQUEST:
            return self._json(413, {"error": f"не больше {MAX_DOMAINS_PER_REQUEST} доменов за запрос"})
        rid = payload.get("resolver") or "local"
        if rid not in RESOLVERS:
            return self._json(400, {"error": f"неизвестный резолвер: {rid}"})
        try:
            servers = parse_custom(payload.get("custom")) if rid == "custom" else RESOLVERS[rid]["servers"]
        except ValueError:
            return self._json(400, {"error": "адрес DNS-сервера: IP, IP:порт или https://…/dns-query"})
        fallback = bool(payload.get("fallback", True))
        public = rid not in ("local", "custom")
        results = list(_executor.map(lambda d: resolve_one(d, servers, fallback, public), domains))
        self._json(200, {"results": results})

    def log_message(self, fmt, *args):
        print(f"[{self.log_date_time_string()}] {fmt % args}")


def main() -> None:
    p = argparse.ArgumentParser(description="Домены -> IP-адреса (веб-приложение)")
    p.add_argument("--host", default=os.environ.get("DOMAINS_IPS_HOST", "127.0.0.1"),
                   help="адрес для прослушивания; 0.0.0.0 — доступ из сети (по умолчанию 127.0.0.1)")
    p.add_argument("--port", type=int, default=int(os.environ.get("DOMAINS_IPS_PORT", "8000")),
                   help="порт (по умолчанию 8000)")
    args = p.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # консоль Windows не упадёт на кириллице
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    shown = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    print(f"Откройте http://{shown}:{args.port}  (слушаю {args.host}; Ctrl+C — остановить)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        _executor.shutdown(wait=False)


if __name__ == "__main__":
    main()
