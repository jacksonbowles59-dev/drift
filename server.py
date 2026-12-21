"""Passcode-protected web proxy with separate app and content origins."""

from __future__ import annotations

import html
import ipaddress
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


if sys.version_info < (3, 10):
    raise SystemExit("Drift Proxy requires Python 3.10 or newer.")


APP_PORT = int(os.environ.get("DRIFT_APP_PORT", "8765"))
CONTENT_PORT = int(os.environ.get("DRIFT_CONTENT_PORT", "8766"))
PUBLIC_MODE = os.environ.get("DRIFT_PUBLIC_MODE", "").lower() in {"1", "true", "yes"}
HOST = os.environ.get("DRIFT_BIND_HOST", "127.0.0.1")
PUBLIC_APP_ORIGIN = os.environ.get("DRIFT_PUBLIC_APP_ORIGIN", "").rstrip("/")
PUBLIC_CONTENT_ORIGIN = os.environ.get("DRIFT_PUBLIC_CONTENT_ORIGIN", "").rstrip("/")
configured_code = os.environ.get("DRIFT_ACCESS_CODE")
if PUBLIC_MODE and not configured_code:
    raise SystemExit("Set DRIFT_ACCESS_CODE as a Codespaces secret before starting.")
if PUBLIC_MODE and configured_code and len(configured_code) < 16:
    raise SystemExit("DRIFT_ACCESS_CODE must be at least 16 characters in public mode.")
ACCESS_CODE = configured_code or secrets.token_urlsafe(9)
SESSION_COOKIE = "driftproxy_session"
SESSION_SECONDS = 8 * 60 * 60
MAX_REWRITE_BYTES = 8 * 1024 * 1024
MAX_POST_BYTES = 4 * 1024 * 1024
UPSTREAM_TIMEOUT = 45
SESSIONS: dict[str, float] = {}
SESSIONS_LOCK = threading.Lock()


def _origin_parts(origin: str) -> tuple[str, str, int | None] | None:
    try:
        parsed = urllib.parse.urlsplit(origin)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        if parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            return None
        hostname = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        return parsed.scheme.lower(), hostname, parsed.port
    except (UnicodeError, ValueError):
        return None


def validate_target(raw_url: str) -> str:
    """Accept public HTTP/S destinations only; reject local/private addresses."""
    try:
        parsed = urllib.parse.urlsplit(raw_url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("That address is not valid.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Enter a full http:// or https:// address.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Addresses with embedded credentials are not supported.")
    try:
        hostname = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ValueError("That domain name is not valid.") from exc
    if port == 0:
        raise ValueError("Port 0 is not a valid destination.")
    service_port = port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addresses = {
            item[4][0]
            for item in socket.getaddrinfo(hostname, service_port, type=socket.SOCK_STREAM)
        }
    except OSError as exc:
        raise ValueError("That domain could not be reached.") from exc
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ValueError("Private and local network destinations are blocked.")
    netloc = "[" + hostname + "]" if ":" in hostname else hostname
    if port is not None:
        netloc += ":" + str(port)
    return urllib.parse.urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def proxy_path(target: str, referrer: str | None = None) -> str:
    result = "/proxy?url=" + urllib.parse.quote(target, safe="$")
    if referrer:
        result += "&ref=" + urllib.parse.quote(referrer, safe="")
    return result


def rewrite_css(css: str, base_url: str) -> str:
    def replace_url(match: re.Match[str]) -> str:
        value = match.group(2).strip()
        if not value or value.lower().startswith(("data:", "blob:", "javascript:")) or value.startswith("#"):
            return match.group(0)
        target = urllib.parse.urljoin(base_url, value)
        return 'url("' + proxy_path(target, base_url) + '")'

    css = re.sub(r"url\(\s*(['\"]?)(.*?)\1\s*\)", replace_url, css, flags=re.I)

    def replace_import(match: re.Match[str]) -> str:
        target = urllib.parse.urljoin(base_url, match.group(3))
        return match.group(1) + 'url("' + proxy_path(target, base_url) + '")'

    return re.sub(r"(@import\s+)(['\"])(.*?)\2", replace_import, css, flags=re.I)


def rewrite_hls(playlist: str, base_url: str) -> str:
    output = []
    for line in playlist.splitlines():
        stripped = line.strip()
        if not stripped:
            output.append(line)
        elif stripped.startswith("#"):
            def replace_uri(match: re.Match[str]) -> str:
                address = urllib.parse.urljoin(base_url, match.group(3))
                return match.group(1) + match.group(2) + proxy_path(address, base_url) + match.group(4)
            output.append(re.sub(r'(?i)(URI\s*=\s*)(["\'])(.*?)(["\'])', replace_uri, line))
        else:
            output.append(proxy_path(urllib.parse.urljoin(base_url, stripped), base_url))
    return "\n".join(output) + ("\n" if playlist.endswith("\n") else "")


def rewrite_dash(manifest: str, base_url: str) -> str:
    def replace_attr(match: re.Match[str]) -> str:
        target = urllib.parse.urljoin(base_url, match.group(3))
        return match.group(1) + match.group(2) + proxy_path(target, base_url) + match.group(2)

    manifest = re.sub(
        r'((?:media|initialization|sourceURL)\s*=\s*)(["\'])(.*?)\2',
        replace_attr,
        manifest,
        flags=re.I,
    )

    def replace_base(match: re.Match[str]) -> str:
        target = urllib.parse.urljoin(base_url, match.group(2).strip())
        return match.group(1) + proxy_path(target, base_url) + match.group(3)

    return re.sub(r"(<BaseURL[^>]*>)(.*?)(</BaseURL>)", replace_base, manifest, flags=re.I | re.S)


BRIDGE_SCRIPT = r'''<script>
(() => {
  const proxyOrigin = "__PROXY_ORIGIN__";
  const originalRef = () => new URL(location.href).searchParams.get('url') || location.href;
  const route = value => {
    try {
      const raw = value instanceof Request ? value.url : String(value);
      const parsed = new URL(raw, location.href);
      if ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.origin !== location.origin) {
        return proxyOrigin + '/proxy?url=' + encodeURIComponent(parsed.href) + '&ref=' + encodeURIComponent(originalRef());
      }
    } catch (_) {}
    return value;
  };
  const fetchNative = window.fetch;
  if (fetchNative) window.fetch = function(input, init) {
    if (input instanceof Request) { const next=route(input); return fetchNative.call(this,next===input?input:new Request(next,input),init); }
    return fetchNative.call(this,route(input),init);
  };
  const openNative = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method,url,...args) { return openNative.call(this,method,route(url),...args); };
  addEventListener('load',()=>parent.postMessage({type:'driftproxy-loaded'},'*'),{once:true});
  document.addEventListener('click',event=>{const a=event.target.closest&&event.target.closest('a[data-proxy-target]');if(a)parent.postMessage({type:'driftproxy-nav',url:a.dataset.proxyTarget},'*')},true);
})();
</script>'''


URL_ATTRIBUTES = {"href", "src", "action", "poster", "data", "cite", "formaction", "background", "xlink:href"}


class HTMLRewriter(HTMLParser):
    def __init__(self, base_url: str, proxy_origin: str):
        super().__init__(convert_charrefs=False)
        self.base_url = base_url
        self.bridge = BRIDGE_SCRIPT.replace("__PROXY_ORIGIN__", html.escape(proxy_origin, quote=True))
        self.injected = False
        self.parts: list[str] = []
        self.in_style = 0

    def _start(self, tag: str, attrs: list[tuple[str, str | None]], closed: bool = False) -> None:
        if tag.lower() == "base":
            return
        values = []
        for name, value in attrs:
            lower = name.lower()
            if lower == "http-equiv" and value and value.lower() == "content-security-policy":
                continue
            if value is not None and lower in URL_ATTRIBUTES and value.strip():
                raw = value.strip()
                if raw.lower().startswith("javascript:"):
                    value = "#"
                elif not raw.lower().startswith(("data:", "blob:", "mailto:", "tel:", "#")):
                    absolute = urllib.parse.urljoin(self.base_url, raw)
                    value = proxy_path(absolute, self.base_url)
                    if tag.lower() == "a" and lower == "href":
                        values.append(' data-proxy-target="' + html.escape(absolute, quote=True) + '"')
            elif value is not None and lower == "srcset":
                items = []
                for item in value.split(","):
                    parts = item.strip().split()
                    if parts:
                        if not parts[0].lower().startswith(("data:", "blob:")):
                            parts[0] = proxy_path(urllib.parse.urljoin(self.base_url, parts[0]), self.base_url)
                        items.append(" ".join(parts))
                value = ", ".join(items)
            elif value is not None and lower == "style":
                value = rewrite_css(value, self.base_url)
            values.append(" " + name if value is None else ' ' + name + '="' + html.escape(value, quote=True) + '"')
        self.parts.append("<" + tag + "".join(values) + (" />" if closed else ">"))
        if tag.lower() == "head" and not self.injected:
            self.parts.append(self.bridge)
            self.injected = True
        if tag.lower() == "style":
            self.in_style += 1

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._start(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._start(tag, attrs, True)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "style" and self.in_style:
            self.in_style -= 1
        if tag.lower() != "base":
            self.parts.append("</" + tag + ">")

    def handle_data(self, data: str) -> None:
        self.parts.append(rewrite_css(data, self.base_url) if self.in_style else data)

    def handle_entityref(self, name: str) -> None:
        self.parts.append("&" + name + ";")

    def handle_charref(self, name: str) -> None:
        self.parts.append("&#" + name + ";")

    def handle_comment(self, data: str) -> None:
        self.parts.append("<!--" + data + "-->")

    def handle_decl(self, decl: str) -> None:
        self.parts.append("<!" + decl + ">")


def rewrite_html(data: bytes, content_type: str, target_url: str, proxy_origin: str) -> bytes:
    match = re.search(r"charset\s*=\s*['\"]?([^;\s'\"]+)", content_type, re.I)
    encoding = match.group(1) if match else "utf-8"
    try:
        source = data.decode(encoding, errors="replace")
    except LookupError:
        source = data.decode("utf-8", errors="replace")
    parser = HTMLRewriter(target_url, proxy_origin)
    parser.feed(source)
    parser.close()
    rendered = "".join(parser.parts)
    if not parser.injected:
        position = re.search(r"</body\s*>", rendered, re.I)
        rendered = rendered[:position.start()] + parser.bridge + rendered[position.start():] if position else rendered + parser.bridge
    return rendered.encode("utf-8")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


UPSTREAM = urllib.request.build_opener(NoRedirect)


def _canonical_origin(origin: str) -> tuple[str, str, int | None] | None:
    parts = _origin_parts(origin)
    return parts


class StudyHandler(BaseHTTPRequestHandler):
    server_version = "Drift Proxy/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        return

    def _is_app_server(self) -> bool:
        return self.server.server_address[1] == APP_PORT

    def _site_host(self) -> str:
        try:
            parsed = urllib.parse.urlsplit("//" + self.headers.get("Host", ""))
            host = parsed.hostname
            if not host or parsed.username or parsed.password:
                return "localhost"
            return host.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            return "localhost"

    def _content_origin(self) -> str:
        if PUBLIC_CONTENT_ORIGIN:
            return PUBLIC_CONTENT_ORIGIN
        scheme = "https" if PUBLIC_MODE else "http"
        return "%s://%s:%d" % (scheme, self._site_host(), CONTENT_PORT)

    def _is_app_origin(self, origin: str) -> bool:
        received = _canonical_origin(origin)
        if not received:
            return False
        if PUBLIC_APP_ORIGIN:
            return received == _canonical_origin(PUBLIC_APP_ORIGIN)
        scheme, host, port = received
        expected_scheme = "https" if PUBLIC_MODE else "http"
        expected_port = None if PUBLIC_MODE else APP_PORT
        return scheme == expected_scheme and host == self._site_host().lower() and port == expected_port

    def _send_cors_headers(self) -> None:
        origin = self.headers.get("Origin", "")
        if origin and self._is_app_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        elif origin:
            self.send_header("Access-Control-Allow-Origin", "*")

    def _has_access(self) -> bool:
        token = ""
        for part in self.headers.get("Cookie", "").split(";"):
            name, separator, value = part.strip().partition("=")
            if separator and name == SESSION_COOKIE:
                token = value
                break
        with SESSIONS_LOCK:
            expires = SESSIONS.get(token)
            if not expires:
                return False
            if expires <= time.time():
                SESSIONS.pop(token, None)
                return False
            return True

    def _send_text(self, status: int, text: str, head_only: bool = False) -> None:
        payload = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    def _error(self, status: int, message: str, head_only: bool = False) -> None:
        body = ("<!doctype html><meta charset=utf-8><title>Drift Proxy</title>"
                "<style>body{font:16px system-ui;background:#0b1020;color:#eef3fb;padding:3rem;max-width:42rem;margin:auto}h1{color:#8ce3d0}</style>"
                "<h1>Could not open that page</h1><p>" + html.escape(message) + "</p>").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _unlock(self) -> None:
        origin = self.headers.get("Origin", "")
        if origin and not self._is_app_origin(origin):
            self._send_text(403, "Sign-in request origin was not accepted.")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = 0
        if not 0 < size <= 2048:
            self._send_text(400, "Invalid passcode request.")
            return
        values = urllib.parse.parse_qs(self.rfile.read(size).decode("utf-8", errors="replace"))
        submitted = values.get("code", [""])[0]
        if not secrets.compare_digest(submitted.encode(), ACCESS_CODE.encode()):
            self._send_text(401, "That passcode did not match.")
            return
        token = secrets.token_urlsafe(32)
        with SESSIONS_LOCK:
            SESSIONS[token] = time.time() + SESSION_SECONDS
        self.send_response(204)
        self.send_header(
            "Set-Cookie",
            "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict%s"
            % (SESSION_COOKIE, token, SESSION_SECONDS, "; Secure" if PUBLIC_MODE else ""),
        )
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _home(self) -> None:
        unlocked = "true" if self._has_access() else "false"
        proxy_origin = self._content_origin()
        page = HOME_PAGE.replace("__PROXY_ORIGIN__", html.escape(proxy_origin, quote=True)).replace("__UNLOCKED__", unlocked)
        body = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        origin = self.headers.get("Origin", "")
        if path in {"/unlock", "/proxy"} and self._is_app_origin(origin):
            self.send_response(204)
            self._send_cors_headers()
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
            requested = self.headers.get("Access-Control-Request-Headers", "")
            safe = [part.strip() for part in requested.split(",") if re.fullmatch(r"[A-Za-z0-9-]+", part.strip())]
            if safe:
                self.send_header("Access-Control-Allow-Headers", ", ".join(safe))
            self.send_header("Access-Control-Max-Age", "600")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path in {"/", "/index.html"} and self._is_app_server():
            self._home()
        elif path == "/proxy":
            self._proxy()
        else:
            self._error(404, "Page not found.")

    def do_HEAD(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path in {"/", "/index.html"} and self._is_app_server():
            body = self._render_home().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
        elif path == "/proxy":
            self._proxy(head_only=True)
        else:
            self.send_error(404)

    def _render_home(self) -> str:
        unlocked = "true" if self._has_access() else "false"
        return HOME_PAGE.replace("__PROXY_ORIGIN__", html.escape(self._content_origin(), quote=True)).replace("__UNLOCKED__", unlocked)

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/unlock":
            self._unlock()
        elif path == "/proxy":
            self._proxy()
        else:
            self._error(404, "Page not found.")

    def _proxy(self, head_only: bool = False) -> None:
        if not self._has_access():
            self._error(401, "Enter the passcode on the Drift Proxy sign-in page first.", head_only)
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
        urls = query.get("url", [])
        if len(urls) != 1:
            self._error(400, "Enter a full web address.", head_only)
            return
        try:
            target = validate_target(urls[0])
        except ValueError as exc:
            self._error(403, str(exc), head_only)
            return
        method = "HEAD" if head_only else self.command.upper()
        if method not in {"GET", "HEAD", "POST"}:
            self._error(405, "That request method is not supported.", head_only)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(400, "Invalid request length.", head_only)
            return
        if size < 0 or size > MAX_POST_BYTES:
            self._error(413, "Request body is too large.", head_only)
            return
        data = self.rfile.read(size) if size else None
        referrer = query.get("ref", [target])[0]
        try:
            referrer = validate_target(referrer)
        except ValueError:
            referrer = target
        ref = urllib.parse.urlsplit(referrer)
        headers = {
            "User-Agent": self.headers.get("User-Agent", "Mozilla/5.0 Drift Proxy/1.0"),
            "Accept": self.headers.get("Accept", "*/*"),
            "Accept-Encoding": "identity",
            "Referer": referrer,
            "Origin": "%s://%s" % (ref.scheme, ref.netloc),
        }
        for name in ("Range", "If-Range", "If-None-Match", "If-Modified-Since", "Content-Type"):
            value = self.headers.get(name)
            if value:
                headers[name] = value
        request = urllib.request.Request(target, data=data, headers=headers, method=method)
        try:
            response = UPSTREAM.open(request, timeout=UPSTREAM_TIMEOUT)
        except urllib.error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location")
                exc.close()
                if not location:
                    self._error(502, "The destination returned an invalid redirect.", head_only)
                    return
                try:
                    redirected = validate_target(urllib.parse.urljoin(target, location))
                except ValueError as error:
                    self._error(403, "Redirect blocked: " + str(error), head_only)
                    return
                self.send_response(exc.code)
                self.send_header("Location", proxy_path(redirected, target))
                self.send_header("Content-Length", "0")
                self._send_cors_headers()
                self.end_headers()
                return
            response = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self._error(502, "The destination could not be reached.", head_only)
            return

        try:
            status = getattr(response, "status", response.getcode())
            content_type = response.headers.get("Content-Type", "application/octet-stream")
            path = urllib.parse.urlsplit(target).path.lower()
            kind = "html" if "text/html" in content_type.lower() else "css" if "text/css" in content_type.lower() else "hls" if "mpegurl" in content_type.lower() or path.endswith(".m3u8") else "dash" if "dash+xml" in content_type.lower() or path.endswith(".mpd") else ""
            if kind and not head_only:
                raw = response.read(MAX_REWRITE_BYTES + 1)
                if len(raw) > MAX_REWRITE_BYTES:
                    self._error(502, "This page or playlist is too large to rewrite.")
                    return
                if kind == "html":
                    raw = rewrite_html(raw, content_type, target, self._content_origin())
                    content_type = "text/html; charset=utf-8"
                elif kind == "css":
                    match = re.search(r"charset\s*=\s*([^;\s]+)", content_type, re.I)
                    encoding = match.group(1).strip('"\'') if match else "utf-8"
                    try:
                        css = raw.decode(encoding, errors="replace")
                    except LookupError:
                        css = raw.decode("utf-8", errors="replace")
                    raw = rewrite_css(css, target).encode("utf-8")
                    content_type = "text/css; charset=utf-8"
                elif kind == "hls":
                    raw = rewrite_hls(raw.decode("utf-8", errors="replace"), target).encode("utf-8")
                    content_type = "application/vnd.apple.mpegurl"
                else:
                    raw = rewrite_dash(raw.decode("utf-8", errors="replace"), target).encode("utf-8")
                    content_type = "application/dash+xml"
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self._send_cors_headers()
                self.end_headers()
                self.wfile.write(raw)
                return

            self.send_response(status)
            allowed = {"content-type", "content-length", "content-range", "accept-ranges", "last-modified", "etag", "cache-control", "content-disposition"}
            for name, value in response.headers.items():
                if name.lower() in allowed:
                    self.send_header(name, value)
            if not response.headers.get("Content-Length"):
                self.close_connection = True
                self.send_header("Connection", "close")
            self._send_cors_headers()
            self.end_headers()
            if not head_only:
                while True:
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            response.close()


HOME_PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0b1020"><title>Drift Proxy</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#131b2d;--line:#2b3750;--muted:#91a0b8;--text:#eef3fb;--mint:#8ce3d0}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 50% -30%,#233255 0,transparent 48%),var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif;min-height:100vh}.shell{max-width:1150px;margin:auto;padding:24px;min-height:100vh;display:flex;flex-direction:column}.top{display:flex;align-items:center;justify-content:space-between;margin-bottom:44px}.brand{font-weight:700;font-size:17px}.brand span{color:var(--mint)}.badge{border:1px solid #315648;background:#10241f;color:#b5f0dd;border-radius:99px;padding:6px 11px;font-size:11px}.intro{text-align:center;margin:0 auto 24px;max-width:720px}.eyebrow{color:var(--mint);letter-spacing:.18em;text-transform:uppercase;font-size:10px;font-weight:700}.intro h1{font-size:clamp(34px,6vw,54px);line-height:1.05;letter-spacing:-.05em;margin:12px 0}.intro p{color:var(--muted)}.gate,.browser{max-width:800px;width:100%;margin:0 auto}.gate{padding:20px;border:1px solid var(--line);border-radius:16px;background:#111a2c}.gate h2{margin:0 0 5px;font-size:17px}.gate p{color:var(--muted);font-size:12px}.entry{display:flex;gap:9px}.entry input,.search input{min-width:0;flex:1;background:#0c1323;border:1px solid #34435d;border-radius:10px;padding:11px 13px;color:var(--text);font:inherit;outline:none}.button{border:0;border-radius:10px;background:linear-gradient(135deg,#a2eedc,#a4bcff);color:#11182a;padding:10px 17px;font:inherit;font-size:13px;font-weight:700;cursor:pointer}.gate[hidden],#workspace[hidden]{display:none}.search{display:flex;gap:8px;margin:18px 0}.shortcuts{display:flex;gap:8px;justify-content:center;flex-wrap:wrap;margin-bottom:17px}.shortcut{border:1px solid var(--line);border-radius:9px;background:#121a2c;color:#c7d1e2;padding:7px 11px;font-size:12px;cursor:pointer}.browser{border:1px solid var(--line);border-radius:15px;overflow:hidden;background:#0d1424;flex:1;min-height:380px;display:flex;flex-direction:column}.browser-head{height:43px;background:#141d30;border-bottom:1px solid var(--line);padding:10px 14px;color:#9eabc1;font-size:12px}.view{flex:1;min-height:330px;position:relative;background:#fff}.view iframe,.view video{display:none;width:100%;height:100%;min-height:330px;border:0;background:white}.view video{background:#05070c}.empty{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;flex-direction:column;text-align:center;padding:24px;background:radial-gradient(ellipse,#1b2940,#0e1525 70%);color:#9eabc1}.empty h2{font-size:17px;color:#e5ebf5}.empty p{font-size:12px;max-width:400px}.foot{text-align:center;color:#71809b;font-size:10px;padding:14px}@media(max-width:600px){.shell{padding:16px}.top{margin-bottom:32px}.entry{flex-direction:column}.button{padding:12px}.browser{min-height:330px}}
</style></head><body><main class="shell"><header class="top"><div class="brand"><span>✦</span> Drift Proxy</div><div class="badge">Passcode protected</div></header>
<section class="intro"><div class="eyebrow">Learn · Explore · Practice</div><h1>Welcome to your browsing space.</h1><p>Sign in with your passcode to continue.</p></section>
<section class="gate" id="gate" aria-labelledby="signin"><h2 id="signin">Sign in</h2><p>Enter the passcode for this site.</p><form class="entry" id="login"><input id="code" type="password" autocomplete="current-password" placeholder="Passcode" required><button class="button" type="submit">Unlock</button></form><p id="login-error" role="status"></p></section>
<section id="workspace" hidden><form class="search" id="address-form"><input id="address" inputmode="url" placeholder="Enter a website address"><button class="button">Open</button></form><div class="shortcuts"><button class="shortcut" data-url="https://www.google.com/">Google</button><button class="shortcut" data-url="https://www.youtube.com/">YouTube</button><button class="shortcut" data-url="https://en.wikipedia.org/wiki/Main_Page">Reference library</button><button class="shortcut" data-url="https://developer.mozilla.org/">Web development</button><button class="shortcut" data-url="https://docs.python.org/3/">Python guide</button></div><div class="browser"><div class="browser-head" id="status">Ready for a website</div><div class="view"><div class="empty" id="empty"><h2>Your next stop is one URL away</h2><p>MP4, WebM, HLS and DASH streams use the built-in player. YouTube uses its official embedded player. Some sites may block embedding or proxy access.</p></div><video id="player" controls playsinline crossorigin="use-credentials"></video><iframe id="frame" title="Website preview" sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-presentation" allow="autoplay; encrypted-media; picture-in-picture; fullscreen" allowfullscreen></iframe></div></div></section><footer class="foot">Use only public websites you are allowed to access. Playback depends on each site and your connection.</footer></main>
<script>
const PROXY_ORIGIN='__PROXY_ORIGIN__',gate=document.getElementById('gate'),workspace=document.getElementById('workspace'),login=document.getElementById('login'),code=document.getElementById('code'),loginError=document.getElementById('login-error'),address=document.getElementById('address'),frame=document.getElementById('frame'),player=document.getElementById('player'),empty=document.getElementById('empty'),status=document.getElementById('status');
if(__UNLOCKED__){gate.hidden=true;workspace.hidden=false}
login.addEventListener('submit',async e=>{e.preventDefault();loginError.textContent='Checking passcode…';const body=new URLSearchParams({code:code.value});try{let r=await fetch('/unlock',{method:'POST',body});if(!r.ok)throw new Error('That passcode did not match.');r=await fetch(PROXY_ORIGIN+'/unlock',{method:'POST',body,credentials:'include'});if(!r.ok)throw new Error('Could not sign in to the content service.');location.reload()}catch(err){loginError.textContent=err.message;code.select()}});
function normalize(raw){raw=raw.trim();if(!raw)return null;if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)){if(!raw.includes('.')||/\s/.test(raw))return null;raw='https://'+raw}try{const u=new URL(raw);return ['http:','https:'].includes(u.protocol)?u.href:null}catch{return null}}
function youtube(url){let id='';if(url.hostname.toLowerCase()==='youtu.be')id=url.pathname.split('/').filter(Boolean)[0]||'';else if(['youtube.com','www.youtube.com','m.youtube.com','youtube-nocookie.com','www.youtube-nocookie.com'].includes(url.hostname.toLowerCase()))id=url.searchParams.get('v')||((url.pathname.match(/^\/(?:embed|shorts|live)\/([^/?#]+)/)||[])[1]||'');return /^[A-Za-z0-9_-]{11}$/.test(id)?'https://www.youtube-nocookie.com/embed/'+id+'?rel=0':null}
function proxyUrl(url){return PROXY_ORIGIN+'/proxy?url='+encodeURIComponent(url)}
function clearPlayer(){player.pause();player.removeAttribute('src');player.load();player.style.display='none'}
async function openTarget(raw){const value=normalize(raw);if(!value){status.textContent='Enter a complete website address.';return}const u=new URL(value),path=u.pathname.toLowerCase(),yt=youtube(u),kind=/\.(mp4|m4v|webm|ogv|mov)$/.test(path)?'file':path.endsWith('.m3u8')?'hls':path.endsWith('.mpd')?'dash':'';address.value=value;empty.style.display='none';clearPlayer();frame.style.display='none';const host=u.hostname.toLowerCase();if(!yt&&(host==='youtube.com'||host.endsWith('.youtube.com')||host==='youtu.be'||host.endsWith('youtube-nocookie.com'))){window.open(value,'_blank','noopener,noreferrer');status.textContent='Opened YouTube in a new tab. Use a video link for the embedded player.';return}if(host==='google.com'||host.startsWith('google.')||host.endsWith('.google.com')||host.startsWith('www.google.')){window.open(value,'_blank','noopener,noreferrer');status.textContent='Opened Google in a new tab.';return}if(yt){frame.removeAttribute('sandbox');frame.src=yt;frame.style.display='block';status.textContent=u.host+' · YouTube player';return}if(kind){status.textContent=u.host+' · video';player.style.display='block';const src=proxyUrl(value);if(kind==='file'){player.src=src;return}try{if(kind==='hls'){await loadScript('Hls','https://cdn.jsdelivr.net/npm/hls.js@1');if(window.Hls&&Hls.isSupported()){const h=new Hls({xhrSetup:x=>x.withCredentials=true});h.loadSource(src);h.attachMedia(player)}else if(player.canPlayType('application/vnd.apple.mpegurl'))player.src=src;else throw Error()}else{await loadScript('dashjs','https://cdn.dashjs.org/latest/modern/umd/dash.all.min.js');dashjs.MediaPlayer().create().initialize(player,src,false)}}catch{player.style.display='none';empty.style.display='flex';status.textContent='This stream could not be started.'}return}frame.setAttribute('sandbox','allow-scripts allow-same-origin allow-forms allow-popups allow-presentation');frame.src=proxyUrl(value);frame.style.display='block';status.textContent=u.host}
const scripts={};function loadScript(name,src){if(window[name])return Promise.resolve();if(scripts[name])return scripts[name];scripts[name]=new Promise((resolve,reject)=>{const s=document.createElement('script');s.src=src;s.async=true;s.onload=resolve;s.onerror=reject;document.head.appendChild(s)});return scripts[name]}
document.getElementById('address-form').addEventListener('submit',e=>{e.preventDefault();openTarget(address.value)});document.querySelectorAll('.shortcut').forEach(b=>b.addEventListener('click',()=>openTarget(b.dataset.url)));window.addEventListener('message',e=>{if(e.source!==frame.contentWindow||!e.data)return;if(e.data.type==='driftproxy-loaded')status.textContent=address.value?new URL(address.value).host:'Page ready';if(e.data.type==='driftproxy-nav'&&typeof e.data.url==='string'){address.value=e.data.url;openTarget(e.data.url)}});
</script></body></html>'''


def lan_ipv4_addresses() -> list[str]:
    result = set()
    try:
        entries = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    for entry in entries:
        address = entry[4][0]
        ip = ipaddress.ip_address(address)
        if ip.is_private and not ip.is_loopback and not ip.is_link_local:
            result.add(address)
    return sorted(result)


class StudyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    if APP_PORT == CONTENT_PORT:
        raise SystemExit("DRIFT_APP_PORT and DRIFT_CONTENT_PORT must be different.")
    servers = [StudyServer((HOST, APP_PORT), StudyHandler), StudyServer((HOST, CONTENT_PORT), StudyHandler)]
    lan = [] if PUBLIC_MODE or HOST in {"0.0.0.0", "::"} or os.environ.get("DRIFT_NO_LAN_BIND") == "1" else lan_ipv4_addresses()
    for address in lan:
        servers.extend((StudyServer((address, APP_PORT), StudyHandler), StudyServer((address, CONTENT_PORT), StudyHandler)))
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    if PUBLIC_APP_ORIGIN:
        print("Drift Proxy public page: " + PUBLIC_APP_ORIGIN)
        print("Set both forwarded ports to Public in the Codespaces Ports panel.")
    else:
        print("Drift Proxy is ready at http://localhost:%d" % APP_PORT)
        for address in lan:
            print("Same-network access: http://%s:%d" % (address, APP_PORT))
    if PUBLIC_MODE:
        print("Public passcode sign-in is enabled; the passcode is not printed.")
    else:
        print("Drift Proxy passcode: " + ACCESS_CODE)
    print("Proxy destinations are limited to public HTTP/HTTPS hosts.")
    if not PUBLIC_MODE:
        threading.Timer(0.8, lambda: webbrowser.open("http://localhost:%d" % APP_PORT)).start()
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Drift Proxy.")
    finally:
        for server in servers[1:]:
            server.shutdown()
        for server in servers:
            server.server_close()


if __name__ == "__main__":
    main()
