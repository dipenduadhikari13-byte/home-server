#!/usr/bin/env python3


import http.server
import socketserver
import os
import sys
import json
import re
import time
import uuid
import socket
import shutil
import urllib.parse
import mimetypes
import ipaddress
import subprocess
import pathlib
from datetime import datetime, timezone

# --------------------------------------------------------------------------
# Paths / constants
# --------------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SHARE_DIR = os.path.join(BASE_DIR, "shared")
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
SECURITY_PATH = os.path.join(BASE_DIR, "security.json")
MESSAGES_PATH = os.path.join(BASE_DIR, "messages.json")
INDEX_PATH = os.path.join(BASE_DIR, "index.html")

CHUNK_SIZE = 256 * 1024  # 256KB read/write chunks for streaming large files
MAX_JSON_BYTES = 256 * 1024
DEFAULT_CONFIG = {"title": "Dock"}


DEFAULT_SECURITY = {
    "allowed_networks": [],       # e.g. ["192.168.1.0/24"]
    "blocked_ips": [],            # e.g. ["192.168.1.23"]
    "max_upload_bytes": 20 * 1024 * 1024 * 1024,  # 20 GiB per HTTP request
}



SAFE_INLINE_MIME_PREFIXES = ("audio/", "video/")
SAFE_INLINE_MIME_TYPES = {
    "image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp"
}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def human_size(n):
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def get_config():
    cfg = load_json(CONFIG_PATH, dict(DEFAULT_CONFIG))
    if "title" not in cfg:
        cfg["title"] = DEFAULT_CONFIG["title"]
    return cfg


def get_security():
    sec = load_json(SECURITY_PATH, dict(DEFAULT_SECURITY))
    if not isinstance(sec, dict):
        sec = dict(DEFAULT_SECURITY)
    merged = dict(DEFAULT_SECURITY)
    merged.update(sec)

    try:
        merged["max_upload_bytes"] = int(merged["max_upload_bytes"])
    except (TypeError, ValueError):
        merged["max_upload_bytes"] = DEFAULT_SECURITY["max_upload_bytes"]

    if not isinstance(merged["allowed_networks"], list):
        merged["allowed_networks"] = []
    if not isinstance(merged["blocked_ips"], list):
        merged["blocked_ips"] = []

    return merged


def get_client_ip(handler):
    return handler.client_address[0]


def client_is_allowed(ip_text):
    
    sec = get_security()
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False

    blocked = set()
    for item in sec["blocked_ips"]:
        try:
            blocked.add(ipaddress.ip_address(str(item)))
        except ValueError:
            continue

    if ip in blocked:
        return False

    networks = []
    for item in sec["allowed_networks"]:
        try:
            networks.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:

            continue

    return not networks or any(ip in net for net in networks)


def path_is_inside(base, candidate):
    base_real = os.path.realpath(base)
    candidate_real = os.path.realpath(candidate)
    try:
        return os.path.commonpath([base_real, candidate_real]) == base_real
    except ValueError:
        return False


def get_lan_ips():
    
    ips = []
    try:
        result = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "up", "scope", "global"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        for line in result.stdout.splitlines():
            parts = line.split()
            if "inet" in parts:
                idx = parts.index("inet")
                addr = parts[idx + 1].split("/", 1)[0]
                if addr not in ips:
                    ips.append(addr)
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        pass

    if ips:
        return ips

    
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return [s.getsockname()[0]]
        finally:
            s.close()
    except OSError:
        return ["127.0.0.1"]


def get_lan_ip():
    
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def safe_filename(name):
    
    name = os.path.basename(name.replace("\\", "/"))
    name = name.lstrip(".")
    name = re.sub(r"[\r\n\t]", "", name).strip()
    return name or "file"


def unique_path(directory, filename):
    
    base, ext = os.path.splitext(filename)
    candidate = filename
    i = 1
    while os.path.exists(os.path.join(directory, candidate)):
        candidate = f"{base} ({i}){ext}"
        i += 1
    return candidate


def list_shared_files():
    items = []
    if not os.path.isdir(SHARE_DIR):
        return items

    for name in os.listdir(SHARE_DIR):
        if name.startswith("."):
            continue
        full = os.path.join(SHARE_DIR, name)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        if not path_is_inside(SHARE_DIR, full):
            continue
        try:
            stat = os.stat(full)
        except OSError:
            continue
        items.append(
            {
                "name": name,
                "size": stat.st_size,
                "size_human": human_size(stat.st_size),
                "modified": datetime.fromtimestamp(
                    stat.st_mtime, tz=timezone.utc
                ).isoformat(),
                "kind": file_kind(name),
            }
        )
    items.sort(key=lambda x: x["modified"], reverse=True)
    return items

def file_kind(name):
    ext = os.path.splitext(name)[1].lower().lstrip(".")
    video = {"mp4", "mkv", "mov", "avi", "webm", "m4v"}
    audio = {"mp3", "flac", "wav", "aac", "ogg", "m4a"}
    image = {"png", "jpg", "jpeg", "gif", "webp", "svg", "bmp"}
    doc = {"doc", "docx", "txt", "rtf", "odt", "md"}
    sheet = {"xls", "xlsx", "csv"}
    slide = {"ppt", "pptx"}
    archive = {"zip", "rar", "7z", "tar", "gz", "tgz"}
    if ext == "pdf":
        return "pdf"
    if ext in video:
        return "video"
    if ext in audio:
        return "audio"
    if ext in image:
        return "image"
    if ext in doc:
        return "doc"
    if ext in sheet:
        return "sheet"
    if ext in slide:
        return "slide"
    if ext in archive:
        return "archive"
    return "file"





class MultipartError(Exception):
    pass


def parse_content_disposition(header_value):
    parts = {}
    for piece in header_value.split(";"):
        piece = piece.strip()
        if "=" in piece:
            k, v = piece.split("=", 1)
            parts[k.strip().lower()] = v.strip().strip('"')
        elif piece:
            parts[piece.lower()] = True
    return parts


def stream_multipart(rfile, content_length, boundary, upload_dir, on_progress=None):
    

    boundary_bytes = b"--" + boundary.encode("utf-8", "replace")
    tail_keep = len(boundary_bytes) + 8

    remaining = content_length
    buf = b""
    state = "PREAMBLE"
    file_handle = None
    saved = []
    fields = {}
    current_field_name = None
    current_field_data = b""
    current_target_name = None
    written_total = 0

    def read_more():
        nonlocal remaining, buf
        if remaining <= 0:
            return False
        to_read = min(CHUNK_SIZE, remaining)
        data = rfile.read(to_read)
        if not data:
            remaining = 0
            return False
        remaining -= len(data)
        buf += data
        return True

    while True:
        progressed = True
        while progressed:
            progressed = False

            if state in ("PREAMBLE", "BOUNDARY"):
                idx = buf.find(boundary_bytes)
                if idx == -1:
                    if len(buf) > tail_keep:
                        buf = buf[-tail_keep:]
                    break
                buf = buf[idx + len(boundary_bytes) :]
                if buf[:2] == b"--":
                    state = "DONE"
                    progressed = True
                    break
                if len(buf) < 2:
                    break
                if buf[:2] != b"\r\n":
                    break
                buf = buf[2:]
                state = "HEADERS"
                progressed = True
                continue

            if state == "HEADERS":
                idx = buf.find(b"\r\n\r\n")
                if idx == -1:
                    break
                header_block = buf[:idx].decode("utf-8", "replace")
                buf = buf[idx + 4 :]
                headers = {}
                for line in header_block.split("\r\n"):
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                disp = parse_content_disposition(
                    headers.get("content-disposition", "")
                )
                filename = disp.get("filename")
                current_field_name = disp.get("name")
                if filename:
                    filename = safe_filename(urllib.parse.unquote(filename))
                    
                    target_name = unique_path(upload_dir, filename)
                    target_path = os.path.join(upload_dir, target_name)

                    
                    fd = os.open(
                        target_path,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                    file_handle = os.fdopen(fd, "wb")
                    current_target_name = target_name
                else:
                    file_handle = None
                    current_field_data = b""
                state = "BODY"
                progressed = True
                continue

            if state == "BODY":
                marker = b"\r\n" + boundary_bytes
                idx = buf.find(marker)
                if idx == -1:
                    if len(buf) > tail_keep:
                        chunk = buf[:-tail_keep]
                        if file_handle:
                            file_handle.write(chunk)
                            written_total += len(chunk)
                            if on_progress:
                                on_progress(written_total)
                        else:
                            current_field_data += chunk
                        buf = buf[-tail_keep:]
                    break
                else:
                    chunk = buf[:idx]
                    if file_handle:
                        file_handle.write(chunk)
                        written_total += len(chunk)
                        if on_progress:
                            on_progress(written_total)
                        file_handle.close()
                        saved.append(current_target_name)
                        current_target_name = None
                        file_handle = None
                    else:
                        current_field_data += chunk
                        if current_field_name:
                            fields[current_field_name] = current_field_data.decode(
                                "utf-8", "replace"
                            )
                    buf = buf[idx + 2 :]
                    state = "BOUNDARY"
                    progressed = True
                    continue

        if state == "DONE":
            break
        if not read_more():
            if state != "DONE":
                
                if file_handle:
                    file_handle.close()
            break

    return saved, fields


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "Dock/1.0"
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        # Drop connections that stop sending/receiving data indefinitely.
        self.connection.settimeout(60)

    def _check_client(self):
        ip = get_client_ip(self)
        if not client_is_allowed(ip):
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "21")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                self.wfile.write(b"Forbidden by server.\n")
            except (BrokenPipeError, ConnectionResetError):
                pass
            return False
        return True

    # ---- utility responses -------------------------------------------------

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text, status=200, content_type="text/plain; charset=utf-8"):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status, message):
        self._send_json({"error": message}, status=status)

    def log_message(self, fmt, *args):
        
        sys.stderr.write(
            "%s - %s\n" % (get_client_ip(self), fmt % args)
        )

    # ---- GET ----------------------------------------------------------------

    def do_GET(self):
        if not self._check_client():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)

        try:
            if path == "/" or path == "/index.html":
                self._serve_index()
            elif path == "/api/files":
                self._send_json({"files": list_shared_files()})
            elif path == "/api/config":
                self._send_json(get_config())
            elif path == "/api/messages":
                self._send_json({"messages": load_json(MESSAGES_PATH, [])})
            elif path.startswith("/files/"):
                self._serve_download(path[len("/files/") :], parsed.query, head=False)
            else:
                self._send_error_json(404, "Not found")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_HEAD(self):
        if not self._check_client():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        try:
            if path.startswith("/files/"):
                self._serve_download(path[len("/files/") :], parsed.query, head=True)
            else:
                self.send_response(200)
                self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ---- POST -----------------------------------------------------------------

    def do_POST(self):
        if not self._check_client():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        try:
            if path == "/api/upload":
                self._handle_upload()
            elif path == "/api/messages":
                self._handle_new_message()
            else:
                self._send_error_json(404, "Not found")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_PUT(self):
        if not self._check_client():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        try:
            if path == "/api/config":
                self._handle_update_config()
            else:
                self._send_error_json(404, "Not found")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_DELETE(self):
        if not self._check_client():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        try:
            if path.startswith("/api/messages/"):
                self._handle_delete_message(path[len("/api/messages/") :])
            elif path.startswith("/files/"):
                self._handle_delete_file(path[len("/files/") :])
            else:
                self._send_error_json(404, "Not found")
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ---- implementations --------------------------------------------------

    def _serve_index(self):
        try:
            with open(INDEX_PATH, "rb") as f:
                body = f.read()
        except FileNotFoundError:
            self._send_text("index.html is missing from this folder.", status=500)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def _serve_download(self, raw_name, query, head=False):
        name = safe_filename(urllib.parse.unquote(raw_name))
        full = os.path.join(SHARE_DIR, name)

        if (
            not name
            or os.path.islink(full)
            or not os.path.isfile(full)
            or not path_is_inside(SHARE_DIR, full)
        ):
            self._send_error_json(404, "File not found")
            return

        stat = os.stat(full)
        file_size = stat.st_size
        qs = urllib.parse.parse_qs(query)
        force_download = "dl" in qs

        mime, _ = mimetypes.guess_type(name)
        mime = mime or "application/octet-stream"

        range_header = self.headers.get("Range")
        start, end = 0, file_size - 1

        status = 200
        if range_header:
            m = re.match(r"bytes=(\d*)-(\d*)", range_header)
            if m:
                start_s, end_s = m.groups()
                try:
                    if start_s:
                        start = int(start_s)
                    if end_s:
                        end = int(end_s)
                    else:
                        end = file_size - 1
                    if start_s == "" and end_s:
                        start = max(0, file_size - int(end_s))
                        end = file_size - 1
                    start = max(0, start)
                    end = min(end, file_size - 1)
                except ValueError:
                    start, end = 0, file_size - 1

                if start > end or start >= file_size:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{file_size}")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    return
                status = 206

        length = end - start + 1

        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")

        
        safe_inline = (
            (mime in SAFE_INLINE_MIME_TYPES)
            or mime.startswith(SAFE_INLINE_MIME_PREFIXES)
        )
        disposition = "attachment" if force_download or not safe_inline else "inline"

        safe_header_name = name.replace('"', "'")
        self.send_header(
            "Content-Disposition",
            f'{disposition}; filename="{safe_header_name}"',
        )
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
        self.end_headers()

        if head:
            return

        with open(full, "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    return
                remaining -= len(chunk)

    def _handle_upload(self):
        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in content_type:
            self._send_error_json(400, "Expected multipart/form-data")
            return

        m = re.search(r"boundary=(.+)", content_type)
        if not m:
            self._send_error_json(400, "Missing multipart boundary")
            return
        boundary = m.group(1).strip().strip('"')

        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._send_error_json(400, "Missing Content-Length")
            return

        if content_length <= 0:
            self._send_error_json(400, "Empty upload")
            return

        max_upload = get_security()["max_upload_bytes"]
        if max_upload > 0 and content_length > max_upload:
            self._send_error_json(
                413,
                f"Upload too large. Maximum request size is {human_size(max_upload)}",
            )
            return

        saved = []
        try:
            saved, _fields = stream_multipart(
                self.rfile, content_length, boundary, SHARE_DIR
            )
        except MultipartError as exc:
            self._send_error_json(415, str(exc))
            return
        except (OSError, ValueError) as exc:
            self._send_error_json(500, f"Upload failed: {exc}")
            return
        except Exception as exc:  # pragma: no cover - defensive
            self._send_error_json(500, "Upload failed")
            return

        if not saved:
            self._send_error_json(400, "No file received")
            return

        self._send_json({"saved": saved, "files": list_shared_files()})

    def _handle_new_message(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._send_error_json(400, "Invalid Content-Length")
            return
        if length > MAX_JSON_BYTES:
            self._send_error_json(413, "JSON request too large")
            return
        try:
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw.decode("utf-8", "replace") or "{}")
        except (ValueError, json.JSONDecodeError):
            self._send_error_json(400, "Invalid JSON body")
            return

        text = (data.get("text") or "").strip()
        if not text:
            self._send_error_json(400, "Message text is required")
            return
        if len(text) > 20000:
            text = text[:20000]

        messages = load_json(MESSAGES_PATH, [])
        entry = {
            "id": uuid.uuid4().hex[:12],
            "text": text,
            "created": datetime.now(timezone.utc).isoformat(),
        }
        messages.insert(0, entry)
        messages = messages[:200]
        save_json(MESSAGES_PATH, messages)
        self._send_json({"messages": messages})

    def _handle_delete_message(self, msg_id):
        messages = load_json(MESSAGES_PATH, [])
        new_messages = [m for m in messages if m.get("id") != msg_id]
        save_json(MESSAGES_PATH, new_messages)
        self._send_json({"messages": new_messages})

    def _handle_delete_file(self, raw_name):
        name = safe_filename(urllib.parse.unquote(raw_name))
        full = os.path.join(SHARE_DIR, name)
        if (
            os.path.islink(full)
            or not os.path.isfile(full)
            or not path_is_inside(SHARE_DIR, full)
        ):
            self._send_error_json(404, "File not found")
            return
        os.remove(full)
        self._send_json({"files": list_shared_files()})

    def _handle_update_config(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._send_error_json(400, "Invalid Content-Length")
            return
        if length > MAX_JSON_BYTES:
            self._send_error_json(413, "JSON request too large")
            return
        try:
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw.decode("utf-8", "replace") or "{}")
        except (ValueError, json.JSONDecodeError):
            self._send_error_json(400, "Invalid JSON body")
            return

        cfg = get_config()
        title = (data.get("title") or "").strip()
        if title:
            cfg["title"] = title[:120]
        save_json(CONFIG_PATH, cfg)
        self._send_json(cfg)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    port = 8000
    if len(sys.argv) > 1:
        try:
            port = int(sys.argv[1])
        except ValueError:
            print(f"Ignoring invalid port {sys.argv[1]!r}, using 8000")

    os.makedirs(SHARE_DIR, mode=0o700, exist_ok=True)

    if not os.path.exists(CONFIG_PATH):
        save_json(CONFIG_PATH, dict(DEFAULT_CONFIG))
    if not os.path.exists(SECURITY_PATH):
        save_json(SECURITY_PATH, dict(DEFAULT_SECURITY))
        try:
            os.chmod(SECURITY_PATH, 0o600)
        except OSError:
            pass
    if not os.path.exists(MESSAGES_PATH):
        save_json(MESSAGES_PATH, [])

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    lan_ips = get_lan_ips()
    cfg = get_config()
    sec = get_security()

    print("=" * 64)
    print(f'  {cfg["title"]} is running')
    print(f"  On this computer:  http://localhost:{port}")
    for ip in lan_ips:
        print(f"  On your network:   http://{ip}:{port}")
    print(f"  Sharing folder:    {SHARE_DIR}")
    print(f"  Max upload:        {human_size(sec['max_upload_bytes']) if sec['max_upload_bytes'] > 0 else 'unlimited'}")
    print(f"  Allowed networks:  {', '.join(sec['allowed_networks']) if sec['allowed_networks'] else 'ALL'}")
    print("  Press Ctrl+C to stop")
    print("=" * 64)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.shutdown()


if __name__ == "__main__":
    main()
