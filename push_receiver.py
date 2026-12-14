#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""push_receiver.py — Zero-dependency HTTP Keep-Alive atomic static site sync receiver.

特性：
1. HMAC-SHA256 + ±120s 时间戳防重放认证（X-Sync-Ts, X-Sync-Sig）。
2. POST /_sync_v1/upload：流式解压 tar.gz，临时文件 + os.replace 原子切换，并生成 .gz 预压缩伴生文件。
3. GET  /_sync_v1/manifest：返回现有静态文件 size + sha1（仅做差量同步时使用）。
4. POST /_sync_v1/prune：清理过期 chat/ 日期目录与孤儿 avatars 文件。
5. GET  /_sync_v1/health：鉴权后返回 {"ok": true}。
"""
import gzip
import hashlib
import hmac
import io
import json
import os
import shutil
import tarfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WEB_ROOT = Path(os.environ.get("SYNC_WEB_ROOT", "./web_root")).resolve()
SECRET_FILE = Path(os.environ.get("SYNC_SECRET_FILE", "./push_secret.json"))
HOST = os.environ.get("SYNC_HOST", "127.0.0.1")
PORT = int(os.environ.get("SYNC_PORT", "18088"))
COMPRESS_EXTS = {".html", ".css", ".json", ".js", ".svg", ".txt"}


def _load_secret() -> bytes:
    env_secret = os.environ.get("SYNC_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    if not SECRET_FILE.is_file():
        raise RuntimeError(f"Missing SYNC_SECRET env var or secret file: {SECRET_FILE}")
    doc = json.loads(SECRET_FILE.read_text(encoding="utf-8"))
    return str(doc["secret"]).strip().encode("utf-8")


SECRET_BYTES = _load_secret()


def _atomic_write_bytes(dst: Path, data: bytes) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.tmp.{os.getpid()}.{time.monotonic_ns() % 1000000}")
    tmp.write_bytes(data)
    for i in range(6):
        try:
            os.replace(tmp, dst)
            break
        except PermissionError:
            if i == 5:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(0.05)


def _write_with_gz(dst: Path, data: bytes) -> None:
    _atomic_write_bytes(dst, data)
    if dst.suffix.lower() in COMPRESS_EXTS and len(data) >= 256:
        gz_bytes = gzip.compress(data, compresslevel=6, mtime=0)
        if len(gz_bytes) < len(data):
            _atomic_write_bytes(dst.with_name(dst.name + ".gz"), gz_bytes)


def _safe_rel(raw: str) -> Path | None:
    norm = str(raw).replace("\\", "/").lstrip("/")
    if not norm or ".." in norm.split("/"):
        return None
    target = (WEB_ROOT / norm).resolve()
    try:
        target.relative_to(WEB_ROOT)
    except ValueError:
        return None
    return target


class PushHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def _read_and_auth(self) -> tuple[bool, bytes]:
        clen = int(self.headers.get("Content-Length") or "0")
        if clen < 0 or clen > 64 * 1024 * 1024:
            self._send_json(413, {"ok": False, "err": "payload_too_large"})
            return False, b""
        body = self.rfile.read(clen) if clen > 0 else b""

        ts_str = (self.headers.get("X-Sync-Ts") or "").strip()
        sig = (self.headers.get("X-Sync-Sig") or "").strip().lower()
        if not ts_str or not sig:
            self._send_json(403, {"ok": False, "err": "missing_auth"})
            return False, b""
        try:
            ts_val = int(ts_str)
        except ValueError:
            self._send_json(403, {"ok": False, "err": "bad_ts"})
            return False, b""
        if abs(int(time.time()) - ts_val) > 120:
            self._send_json(403, {"ok": False, "err": "ts_expired"})
            return False, b""

        body_sha = hashlib.sha256(body).hexdigest()
        msg = f"{ts_str}\n{body_sha}".encode("utf-8")
        expected = hmac.new(SECRET_BYTES, msg, hashlib.sha256).hexdigest().lower()
        if not hmac.compare_digest(sig, expected):
            self._send_json(403, {"ok": False, "err": "bad_sig"})
            return False, b""
        return True, body

    def do_GET(self) -> None:
        ok, _ = self._read_and_auth()
        if not ok:
            return
        path = self.path.split("?", 1)[0]
        if path == "/_sync_v1/health":
            self._send_json(200, {"ok": True, "ts": int(time.time())})
            return
        if path == "/_sync_v1/manifest":
            files = {}
            if WEB_ROOT.is_dir():
                for fp in WEB_ROOT.rglob("*"):
                    if not fp.is_file():
                        continue
                    rel = fp.relative_to(WEB_ROOT).as_posix()
                    if rel.endswith(".gz") or "/." in rel or rel.startswith("."):
                        continue
                    st = fp.stat()
                    h = hashlib.sha1(fp.read_bytes()).hexdigest()[:16]
                    files[rel] = {"size": st.st_size, "sha1": h}
            self._send_json(200, {"ok": True, "files": files})
            return
        self._send_json(404, {"ok": False, "err": "not_found"})

    def do_POST(self) -> None:
        ok, body = self._read_and_auth()
        if not ok:
            return
        path = self.path.split("?", 1)[0]
        if path == "/_sync_v1/upload":
            count = 0
            try:
                with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as tf:
                    for m in tf.getmembers():
                        if not m.isfile():
                            continue
                        dst = _safe_rel(m.name)
                        if dst is None:
                            continue
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            continue
                        data = fobj.read()
                        _write_with_gz(dst, data)
                        count += 1
                self._send_json(200, {"ok": True, "files": count})
            except Exception as e:
                self._send_json(500, {"ok": False, "err": str(e)[:200]})
            return

        if path == "/_sync_v1/prune":
            try:
                doc = json.loads(body.decode("utf-8"))
                removed_chat = 0
                removed_av = 0
                keep_chat = set(doc.get("keep_chat") or [])
                if keep_chat and (WEB_ROOT / "chat").is_dir():
                    for d in list((WEB_ROOT / "chat").iterdir()):
                        if d.is_dir() and d.name not in keep_chat:
                            shutil.rmtree(d, ignore_errors=True)
                            removed_chat += 1
                keep_av = set(doc.get("keep_avatars") or [])
                if keep_av and (WEB_ROOT / "assets" / "avatars").is_dir():
                    for f in list((WEB_ROOT / "assets" / "avatars").iterdir()):
                        if f.is_file() and f.name not in keep_av:
                            f.unlink(missing_ok=True)
                            removed_av += 1
                self._send_json(200, {"ok": True, "removed_chat": removed_chat, "removed_avatars": removed_av})
            except Exception as e:
                self._send_json(500, {"ok": False, "err": str(e)[:200]})
            return

        self._send_json(404, {"ok": False, "err": "not_found"})


def main() -> None:
    WEB_ROOT.mkdir(parents=True, exist_ok=True)
    srv = ThreadingHTTPServer((HOST, PORT), PushHandler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
