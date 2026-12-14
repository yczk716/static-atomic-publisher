# Static Atomic Publisher — Zero-Dependency HMAC Atomic Static Site Sync Receiver

[English](#overview) | [中文说明](#中文说明)

## Overview

**Static Atomic Publisher** is a zero-dependency Python 3 (`stdlib` only) HTTP/1.1 Keep-Alive receiver designed for blazing-fast, crash-safe incremental static website deployments behind Caddy or Nginx.

### Key Features
- **HMAC-SHA256 + Timestamp Anti-Replay Auth**: Verifies `X-Sync-Ts` (±120s window) and `X-Sync-Sig = HMAC_SHA256(secret, "{ts}\n{sha256(body)}")` using constant-time comparison (`hmac.compare_digest`).
- **Crash-Safe Atomic File Switching**: Streams `tar.gz` archives in memory, validates against path-traversal attacks, writes temporary files, and performs atomic `os.replace()` swaps (with Windows lock-retry handling).
- **Automatic `.gz` Pre-Compression**: Automatically generates deterministic companion `.gz` files (`mtime=0`) for text assets (`.html`, `.css`, `.js`, `.json`, `.svg`, `.txt`) so Caddy `file_server { precompressed gzip }` serves compressed responses with zero CPU overhead.
- **Differential Sync & Pruning Endpoints**:
  - `GET /_sync_v1/health` — Authenticated health check
  - `GET /_sync_v1/manifest` — Returns `{size, sha1}` manifest for incremental uploads
  - `POST /_sync_v1/upload` — Atomic `tar.gz` extraction + `.gz` pre-compression
  - `POST /_sync_v1/prune` — Cleans expired date directories and orphan assets

### Quick Start

```bash
cp .env.example .env
cp push_secret.example.json push_secret.json
# Edit push_secret.json with a strong random secret (or export SYNC_SECRET)

SYNC_WEB_ROOT=./web_root SYNC_SECRET="replace-with-strong-secret" python3 push_receiver.py
```

Pair with the included [`Caddyfile.example`](./Caddyfile.example) to serve pre-compressed static files with tiered `Cache-Control` headers while proxying `/_sync_v1/*` to `127.0.0.1:18088`.

### Example Client Signature (Python)

```python
import hashlib, hmac, time

ts = str(int(time.time()))
body_sha = hashlib.sha256(payload_bytes).hexdigest()
sig = hmac.new(secret.encode(), f"{ts}\n{body_sha}".encode(), hashlib.sha256).hexdigest()
headers = {"X-Sync-Ts": ts, "X-Sync-Sig": sig}
```

### 中文说明

**Static Atomic Publisher** 是一个零第三方依赖、仅用 Python 标准库实现的超轻量静态站点增量原子推送接收端，专为跨云/本机推送静态站点搭配 Caddy `precompressed gzip` 托管设计。

- **安全鉴权**：采用 HMAC-SHA256 + ±120 秒时间戳防重放校验与路径穿越防护。
- **原子替换与预压缩**：流式解压 `tar.gz` 后先写临时文件再 `os.replace` 原子切换，自动生成伴生 `.gz` 文件，零停机更新静态站点。
- **跨平台配置**：所有路径与密钥均通过环境变量（`SYNC_WEB_ROOT`、`SYNC_SECRET`、`SYNC_HOST`、`SYNC_PORT`）配置，兼容 Linux 与 Windows Server。

## License

MIT License — see [LICENSE](./LICENSE).
