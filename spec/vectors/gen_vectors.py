#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从参考实现 pc/ratdesk.py 生成协议 v2 黄金向量 → spec/vectors/v2.json。

为什么用参考实现生成：期望值必须独立于 Rust 代码（参 spec/protocol.md 文首、
工作台 docs/02-验证.md §2「真值独立于被测代码」）。Rust 测试只读这份 JSON，不得修改；
向量错了先改 spec / 本脚本，再重新生成。

幂等：输入全部写死，同一份 ratdesk.py 重跑必须得到逐字节相同的 v2.json。

用法（仓库根目录）：python -I spec/vectors/gen_vectors.py
"""

import atexit
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(HERE, "v2.json")


def load_reference():
    # ratdesk.py 导入时会执行 _migrate_legacy_dir() 并按 ~ 计算 DATA_DIR；
    # 把家目录指到临时目录，保证生成向量不碰真实的 ~/.ratdesk。
    home = tempfile.mkdtemp(prefix="ratdesk-vectors-")
    atexit.register(shutil.rmtree, home, True)
    os.environ["HOME"] = home
    os.environ["USERPROFILE"] = home
    spec = importlib.util.spec_from_file_location(
        "ratdesk_ref", os.path.join(REPO, "pc", "ratdesk.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def det_bytes(seed, n):
    """确定性伪随机字节（sha256 链），用来造「压不动」的像素。"""
    out = bytearray()
    h = hashlib.sha256(seed.encode("ascii")).digest()
    while len(out) < n:
        out += h
        h = hashlib.sha256(h).digest()
    return bytes(out[:n])


class SinkSock:
    """假 socket：收集 _send_frame 写出的全部线路字节。"""

    def __init__(self):
        self.buf = bytearray()

    def sendall(self, b):
        self.buf += b


def auth_vectors(rk):
    cases = [
        ("correct horse battery staple", "00" * 16, "11" * 16),
        ("强密码-ü-🐀", "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"),
        ("", "a5" * 16, "5a" * 16),
    ]
    out = []
    for pw, salt_hex, nc_hex in cases:
        salt, nc = bytes.fromhex(salt_hex), bytes.fromhex(nc_hex)
        key = rk._derive_key(pw, salt)
        # 与 handle_conn 的计算逐字一致（py:1155、py:1166）
        proof_c = hmac.new(key, b"ratdesk-c" + nc + salt, hashlib.sha256).hexdigest()
        proof_s = hmac.new(key, b"ratdesk-s" + salt + nc, hashlib.sha256).hexdigest()
        out.append({"password": pw, "salt": salt_hex, "nc": nc_hex, "iters": rk.PBKDF_ITERS,
                    "key": key.hex(), "proof_c": proof_c, "proof_s": proof_s})
    return out


def frame_vectors(rk):
    out = []
    # A：两个小矩形、压不动的像素 → 单块、未压缩（comp_len == raw_len）
    rects_a = [(10, 20, 8, 4), (100, 0, 4, 8)]
    raw_a = det_bytes("frame-a", sum(w * h * 4 for _, _, w, h in rects_a))
    # B：全帧 256×160，高度可压缩 → 163840 字节，按 128 KiB 切 2 块，各自 zlib
    sw_b, sh_b = 256, 160
    raw_b = bytes((i // 4 // 64) % 251 for i in range(sw_b * sh_b * 4))
    for name, sw, sh, scale, rects, raw, full in (
            ("small-uncompressed", 1920, 1080, 1, rects_a, raw_a, False),
            ("full-two-chunks", sw_b, sh_b, 2, [(0, 0, sw_b, sh_b)], raw_b, True)):
        sock = SinkSock()
        rk._send_frame(sock, sw, sh, scale, rects, raw, full, 1)
        v = {"name": name, "sw": sw, "sh": sh, "scale": scale, "full": full,
             "rects": [list(r) for r in rects], "raw_len": len(raw),
             "raw_sha256": hashlib.sha256(raw).hexdigest(),
             "header": rk._frame_header(sw, sh, scale, rects, full,
                                        -(-len(raw) // rk._DESKTOP_CHUNK), len(raw)).hex(),
             "wire_b64": base64.b64encode(bytes(sock.buf)).decode("ascii")}
        if len(raw) <= 4096:
            v["raw_b64"] = base64.b64encode(raw).decode("ascii")
        out.append(v)
    return out


def main():
    rk = load_reference()
    sizes = [0, 1, 8 * 1024 * 1024 - 1, 8 * 1024 * 1024, 8 * 1024 * 1024 + 1,
             64 * 1024 * 1024, 256 * 1024 * 1024, 10 ** 10]
    doc = {
        "_about": "RatDesk 协议 v2 黄金向量。由 spec/vectors/gen_vectors.py 从 pc/ratdesk.py 生成，勿手改。",
        "reference_version": rk.VERSION,
        "proto_ver": rk.PROTO_VER,
        "auth": auth_vectors(rk),
        "frames": frame_vectors(rk),
        "split_ranges": [{"size": s, "k": k, "ranges": rk.split_ranges(s, k)}
                         for s in sizes for k in (1, 3, 6)],
        "auto_streams": [{"size": s, "streams": rk.auto_streams(s)} for s in sizes],
        "relay_auth": [{"password": pw, "role": role, "session": sess, "id": ident,
                        "auth": rk._relay_auth(pw, role, sess, ident)}
                       for pw, role, sess, ident in (
                           ("relay-pw", "client", "0011223344556677", "A1B2C3"),
                           ("relay-pw", "target", "", "A1B2C3"),
                           ("relay-pw", "dial", "0011223344556677", ""),
                           ("中继密码", "ping", "", "FFFFFF"),
                           (None, "client", "s", "X"))],
        "ident_from_fp": [{"fp": fp, "id": rk.ident_from_fp(fp)}
                          for fp in ("00" * 32, hashlib.sha256(b"ratdesk").hexdigest())],
    }
    text = json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote %s (%d bytes, sha256 %s)" % (
        os.path.relpath(OUT, REPO), len(text.encode("utf-8")),
        hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]))


if __name__ == "__main__":
    sys.exit(main())
