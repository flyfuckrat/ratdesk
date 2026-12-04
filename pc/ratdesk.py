#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RatDesk —— 内网高速文件传输 + 远程控制（单文件 / 纯标准库 / 零依赖）

设计目标：在局域网内只要知道【目标机IP + 密码】，即可对目标机进行
文件传输（多流并发，打满内网带宽，如 2.5G）与远程操作（终端/文件/截图/弹窗）。

用法：
  被控端（目标机上运行）：
      python ratdesk.py serve --password <密码> [--port 47777] [--root <限定目录>]
  控制端：
      python ratdesk.py <目标IP> [-p <密码>]                # 交互模式
      python ratdesk.py <目标IP> -p <密码> -c "put D:/a.zip" # 单命令模式（脚本用）

交互命令：
  help ls cd pwd stat get put exec(!) screen msg info speedtest mkdir del status quit

安全：
  - 全程 TLS（自动生成本机自签名证书，指纹 TOFU 信任并固定，防中间人）
  - 密码永不上传：PBKDF2-HMAC-SHA256(200k) 派生密钥 + 双向 HMAC 挑战应答
  - 密码连续错误自动锁定；--root 可把被控端文件操作限制在指定目录内

性能：
  - 大文件自动拆分为多段、多条 TLS 连接并发传输（--streams 可调）
  - 4MB 分块 + recv_into 零拷贝接收，实测可打满 2.5G/万兆内网
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import platform
import queue
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import Future, ThreadPoolExecutor

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

VERSION = "1.18.2"                   # RatDesk；前身 LANLink（更名于 v3.0 之后）
PROTO_VER = 2          # 2 = 远程桌面改为"变化矩形 + 二进制分包"（与 v1 瓦片协议不兼容）
DEFAULT_PORT = 47777
CHUNK = 4 * 1024 * 1024            # 4MB 数据分块
MSG_MAX = 64 * 1024 * 1024         # 控制消息上限（含截图 base64）
PBKDF_ITERS = 200_000              # 口令派生迭代次数
TOKEN_TTL = 120                    # 一次性数据通道令牌有效期（秒）
AUTH_FAIL_LOCK = 30                # 认证失败锁定秒数
AUTH_FAIL_MAX = 8
EXEC_TIMEOUT_DEF = 3600
SPEED_CAP = 8 * 1024               # speedtest 最大 MB 数

DATA_DIR = os.path.join(os.path.expanduser("~"), ".ratdesk")
KNOWN_HOSTS = os.path.join(DATA_DIR, "known_hosts.json")


def _migrate_legacy_dir():
    """LANLink 时代的 ~/.lanlink 自动搬到 ~/.ratdesk（证书/主机簿/指纹记录全保留）。

    剪贴板盐、证书指纹都不变，只有 6 位本机ID 因派生前缀更名而改变，属预期。
    """
    old = os.path.join(os.path.expanduser("~"), ".lanlink")
    try:
        if os.path.isdir(old) and not os.path.isdir(DATA_DIR):
            shutil.copytree(old, DATA_DIR)
    except Exception:
        pass                                     # 搬不动就当作全新安装


_migrate_legacy_dir()

try:
    sys.stdout.reconfigure(errors="replace")
    sys.stderr.reconfigure(errors="replace")
except Exception:
    pass


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------

LOG_PATH = None


def _log(msg):
    line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    if LOG_PATH:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass


def _vlog(msg):
    """控制端远程桌面事件日志（~/.ratdesk/view.log）：分辨率切换/暂停/断开等。

    排查"偶发黑屏/画质突变"这类用户环境相关的问题时，光靠当场看很难抓到，
    落成带时间戳的记录，事后对着服务端 server.log 一比对就清楚了。
    """
    p = os.path.join(DATA_DIR, "view.log")
    try:
        if os.path.exists(p) and os.path.getsize(p) > 256 * 1024:
            os.replace(p, p + ".old")
        with open(p, "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), msg))
    except Exception:
        pass


def human_size(n):
    if n is None:
        return "?"
    f = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024 or unit == "TB":
            if unit == "B":
                return "%d B" % int(f)
            return "%.1f %s" % (f, unit)
        f /= 1024.0
    return "%d B" % n


def _decode_out(b):
    """子进程输出解码：cmd 类工具多为 GBK，git 类工具多为 UTF-8，逐一严格尝试。"""
    for enc in ("utf-8", "gbk", "cp936", locale_pref(), "latin-1"):
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return b.decode("utf-8", "replace")


def locale_pref():
    try:
        import locale
        e = locale.getpreferredencoding(False)
        if e:
            return e.lower()
    except Exception:
        pass
    return "cp936"


def lan_ips():
    ips = set()
    try:
        for _f, _t, _p, _cn, sa in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = sa[0]
            if not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("10.255.255.255", 1))
            ips.add(s.getsockname()[0])
        finally:
            s.close()
    except Exception:
        pass
    return sorted(ips) or ["127.0.0.1"]


def _inv(a, m):
    """模逆（兼容旧版 Python）。"""
    try:
        return pow(a, -1, m)
    except (ValueError, TypeError):
        # 扩展欧几里得
        old_r, r = a % m, m
        old_s, s = 1, 0
        while r:
            q = old_r // r
            old_r, r = r, old_r - q * r
            old_s, s = s, old_s - q * s
        return old_s % m


# ---------------------------------------------------------------------------
# 纯 Python 证书生成（RSA-2048 自签名 X.509，仅用标准库）
# ---------------------------------------------------------------------------

_SMALL_PRIMES = []


def _init_small_primes():
    global _SMALL_PRIMES
    if _SMALL_PRIMES:
        return
    sieve = bytearray([1]) * 2048
    sieve[0:2] = b"\x00\x00"
    for i in range(2, 46):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    _SMALL_PRIMES = [i for i in range(2048) if sieve[i]]


def _is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(c):
            return c


def gen_rsa(bits=2048):
    e = 65537
    while True:
        p = _gen_prime(bits // 2)
        q = _gen_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        d = _inv(e, phi)
        if d.bit_length() > bits // 2:
            return n, e, d, p, q


# ---- DER 编码 ----

def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(v):
    if v == 0:
        return _tlv(0x02, b"\x00")
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def _der_oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p < 0x80:
            out.append(p)
        else:
            b7 = []
            while p:
                b7.append(p & 0x7F)
                p >>= 7
            # b7[0] 为最低 7 位；高位组（b7[1:]）倒序输出并带继续位 0x80
            for v in reversed(b7[1:]):
                out.append(v | 0x80)
            out.append(b7[0])
    return _tlv(0x06, bytes(out))


def _der_name(cn):
    cn_oid = _der_oid("2.5.4.3")
    atv = _tlv(0x30, cn_oid + _tlv(0x0C, cn.encode("utf-8")))
    return _tlv(0x30, _tlv(0x31, atv))


def _der_utctime(yymmddhhmmssz):
    return _tlv(0x17, yymmddhhmmssz.encode("ascii"))


def _pem(tag, der):
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (tag, "\n".join(lines), tag)


def generate_cert(cert_path, key_path):
    """生成本机自签名证书（首次启动调用，约需数秒）。"""
    _init_small_primes()
    t0 = time.time()
    n, e, d, p, q = gen_rsa(2048)

    pub = _tlv(0x30, _der_int(n) + _der_int(e))
    spki = _tlv(0x30,
                _tlv(0x30, _der_oid("1.2.840.113549.1.1.1") + _tlv(0x05, b""))
                + _tlv(0x03, b"\x00" + pub))

    serial = secrets.randbits(64) | 1
    sig_alg = _tlv(0x30, _der_oid("1.2.840.113549.1.1.11") + _tlv(0x05, b""))
    name_i = _der_name("ratdesk-server")
    name_s = _der_name(platform.node()[:60] or "ratdesk")
    validity = _tlv(0x30, _der_utctime("260101000000Z") + _der_utctime("491231235959Z"))

    tbs = _tlv(0x30, _der_int(serial) + sig_alg + name_i + validity + name_s + spki)

    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") \
        + hashlib.sha256(tbs).digest()
    k = (n.bit_length() + 7) // 8
    em = b"\x00\x01" + b"\xff" * (k - 3 - len(digest_info)) + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")

    cert_der = _tlv(0x30, tbs + sig_alg + _tlv(0x03, b"\x00" + sig))

    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = _inv(q, p)
    priv_der = _tlv(0x30, _der_int(0) + _der_int(n) + _der_int(e) + _der_int(d)
                    + _der_int(p) + _der_int(q) + _der_int(dp) + _der_int(dq)
                    + _der_int(qinv))

    with open(cert_path, "w", encoding="ascii") as f:
        f.write(_pem("CERTIFICATE", cert_der))
    with open(key_path, "w", encoding="ascii") as f:
        f.write(_pem("RSA PRIVATE KEY", priv_der))
    try:
        os.chmod(key_path, 0o600)
    except Exception:
        pass
    return time.time() - t0


def ensure_server_fp():
    """只读地拿到本机证书指纹（不存在就先建证书；GUI 显示本机 ID 用）。

    必须返回原始小写 hex：serve() 的中继 ID 就是用它派生的，改大小写会得到
    不同的 ID（之前 .upper() 导致 GUI 显示的 ID 与实际不一致）。
    """
    return ensure_server_cert()[2]


def ensure_server_cert():
    os.makedirs(DATA_DIR, exist_ok=True)
    cert_path = os.path.join(DATA_DIR, "server_cert.pem")
    key_path = os.path.join(DATA_DIR, "server_key.pem")
    if not (os.path.exists(cert_path) and os.path.exists(key_path)):
        _log("首次启动：正在生成本机证书（RSA-2048），约需数秒……")
        dt = generate_cert(cert_path, key_path)
        _log("证书生成完成（%.1fs）" % dt)
    with open(cert_path, "rb") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read().decode())
    fp = hashlib.sha256(der).hexdigest()
    return cert_path, key_path, fp


def fp_display(fp):
    return ":".join(fp[i:i + 4] for i in range(0, len(fp), 4)).upper()


# ---------------------------------------------------------------------------
# 线路协议：4字节大端长度 + JSON(UTF-8)；数据通道为定长原始流
# ---------------------------------------------------------------------------

def _pack_msg(obj):
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(data)) + data


def send_msg(sock, obj):
    sock.sendall(_pack_msg(obj))


def _tune_desktop_sock(sock):
    """桌面交互连接用 256KB 缓冲（而非文件传输的 4MB）：避免慢链路上内核积压几十帧造成高延迟。"""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 256 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
    except OSError:
        pass


def recv_exact(sock, n):
    buf = bytearray(n)
    view = memoryview(buf)
    got = 0
    while got < n:
        r = sock.recv_into(view[got:], n - got)
        if r == 0:
            raise ConnectionError("连接被对端关闭")
        got += r
    return bytes(buf)


def recv_msg(sock):
    hdr = recv_exact(sock, 4)
    (n,) = struct.unpack(">I", hdr)
    if n > MSG_MAX:
        raise ValueError("控制消息过大: %d" % n)
    if n == 0:
        return {}
    return json.loads(recv_exact(sock, n).decode("utf-8"))


def split_ranges(size, want_streams):
    """把文件拆成 want_streams 段，返回 [[offset, length], ...]"""
    if size <= 0:
        return [[0, 0]]
    max_s = max(1, math.ceil(size / (8 * 1024 * 1024)))
    k = max(1, min(want_streams, max_s))
    step = (size + k - 1) // k
    ranges = []
    off = 0
    while off < size:
        end = min(off + step, size)
        ranges.append([off, end - off])
        off = end
    return ranges


def auto_streams(size):
    if size >= 256 * 1024 * 1024:
        return 6
    if size >= 64 * 1024 * 1024:
        return 4
    if size >= 8 * 1024 * 1024:
        return 2
    return 1


def _balance_groups(items, k):
    """把 (…, size) 条目按大小贪心均衡到 k 组（小文件批量并发用）。"""
    k = max(1, min(k, len(items) or 1))
    groups = [[] for _ in range(k)]
    loads = [0] * k
    for it in sorted(items, key=lambda x: x[-1], reverse=True):
        i = loads.index(min(loads))
        groups[i].append(it)
        loads[i] += it[-1]
    return [g for g in groups if g]


_PATTERN_BUF = None


def _pattern_buf():
    global _PATTERN_BUF
    if _PATTERN_BUF is None:
        _PATTERN_BUF = os.urandom(CHUNK)
    return _PATTERN_BUF


# ---------------------------------------------------------------------------
# 服务端
# ---------------------------------------------------------------------------

class Session:
    def __init__(self, root=None):
        self.root = os.path.abspath(root) if root else None
        self.cwd = self.root if self.root else os.getcwd()

    def resolve(self, p):
        p = p if os.path.isabs(p) else os.path.join(self.cwd, p)
        p = os.path.normpath(os.path.abspath(p))
        return self._check_root(p)

    def _check_root(self, p):
        if not self.root:
            return p
        rp = os.path.normcase(os.path.realpath(p))
        rr = os.path.normcase(os.path.realpath(self.root))
        if rp != rr and not rp.startswith(rr + os.sep):
            raise PermissionError("路径超出被控端 --root 限制: %s" % p)
        return os.path.realpath(p)


def _safe_join(base, rel, root=None):
    """拼接相对路径并防逃逸：拒绝 ..、绝对路径、盘符；root 存在时强制在其内。"""
    rel = str(rel).replace("\\", "/").strip("/")
    parts = rel.split("/") if rel else []
    if not parts or any((p == "" or p == ".." or ":" in p) for p in parts):
        raise PermissionError("非法相对路径: %r" % rel)
    p = os.path.join(base, *parts)
    if root:
        rp = os.path.normcase(os.path.realpath(p))
        rr = os.path.normcase(os.path.realpath(root))
        if rp != rr and not rp.startswith(rr + os.sep):
            raise PermissionError("路径超出被控端 --root 限制")
    return p


class Tokens:
    """数据通道令牌表（TTL 滑动续期，长传输+重试不会中途失效）。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.d = {}

    def new(self, **rec):
        t = secrets.token_hex(32)
        rec["expires"] = time.time() + TOKEN_TTL
        with self.lock:
            self.d[t] = rec
            now = time.time()
            for k in [k for k, v in self.d.items() if v["expires"] < now]:
                del self.d[k]
        return t

    def pop(self, t):
        with self.lock:
            rec = self.d.get(t)
        if rec is None or rec["expires"] < time.time():
            return None
        rec["expires"] = time.time() + TOKEN_TTL   # 每次使用都续期
        return rec


TOKENS = Tokens()

# 远程桌面并发会话上限：正常只会有 1 个；出现多个说明之前有连接没正常关闭
_DESK_STREAMS = {"n": 0, "lock": threading.Lock()}


def _desk_acquire():
    with _DESK_STREAMS["lock"]:
        if _DESK_STREAMS["n"] >= 3:
            return False
        _DESK_STREAMS["n"] += 1
        return True


def _desk_release():
    with _DESK_STREAMS["lock"]:
        if _DESK_STREAMS["n"] > 0:
            _DESK_STREAMS["n"] -= 1
AUTH_FAILS = {}          # ip -> [count, lock_until]
AUTH_FAILS_LOCK = threading.Lock()


def _auth_check_ip(ip):
    with AUTH_FAILS_LOCK:
        rec = AUTH_FAILS.get(ip)
        if rec and rec[1] > time.time():
            return False
        return True


def _auth_fail(ip):
    with AUTH_FAILS_LOCK:
        rec = AUTH_FAILS.setdefault(ip, [0, 0.0])
        rec[0] += 1
        if rec[0] >= AUTH_FAIL_MAX:
            rec[1] = time.time() + AUTH_FAIL_LOCK
            rec[0] = 0


def _derive_key(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF_ITERS)


def _ps_encoded(cmd):
    """PowerShell -EncodedCommand 用（UTF-16LE + base64），避免引号地狱。"""
    return base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")


def _ps_screenshot(out_path):
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms | Out-Null\n"
        "Add-Type -AssemblyName System.Drawing | Out-Null\n"
        "$vs = [System.Windows.Forms.SystemInformation]::VirtualScreen\n"
        "$b = New-Object System.Drawing.Bitmap($vs.Width, $vs.Height)\n"
        "$g = [System.Drawing.Graphics]::FromImage($b)\n"
        "$g.CopyFromScreen($vs.X, $vs.Y, 0, 0, $b.Size)\n"
        "$b.Save($env:RATDESK_SHOT, [System.Drawing.Imaging.ImageFormat]::Png)\n"
    )
    env = dict(os.environ)
    env["RATDESK_SHOT"] = out_path
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                    "-EncodedCommand", _ps_encoded(ps)],
                   env=env, timeout=90,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _ps_msgbox(text):
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms | Out-Null\n"
        "[void][System.Windows.Forms.MessageBox]::Show(%s, 'RatDesk')\n"
        % ("'" + text.replace("'", "''") + "'")
    )
    subprocess.Popen(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", _ps_encoded(ps)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _mem_info():
    out = {}
    try:
        if os.name == "nt":
            import ctypes

            class MEM(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            m = MEM()
            m.dwLength = ctypes.sizeof(MEM)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            out["mem_total"] = m.ullTotalPhys
            out["mem_free"] = m.ullAvailPhys
        else:
            with open("/proc/meminfo", encoding="ascii", errors="replace") as f:
                for line in f:
                    if line.startswith(("MemTotal", "MemAvailable")):
                        k, v = line.split(":")
                        out["mem_total" if k == "MemTotal" else "mem_free"] = int(v.strip().split()[0]) * 1024
    except Exception:
        pass
    return out


def _platform_caps():
    """本机被控端能力清单，随 info 返回；控制端据此置灰不适用的按钮。

    旧版被控端没有 caps 字段，控制端按"全能力 Windows"处理（按钮不置灰，
    点了由服务端报错），向后兼容。
    """
    plat = "win" if os.name == "nt" else ("x11" if _X11_OK else "cli")
    gp_ok = False
    try:
        gp_ok = gamepad_backend_info()[1]
    except Exception:
        pass
    return {
        "platform": plat,
        "desktop": _DESKTOP_OK or _X11_OK,
        "screen": os.name == "nt" or _X11_OK,
        "exec": True,
        "clip": os.name == "nt" or _X11_OK,
        "msg": os.name == "nt" or _X11_OK,
        "gamepad": gp_ok,
    }


class ServerOps:
    """单个控制连接的会话与操作分派。"""

    def __init__(self, sess, addr):
        self.sess = sess
        self.addr = addr

    # ---- 工具 ----
    def _entries(self, path):
        res = []
        for it in os.scandir(path):
            try:
                st = it.stat(follow_symlinks=False)
                res.append({"n": it.name, "d": it.is_dir(follow_symlinks=False),
                            "s": 0 if it.is_dir(follow_symlinks=False) else st.st_size,
                            "m": int(st.st_mtime)})
            except OSError:
                continue
        res.sort(key=lambda x: (not x["d"], x["n"].lower()))
        return res

    # ---- 各操作 ----
    def op_ls(self, a):
        p = self.sess.resolve(a.get("path") or ".")
        if not os.path.isdir(p):
            return {"ok": False, "error": "不是目录: %s" % p}
        ent = self._entries(p)
        return {"ok": True, "entries": ent[:5000], "cwd": self.sess.cwd}

    def op_cd(self, a):
        p = self.sess.resolve(a.get("path") or ".")
        if not os.path.isdir(p):
            return {"ok": False, "error": "目录不存在: %s" % p}
        self.sess.cwd = p
        return {"ok": True, "cwd": p}

    def op_pwd(self, a):
        return {"ok": True, "cwd": self.sess.cwd}

    def op_stat(self, a):
        p = self.sess.resolve(a["path"])
        if not os.path.exists(p):
            return {"ok": False, "error": "不存在: %s" % p}
        st = os.stat(p)
        return {"ok": True, "isdir": os.path.isdir(p), "size": st.st_size, "mtime": int(st.st_mtime)}

    def op_mkdir(self, a):
        p = self.sess.resolve(a["path"])
        os.makedirs(p, exist_ok=True)
        return {"ok": True}

    def op_mkdirs(self, a):
        base = self.sess.resolve(a["path"])
        for rel in a.get("dirs", []):
            os.makedirs(_safe_join(base, rel, self.sess.root), exist_ok=True)
        return {"ok": True}

    def op_del(self, a):
        p = self.sess.resolve(a["path"])
        if not os.path.exists(p):
            return {"ok": False, "error": "不存在: %s" % p}
        if os.path.isdir(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
        return {"ok": True}

    def op_put_file(self, a):
        p = self.sess.resolve(a["path"])
        size = int(a.get("size") or 0)
        parent = os.path.dirname(p)
        if parent:
            os.makedirs(parent, exist_ok=True)
        sidecar = p + ".lpart"
        done, k = [], None
        resume = False
        if os.path.exists(sidecar):
            try:
                with open(sidecar, encoding="utf-8") as f:
                    meta = json.load(f)
                if meta.get("size") == size and os.path.exists(p):
                    done = meta.get("done") or []
                    k = meta.get("nstreams")
                    resume = True
            except Exception:
                resume = False
        if resume:
            if k is None:
                k = int(a.get("nstreams") or 1)
            ranges = split_ranges(size, k)
        else:
            # 全新传输：清空旧文件与旧进度
            with open(p, "wb"):
                pass
            try:
                if os.path.exists(sidecar):
                    os.remove(sidecar)
            except OSError:
                pass
            k = int(a.get("nstreams") or 1) or auto_streams(size)
            ranges = split_ranges(size, k)
        token = TOKENS.new(mode="put", path=p, sidecar=sidecar, size=size, nstreams=k,
                           done=list(done), done_lock=threading.Lock())
        return {"ok": True, "token": token, "ranges": ranges, "done": done,
                "resume": resume, "cwd": self.sess.cwd}

    def op_put_end(self, a):
        p = self.sess.resolve(a["path"])
        size = os.path.getsize(p) if os.path.exists(p) else -1
        if size == int(a.get("size") or 0):   # 成功收尾：清理断点续传元数据
            try:
                if os.path.exists(p + ".lpart"):
                    os.remove(p + ".lpart")
            except OSError:
                pass
        return {"ok": True, "size": size, "expect": int(a.get("size") or 0)}

    def op_get_begin(self, a):
        p = self.sess.resolve(a["path"])
        if not os.path.exists(p):
            return {"ok": False, "error": "不存在: %s" % p}
        if os.path.isdir(p):
            batch, big, dirs, total = [], [], [], 0
            small_max = 8 * 1024 * 1024
            for root, dnames, fnames in os.walk(p):
                dnames[:] = [d for d in dnames if not d.startswith(".")]
                for d in dnames:
                    dirs.append(os.path.relpath(os.path.join(root, d), p).replace(os.sep, "/"))
                for fn in fnames:
                    fp = os.path.join(root, fn)
                    try:
                        sz = os.path.getsize(fp)
                    except OSError:
                        continue
                    rel = os.path.relpath(fp, p).replace(os.sep, "/")
                    if sz < small_max:
                        batch.append({"rel": rel, "size": sz})
                    else:
                        big.append({"rel": rel, "size": sz})
                    total += sz
            if len(batch) > 20000:
                return {"ok": False, "error": "小文件过多 (>20000)，请分批传输"}
            only = a.get("only")
            if only:
                only_set = set(only)
                batch = [e for e in batch if e["rel"] in only_set]
                big = []
                total = sum(e["size"] for e in batch)
            token = TOKENS.new(mode="batch_get", path=p, root=self.sess.root, files=batch)
            return {"ok": True, "kind": "batch", "base": p, "token": token, "dirs": dirs,
                    "batch": batch, "big": big, "total": total}
        return {"ok": True, "kind": "file", "base": p, "size": os.path.getsize(p)}

    def op_put_batch(self, a):
        p = self.sess.resolve(a["path"])
        os.makedirs(p, exist_ok=True)
        token = TOKENS.new(mode="batch_put", path=p, root=self.sess.root)
        return {"ok": True, "token": token}

    def op_put_batch_end(self, a):
        rec = TOKENS.pop(a.get("token"))
        if rec is None or rec["mode"] != "batch_put":
            return {"ok": False, "error": "令牌无效或过期"}
        return {"ok": True, "files": rec.get("files", 0), "bytes": rec.get("bytes", 0),
                "done": sorted(rec.get("done") or [])}

    def op_get_file(self, a):
        p = self.sess.resolve(a["path"])
        if not os.path.isfile(p):
            return {"ok": False, "error": "不是文件: %s" % p}
        size = os.path.getsize(p)
        token = TOKENS.new(mode="get", path=p)
        return {"ok": True, "size": size, "token": token,
                "ranges": split_ranges(size, int(a.get("nstreams") or 1))}

    def op_exec(self, a):
        cmd = a.get("cmd") or ""
        timeout = min(int(a.get("timeout") or EXEC_TIMEOUT_DEF), 86400)
        t0 = time.time()
        try:
            r = subprocess.run(cmd, shell=True, cwd=self.sess.cwd,
                               capture_output=True, timeout=timeout)
            code = r.returncode
            out_b, err_b = r.stdout or b"", r.stderr or b""
        except subprocess.TimeoutExpired as e:
            code = -1
            out_b = e.stdout or b""
            err_b = (b"TIMEOUT after %ds" % timeout) + (e.stderr or b"")
        except Exception as e:
            return {"ok": False, "error": str(e)}
        cap = 8 * 1024 * 1024
        resp = {"ok": True, "code": code, "elapsed": round(time.time() - t0, 2),
                "out": _decode_out(out_b[:cap]), "err": _decode_out(err_b[:cap])}
        return resp

    def op_screen(self, a):
        if os.name == "nt":
            path = os.path.join(tempfile.gettempdir(), "ratdesk_screen_%d.png" % os.getpid())
            try:
                _ps_screenshot(path)
                with open(path, "rb") as f:
                    data = f.read()
                if not data.startswith(b"\x89PNG"):
                    return {"ok": False, "error": "截屏失败（会话可能未连接显示器）"}
                return {"ok": True, "png": base64.b64encode(data).decode("ascii")}
            except Exception as e:
                return {"ok": False, "error": "截屏失败: %s" % e}
            finally:
                try:
                    os.remove(path)
                except OSError:
                    pass
        if _X11_OK:
            try:
                return {"ok": True,
                        "png": base64.b64encode(_screenshot_png()).decode("ascii")}
            except Exception as e:
                return {"ok": False, "error": "截屏失败: %s" % e}
        return {"ok": False, "error": "screen 仅支持 Windows / Linux(X11) 被控端"}

    def op_desktop_begin(self, a):
        if not (_DESKTOP_OK or _X11_OK):
            return {"ok": False,
                    "error": "远程桌面需要图形会话（Windows 或 Linux/X11 被控端）"}
        q = a.get("quality") if a.get("quality") in QUALITY_PRESETS else "auto"
        mons = _monitors_or_default()
        # 控制端可报告自己的屏幕宽度：服务端据此限制分辨率缩放倍数。
        # 手机横屏只有 ~2400px 宽，被控端 2560/4K 的原始分辨率传过去纯属浪费
        # （编码 400 万像素、传输、解码、再缩小显示，每一步都白做）。
        # 不传 = 不限制（PC 控制端保持原行为，向后兼容）。
        try:
            view_w = int(a.get("view_w") or 0)
        except (TypeError, ValueError):
            view_w = 0
        max_scale = 1
        if view_w > 0:
            main_w = max((m.get("w", 0) for m in mons), default=0)
            # 只在被控端明显更宽时才降分辨率（1.4 倍以上）：
            # 1920 屏对 1728 视口只差 11%，砍半分辨率省不了多少、画质却明显掉。
            if main_w > view_w * 1.4:
                max_scale = min(4, max(1, -(-main_w // view_w)))
        use_ack = bool(a.get("ack"))
        use_jpeg = bool(a.get("jpeg")) and _JPEG_OK
        token = TOKENS.new(mode="desktop", quality=q, fps=DESKTOP_FPS_MAX, mons=mons,
                           max_scale=max_scale, use_ack=use_ack, use_jpeg=use_jpeg,
                           sent_seq=0, acked_seq=0)
        return {"ok": True, "token": token, "quality": q, "monitors": mons,
                "max_scale": max_scale, "ack": use_ack, "jpeg": use_jpeg}

    def op_msg(self, a):
        text = str(a.get("text") or "")
        if os.name == "nt":
            threading.Thread(target=_ps_msgbox, args=(text,), daemon=True).start()
            return {"ok": True}
        if _X11_OK:
            threading.Thread(target=_msgbox_backend, args=(text,), daemon=True).start()
            return {"ok": True}
        return {"ok": False, "error": "msg 仅支持 Windows / Linux(X11) 被控端"}

    def op_clip_get(self, a):
        if os.name != "nt" and not _X11_OK:
            return {"ok": False, "error": "clip 仅支持 Windows / Linux(X11) 被控端"}
        text = clip_get_text()          # ctypes 直读（Windows）或 xclip（Linux）
        if text is not None:
            return {"ok": True, "text": text}
        if os.name != "nt":
            return {"ok": False, "error": "读剪贴板失败：请安装 xclip（sudo apt install xclip）"}
        ps = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n"
              "(Get-Clipboard -Raw)")    # 回退：被占用/异常时交给 PowerShell
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                                "-EncodedCommand", _ps_encoded(ps)],
                               capture_output=True, timeout=20)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "text": (r.stdout or b"").decode("utf-8", "replace").rstrip("\r\n")}

    def op_clip_set(self, a):
        if os.name != "nt" and not _X11_OK:
            return {"ok": False, "error": "clip 仅支持 Windows / Linux(X11) 被控端"}
        text = str(a.get("text") or "")
        try:
            clip_set_text(text)          # ctypes 直写，~1ms
            return {"ok": True}
        except Exception:
            pass
        if os.name != "nt":
            return {"ok": False, "error": "写剪贴板失败：请安装 xclip（sudo apt install xclip）"}
        ps = "Set-Clipboard -Value %s\n" % ("'" + text.replace("'", "''") + "'")
        try:
            subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-EncodedCommand", _ps_encoded(ps)],
                           capture_output=True, timeout=20)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True}

    def op_info(self, a):
        d = {"host": platform.node(), "user": getpass.getuser(),
             "platform": platform.platform(), "python": platform.python_version(),
             "cpu": os.cpu_count(), "cwd": self.sess.cwd,
             "caps": _platform_caps()}
        try:
            du = shutil.disk_usage(self.sess.cwd)
            d["disk_total"], d["disk_free"] = du.total, du.free
        except Exception:
            pass
        d.update(_mem_info())
        return {"ok": True, **d}

    def op_ping(self, a):
        """轻量延迟探测：原样回传 ok，供控制端实时测 RTT。"""
        return {"ok": True}

    def op_speed_begin(self, a):
        mb = min(int(a.get("mb") or 256), SPEED_CAP)
        token = TOKENS.new(mode="speed", size=mb * 1024 * 1024, direction=a.get("dir") or "down")
        return {"ok": True, "token": token, "size": mb * 1024 * 1024}


OPS = {name[3:].lower(): getattr(ServerOps, name)
       for name in dir(ServerOps) if name.startswith("op_")}


def handle_data_conn(tls, peer, hdr):
    """数据连接：put 写文件段 / get 发文件段 / speed 吞吐测试。hdr 为已读的首条消息。"""
    try:
        tls.settimeout(600)
        rec = TOKENS.pop(hdr.get("token"))
        if rec is None:
            _log("数据连接被拒 <- %s：令牌无效或过期" % (peer[0],))
            return
        if rec["mode"] == "desktop":
            _tune_desktop_sock(tls)
            # 远程桌面走两条连接：desktop_stream 下行帧流 / desktop_input 上行键鼠
            if hdr.get("mode") == "desktop_input":
                desktop_input_loop(tls, rec)
                return
            if not _desk_acquire():
                _log("拒绝新的桌面会话：已有 %d 个在运行（可能之前的连接未正常关闭）"
                     % _DESK_STREAMS["n"])
                _notify_stream_end(tls, "被控端已有其他远程桌面会话在运行，"
                                        "请稍候重试（旧连接会在 20 秒内自动回收）")
                return
            try:
                desktop_stream_loop(tls, rec)
            finally:
                _desk_release()
            return
        if rec["mode"] == "put":
            off = int(hdr.get("offset") or 0)
            length = int(hdr.get("length") or 0)
            with open(rec["path"], "r+b") as f:
                f.seek(off)
                left = length
                buf = bytearray(min(CHUNK, max(length, 1)))
                view = memoryview(buf)
                while left > 0:
                    want = min(len(buf), left)
                    r = tls.recv_into(view[:want], want)
                    if r == 0:
                        raise ConnectionError("流中断")
                    f.write(view[:r])
                    left -= r
            if length > 0 and rec.get("sidecar"):   # 记录断点续传进度
                with rec.get("done_lock") or threading.Lock():
                    done = rec.setdefault("done", [])
                    if [off, length] not in done:
                        done.append([off, length])
                    try:
                        with open(rec["sidecar"], "w", encoding="utf-8") as f:
                            json.dump({"size": rec.get("size"), "nstreams": rec.get("nstreams"),
                                       "done": done}, f)
                    except OSError:
                        pass
        elif rec["mode"] == "get":
            off = int(hdr.get("offset") or 0)
            length = int(hdr.get("length") or 0)
            if length > 0:
                with open(rec["path"], "rb") as f:
                    f.seek(off)
                    left = length
                    while left > 0:
                        n = min(CHUNK, left)
                        data = f.read(n)
                        if not data:
                            raise ConnectionError("文件读取提前结束")
                        tls.sendall(data)
                        left -= len(data)
        elif rec["mode"] == "batch_put":
            base, root = rec["path"], rec.get("root")
            count = received = 0
            while True:
                (nl,) = struct.unpack(">I", recv_exact(tls, 4))
                if nl == 0:
                    break
                if nl > 4096:
                    raise ValueError("文件名过长")
                rel = recv_exact(tls, nl).decode("utf-8")
                (sz,) = struct.unpack(">Q", recv_exact(tls, 8))
                p = _safe_join(base, rel, root)
                parent = os.path.dirname(p)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(p, "wb") as f:
                    left = sz
                    buf = bytearray(min(CHUNK, max(sz, 1)))
                    view = memoryview(buf)
                    while left > 0:
                        want = min(len(buf), left)
                        r = tls.recv_into(view[:want], want)
                        if r == 0:
                            raise ConnectionError("流中断")
                        f.write(view[:r])
                        left -= r
                rec.setdefault("done", set()).add(rel)
                count += 1
                received += sz
            rec["files"] = rec.get("files", 0) + count
            rec["bytes"] = rec.get("bytes", 0) + received
            send_msg(tls, {"ok": True, "files": count, "bytes": received})
        elif rec["mode"] == "batch_get":
            files = rec.get("files") or []
            idx = int(hdr.get("idx") or 0)
            k = max(1, int(hdr.get("k") or 1))
            for ent in files[idx::k]:
                fp = _safe_join(rec["path"], ent["rel"], rec.get("root"))
                name = ent["rel"].encode("utf-8")
                tls.sendall(struct.pack(">I", len(name)) + name + struct.pack(">Q", ent["size"]))
                with open(fp, "rb") as f:
                    left = ent["size"]
                    while left > 0:
                        n = min(CHUNK, left)
                        data = f.read(n)
                        if not data:
                            raise ConnectionError("文件读取提前结束")
                        tls.sendall(data)
                        left -= len(data)
            tls.sendall(struct.pack(">I", 0))   # EOF 帧
            send_msg(tls, {"ok": True})
        elif rec["mode"] == "speed":
            size = rec["size"]
            t0 = time.time()
            if rec["direction"] == "down":       # 服务端 → 控制端
                buf = _pattern_buf()
                sent = 0
                while sent < size:
                    n = min(CHUNK, size - sent)
                    tls.sendall(buf[:n] if n != CHUNK else buf)
                    sent += n
            else:                                 # 控制端 → 服务端
                left = size
                buf = bytearray(CHUNK)
                while left > 0:
                    want = min(CHUNK, left)
                    r = tls.recv_into(buf, want)
                    if r == 0:
                        raise ConnectionError("流中断")
                    left -= r
            send_msg(tls, {"ok": True, "bytes": size, "elapsed": time.time() - t0})
    except Exception as e:
        _log("数据连接异常 %s: %s" % (peer[0], e))
    finally:
        try:
            tls.close()
        except Exception:
            pass


def handle_conn(tls, peer, on_session_event=None):
    ip = peer[0]
    authenticated = False
    def event(kind):
        if on_session_event is not None:
            on_session_event(kind)
    try:
        tls.settimeout(30)
        first = recv_msg(tls)
        if "op" in first:  # ---------------- 控制连接 ----------------
            if first.get("op") != "auth1":
                return
            if not _auth_check_ip(ip):
                event("auth_locked")
                send_msg(tls, {"ok": False, "error": "失败次数过多，已临时锁定 %ds" % AUTH_FAIL_LOCK})
                return
            nc = bytes.fromhex(str(first.get("nc") or ""))
            cver = int(first.get("ver") or 0)
            if cver != PROTO_VER:
                # 两端协议不同（例如远程桌面帧格式变了）会表现成"连上了但画面出不来"，
                # 与其让人猜，不如直接拒绝并说清楚
                _log("拒绝连接 %s：客户端协议 v%s，服务端 v%d" % (ip, cver or "?", PROTO_VER))
                event("version_mismatch")
                send_msg(tls, {"ok": False,
                               "error": "控制端协议版本 v%s 与服务端 v%d 不一致，请把两端"
                                        "都更新为同一个 ratdesk.exe（服务端版本 v%s）"
                                        % (cver or "?", PROTO_VER, VERSION)})
                return
            salt = secrets.token_bytes(16)
            send_msg(tls, {"ok": True, "salt": salt.hex(), "ver": PROTO_VER})
            second = recv_msg(tls)
            if second.get("op") != "auth2":
                return
            password = SERVER_PASSWORD
            key = _derive_key(password, salt)
            proof_c = hmac.new(key, b"ratdesk-c" + nc + salt, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(proof_c, str(second.get("proof") or "")):
                _auth_fail(ip)
                time.sleep(0.6)
                event("auth_failed")
                send_msg(tls, {"ok": False, "error": "密码错误"})
                _log("认证失败 <- %s" % ip)
                return
            ops = ServerOps(Session(root=SERVER_ROOT), peer)
            proof_s = hmac.new(key, b"ratdesk-s" + salt + nc, hashlib.sha256).hexdigest()
            send_msg(tls, {"ok": True, "proof": proof_s,
                           "host": platform.node(), "user": getpass.getuser(),
                           "cwd": ops.sess.cwd, "ver": PROTO_VER, "app": VERSION})
            authenticated = True
            event("connected")
            tls.settimeout(1800)
            _log("已连接 %s (%s, 协议 v%s, 客户端 v%s)"
                 % (ip, getpass.getuser(), cver, first.get("app") or "?"))
            while True:
                msg = recv_msg(tls)
                op = str(msg.get("op") or "").lower()
                if op == "auth1" or op == "auth2":
                    continue
                if op == "bye":
                    send_msg(tls, {"ok": True})
                    return
                fn = OPS.get(op)
                if fn is None:
                    send_msg(tls, {"ok": False, "error": "未知操作: %s" % op})
                    continue
                if SERVER_NOEXEC and op in ("exec", "screen", "msg", "clip_get", "clip_set",
                                            "desktop", "desktop_begin"):
                    send_msg(tls, {"ok": False,
                                   "error": "被控端为纯文件模式(--no-exec)，该操作已禁用"})
                    continue
                if SERVER_RO and op in ("put_file", "put_batch", "mkdir", "mkdirs", "del"):
                    send_msg(tls, {"ok": False,
                                   "error": "被控端为只读模式(--read-only)，写入操作已禁用"})
                    continue
                t0 = time.time()
                try:
                    resp = fn(ops, msg)
                except FileNotFoundError as e:
                    resp = {"ok": False, "error": "找不到: %s" % e}
                except PermissionError as e:
                    resp = {"ok": False, "error": "权限不足: %s" % e}
                except Exception as e:
                    resp = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
                if resp.get("ok") and op in ("put_file", "put_end", "get_file", "exec"):
                    _log("%s <- %s (%.2fs)" % (op, ip, time.time() - t0))
                send_msg(tls, resp)
        else:  # ---------------- 数据连接 ----------------
            handle_data_conn(tls, peer, first)
    except (ConnectionError, ssl.SSLError, socket.timeout, OSError):
        pass
    except Exception as e:
        _log("连接异常 %s: %s" % (ip, e))
    finally:
        if authenticated:
            event("disconnected")
        try:
            tls.close()
        except Exception:
            pass


SERVER_PASSWORD = None
SERVER_ROOT = None
SERVER_NOEXEC = False
SERVER_RO = False
ALLOW_NETS = []


def serve(listen, port, password, root, relay=None, upnp=False, allow=None,
          no_exec=False, read_only=False, log_file=None, stop_event=None, on_ready=None,
          on_session_event=None, on_relay_state=None):
    global SERVER_PASSWORD, SERVER_ROOT, SERVER_NOEXEC, SERVER_RO, ALLOW_NETS, LOG_PATH
    SERVER_PASSWORD = password
    SERVER_ROOT = os.path.abspath(root) if root else None
    SERVER_NOEXEC = bool(no_exec)
    SERVER_RO = bool(read_only)
    if log_file:
        LOG_PATH = log_file
    import ipaddress
    for cidr in (allow or []):
        try:
            ALLOW_NETS.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError as e:
            print("无效的 --allow 条目 %r: %s" % (cidr, e), file=sys.stderr)
            sys.exit(2)

    cert_path, key_path, fp = ensure_server_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    try:
        ctx.num_tickets = 0   # 规避旧 OpenSSL TLS1.3 session ticket 导致的随机断连
    except (AttributeError, ValueError):
        pass

    ident = ident_from_fp(fp)

    if upnp:
        try:
            ext_ip, gw = upnp_map_port(port)
            _log("UPnP 已映射 %d 端口，公网IP: %s" % (port, ext_ip or "(未知，可用本机浏览器查出口IP)"))
            _log("公网直连地址: %s:%d" % (ext_ip, port) if ext_ip else "网关: %s" % gw)
        except Exception as e:
            _log("UPnP 映射失败: %s（可在路由器上手动做端口转发）" % e)

    if stop_event is not None and stop_event.is_set():
        return
    lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name == "nt":
        # Windows 的 SO_REUSEADDR 允许两个进程同时绑同一端口，双方互相抢连接，
        # 表现成"能连上但时灵时不灵"。用 SO_EXCLUSIVEADDRUSE 独占端口：
        # 端口已被占用时 bind 直接失败，给出明确提示。
        try:
            lsn.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        except (AttributeError, OSError):
            pass
    else:
        lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        lsn.bind((listen, port))
    except OSError as e:
        print("端口 %d 无法监听（%s）—— 很可能已经有一个 RatDesk 被控端在运行，"
              "请先关掉那个窗口再启动。" % (port, e), file=sys.stderr, flush=True)
        sys.exit(1)
    lsn.listen(16)

    print("=" * 62)
    print("RatDesk 服务端 v%s    端口: %d" % (VERSION, port))
    print("本机IP: %s" % ("  ".join(lan_ips())))
    print("本机ID(中继用): %s" % ident)
    if relay:
        print("已启用中继: %s（公网另一端可用 --id %s 连接本机）" % (relay, ident))
    if SERVER_ROOT:
        print("根目录限制(--root): %s" % SERVER_ROOT)
    if SERVER_NOEXEC:
        print("纯文件模式(--no-exec)：已禁用 exec/screen/msg/clip")
    if SERVER_RO:
        print("只读模式(--read-only)：已禁用 put/mkdir/del")
    if ALLOW_NETS:
        print("IP 白名单(--allow): %s" % ", ".join(str(n) for n in ALLOW_NETS))
    print("证书指纹(TOFU): %s" % fp_display(fp))
    print("被控端就绪。等待控制端连接……  Ctrl+C 退出")
    print("=" * 62, flush=True)

    lsn.settimeout(0.5)          # 便于检查停止标志（GUI 的"停止被控端"）
    def _handshake(raw, peer):
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.settimeout(30)
            tls = ctx.wrap_socket(raw, server_side=True)
        except Exception:
            # 静默：主机簿在线探测/端口扫描都是"连上即关"，没有 ClientHello，
            # 这类记录没有价值还刷屏。认证失败（=懂协议的尝试）仍然记日志。
            try:
                raw.close()
            except Exception:
                pass
            return
        handle_conn(tls, peer, on_session_event)

    try:
        if on_ready is not None and (stop_event is None or not stop_event.is_set()):
            on_ready(lsn.getsockname()[1], ident, lan_ips() if listen == "0.0.0.0" else [listen])
        if relay and (stop_event is None or not stop_event.is_set()):
            threading.Thread(target=_relay_target_loop,
                             args=(relay, ctx, ident, stop_event, on_relay_state, on_session_event),
                             daemon=True).start()
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                raw, peer = lsn.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            # accept 会把监听 socket 的超时继承给新连接；TLS 握手不能被 0.5s 掐断
            raw.settimeout(30)
            if ALLOW_NETS:
                import ipaddress
                try:
                    if not any(ipaddress.ip_address(peer[0]) in n for n in ALLOW_NETS):
                        _log("拒绝白名单外连接 %s" % peer[0])
                        raw.close()
                        continue
                except ValueError:
                    raw.close()
                    continue
            threading.Thread(target=_handshake, args=(raw, peer), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            lsn.close()
        except Exception:
            pass
        print("服务端已退出", flush=True)


# ---------------------------------------------------------------------------
# 传输层：直连 / 中继（公网穿透）
# ---------------------------------------------------------------------------

DEFAULT_RELAY_PORT = 47780


class RemoteError(Exception):
    pass


def client_ssl_ctx():
    if not getattr(client_ssl_ctx, "_ctx", None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        client_ssl_ctx._ctx = ctx
    return client_ssl_ctx._ctx


def pin_fingerprint(label, fp, trust):
    """TOFU 指纹固定：首次记录，之后不一致即拦截。"""
    os.makedirs(DATA_DIR, exist_ok=True)
    known = {}
    if os.path.exists(KNOWN_HOSTS):
        try:
            with open(KNOWN_HOSTS, "r", encoding="utf-8") as f:
                known = json.load(f)
        except Exception:
            known = {}
    if known.get(label) == fp:
        return
    if known.get(label):
        raise RemoteError("证书指纹与首次记录不一致（可能被中间人替换，或对端重装了系统）！\n"
                          "  记录: %s\n  当前: %s\n确认安全后可删除 %s 中该条目重试。"
                          % (fp_display(known[label]), fp_display(fp), KNOWN_HOSTS))
    print("首次连接 %s，对端证书指纹:" % label)
    print("  %s" % fp_display(fp))
    if not trust:
        try:
            ans = input("信任并记住该指纹? [y/N] ").strip().lower()
        except EOFError:
            raise RemoteError("非交互模式无法确认首次指纹 —— 请加 --trust 参数（信任并记录后，"
                              "后续连接无需再确认，指纹变化仍会拦截）")
        if ans not in ("y", "yes"):
            raise RemoteError("未信任该指纹，连接取消")
    known[label] = fp
    with open(KNOWN_HOSTS, "w", encoding="utf-8") as f:
        json.dump(known, f, indent=1)


def _tune_sock(raw):
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass


def _tls_client(raw, label, trust):
    """在原始 TCP 上做客户端 TLS 并校验/记录指纹。"""
    _tune_sock(raw)
    tls = client_ssl_ctx().wrap_socket(raw)
    fp = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
    try:
        pin_fingerprint(label, fp, trust)
        return tls
    except Exception:
        tls.close()
        raise


class DirectTransport:
    """直连：目标机 IP:端口（局域网 / 有公网IP或端口映射的环境）"""

    def __init__(self, host, port):
        self.host, self.port = host, port
        self.label = "%s:%d" % (host, port)
        self.mode = "direct"

    def open(self, trust):
        raw = socket.create_connection((self.host, self.port), timeout=15)
        return _tls_client(raw, self.label, trust)


def _parse_relay(addr):
    """'host[:port[:password]]' → (host, port, password 或 None)。密码里不能带冒号。"""
    parts = str(addr).split(":")
    host = parts[0]
    port = int(parts[1]) if len(parts) > 1 and parts[1].strip() else DEFAULT_RELAY_PORT
    pw = parts[2] if len(parts) > 2 and parts[2] else None
    return host, port, pw


def _relay_auth(password, role, session, ident=""):
    """中继握手认证：HMAC(中继密码, role|session|id)。中继只见到摘要，收不到密码。"""
    if not password:
        return ""
    msg = "|".join([role, str(session), str(ident)]).encode("utf-8")
    return hmac.new(password.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _relay_auth_ok(password, msg):
    if not password:
        return True
    want = _relay_auth(password, msg.get("role") or "",
                       msg.get("session") or "", msg.get("id") or "")
    return hmac.compare_digest(str(msg.get("auth") or ""), want)


class RelayTransport:
    """中继：经公网中继服务器按目标机ID转发。

    TLS 在控制端与被控端之间端到端建立，中继只转发密文，看不到内容。
    中继自身另有一道密码（HMAC 摘要握手），防止公网上不相干的机器白嫖中继。
    """

    def __init__(self, relay, ident):
        self.ident = str(ident).upper().strip()
        self.relay_host, self.relay_port, self.relay_pw = _parse_relay(relay)
        self.label = "relay:%s@%s:%d" % (self.ident, self.relay_host, self.relay_port)
        self.mode = "relay"

    def open(self, trust):
        raw = socket.create_connection((self.relay_host, self.relay_port), timeout=15)
        sess = secrets.token_hex(8)
        raw.sendall((json.dumps({
            "role": "client", "id": self.ident, "session": sess,
            "auth": _relay_auth(self.relay_pw, "client", sess, self.ident)}) + "\n").encode("utf-8"))
        try:
            r = json.loads(_readline(raw))
        except Exception:
            raise RemoteError("中继响应异常")
        if not r.get("ok"):
            raise RemoteError("中继连接失败: %s" % r.get("error", "未知"))
        return _tls_client(raw, self.label, trust)


def _readline(sock):
    buf = bytearray()
    while len(buf) < 65536:
        b = sock.recv(1)
        if not b:
            raise ConnectionError("连接被关闭")
        if b == b"\n":
            return bytes(buf).decode("utf-8")
        buf += b
    raise ValueError("行过长")


def host_probe(it, timeout=2.5):
    """探测主机簿里一台主机是否在线（不动服务、不留连接）。

    直连：TCP 握上即在线（serve 在监听）。
    中继：问中继该 ID 的目标机是否注册着（ping 角色，不触发拨号）。
    认证失败按离线处理——探测方拿不到中继就等于不可达。
    """
    try:
        if it.get("mode", "direct") == "relay":
            h, p, pw = _parse_relay(it.get("relay") or "")
            if not h:
                return False
            ident = (it.get("ident") or "").upper()
            s = socket.create_connection((h, p), timeout=timeout)
            s.sendall((json.dumps({"role": "ping", "id": ident,
                                   "auth": _relay_auth(pw, "ping", "", ident)})
                       + "\n").encode("utf-8"))
            r = json.loads(_readline(s))
            s.close()
            return bool(r.get("ok") and r.get("online"))
        host = it.get("host") or ""
        if not host:
            return False
        s = socket.create_connection((host, int(it.get("port") or DEFAULT_PORT)),
                                     timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def ident_from_fp(fp):
    """由证书指纹派生稳定的 6 位目标机ID。"""
    return hashlib.sha256(("ratdesk-id:" + fp).encode("utf-8")).hexdigest()[:6].upper()


# ---- 中继服务器（部署在有公网IP的 VPS 上） ----

def relay_server(listen="0.0.0.0", port=DEFAULT_RELAY_PORT, password=None, stop_event=None, on_ready=None):
    targets = {}
    sessions = {}
    tlock, slock = threading.Lock(), threading.Lock()

    def bridge(a, b, tag):
        for s in (a, b):
            try:
                s.settimeout(None)   # 桥接后必须阻塞读，避免空闲会话被超时掐断
            except OSError:
                pass

        def pump(x, y):
            try:
                while True:
                    d = x.recv(65536)
                    if not d:
                        break
                    y.sendall(d)
            except OSError:
                pass
            finally:
                for s in (x, y):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        s.close()
                    except OSError:
                        pass
        t1 = threading.Thread(target=pump, args=(a, b), daemon=True)
        t2 = threading.Thread(target=pump, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        _log("中继: 会话结束 %s" % tag)

    def reaper():
        while True:
            time.sleep(5)
            now = time.time()
            with slock:
                dead = [k for k, v in sessions.items() if v["deadline"] < now]
                for k in dead:
                    sessions.pop(k, None)
            for k in dead:
                _log("中继: 会话超时 %s" % k)

    def _reject(sock, why):
        try:
            sock.sendall((json.dumps({"ok": False, "error": why}) + "\n").encode("utf-8"))
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass

    def handle(sock):
        sock.settimeout(90)
        try:
            msg = json.loads(_readline(sock))
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            return
        role = msg.get("role")
        if not _relay_auth_ok(password, msg):
            _log("中继: 认证失败 (%s)" % (role or "?"))
            _reject(sock, "relay auth failed")
            return
        try:
            if role == "target":
                ident = str(msg.get("id") or "")
                if not ident:
                    sock.sendall(b'{"ok":false,"error":"missing id"}\n')
                    sock.close()
                    return
                with tlock:
                    if ident in targets:
                        sock.sendall(b'{"ok":false,"error":"id already online"}\n')
                        sock.close()
                        return
                    targets[ident] = sock
                _log("中继: 目标机上线 %s" % ident)
                sock.settimeout(None)
                f = sock.makefile("rb")
                try:
                    for line in f:
                        try:
                            m2 = json.loads(line)
                        except Exception:
                            continue
                        if m2.get("op") == "dial":
                            _log("中继: %s 新会话 %s" % (ident, m2.get("session")))
                            # 转发由 dial 连接自行桥接；这里无需动作
                except Exception:
                    pass
                finally:
                    with tlock:
                        if targets.get(ident) is sock:
                            del targets[ident]
                    _log("中继: 目标机下线 %s" % ident)
                    try:
                        sock.close()
                    except Exception:
                        pass
            elif role == "dial":
                sess = str(msg.get("session") or "")
                with slock:
                    rec = sessions.pop(sess, None)
                if rec:
                    bridge(sock, rec["client"], sess)
                else:
                    sock.close()
            elif role == "ping":
                # 在线状态探测（主机簿轮询用）：只回答该 ID 是否在线，不触发拨号
                ident = str(msg.get("id") or "")
                with tlock:
                    online = ident in targets
                sock.sendall((json.dumps({"ok": True, "online": bool(online)})
                              + "\n").encode("utf-8"))
                sock.close()
            elif role == "client":
                ident = str(msg.get("id") or "")
                sess = str(msg.get("session") or "")
                with tlock:
                    tgt = targets.get(ident)
                if not tgt:
                    sock.sendall(b'{"ok":false,"error":"target offline"}\n')
                    sock.close()
                    return
                sock.sendall(b'{"ok":true}\n')
                sock.settimeout(None)
                with slock:
                    sessions[sess] = {"client": sock, "deadline": time.time() + 15}
                try:
                    tgt.sendall((json.dumps({"op": "dial", "session": sess}) + "\n").encode("utf-8"))
                except OSError:
                    with slock:
                        sessions.pop(sess, None)
                    try:
                        sock.close()
                    except Exception:
                        pass
            else:
                sock.close()
        except Exception as e:
            _log("中继: 连接异常 %s" % e)
            try:
                sock.close()
            except Exception:
                pass

    threading.Thread(target=reaper, daemon=True).start()
    lsn = socket.socket()
    lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        lsn.bind((listen, port))
    except OSError as e:
        print("中继端口监听失败 %s:%d — %s" % (listen, port, e), file=sys.stderr)
        sys.exit(1)
    lsn.listen(32)
    print("=" * 62)
    print("RatDesk 中继服务器 v%s   端口: %d" % (VERSION, port))
    if password:
        print("中继密码认证: 已启用")
    else:
        print("中继密码认证: 未启用（--insecure-relay 显式确认）")
        print("  警告：任何知道地址的机器都能使用本中继；仅限隔离内网测试！")
    print("被控端用 --relay 指向本机注册；控制端用 --relay + --id 连接。")
    print("注意：本机只转发 TLS 密文，无法看到会话内容。Ctrl+C 退出。")
    print("=" * 62, flush=True)
    if stop_event is not None:
        lsn.settimeout(0.5)
    try:
        if on_ready is not None:
            on_ready(lsn.getsockname()[1])
        while stop_event is None or not stop_event.is_set():
            try:
                raw, peer = lsn.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(raw,), daemon=True).start()
    except KeyboardInterrupt:
        print("\n中继服务器退出")
    finally:
        lsn.close()


def _relay_target_loop(relay_addr, ctx, ident, stop_event=None, on_state=None, on_session_event=None):
    h, rp, rpw = _parse_relay(relay_addr)
    stop = stop_event or threading.Event()
    def state(value):
        if on_state is not None and not stop.is_set():
            on_state(value)
    while not stop.is_set():
        state("connecting")
        try:
            with socket.create_connection((h, rp), timeout=15) as s:
                s.sendall((json.dumps({"role": "target", "id": ident,
                                       "auth": _relay_auth(rpw, "target", "", ident)})
                           + "\n").encode("utf-8"))
                # Legacy relays don't ACK registration. Confirm via their existing ping role.
                if on_state is not None:
                    import select
                    deadline = time.monotonic() + 5
                    while not stop.is_set() and time.monotonic() < deadline:
                        if select.select([s], [], [], 0.15)[0]:
                            break
                        if host_probe({"mode":"relay","relay":relay_addr,"ident":ident}, timeout=1):
                            state("ready")
                            break
                    else:
                        state("offline")
                s.settimeout(None)
                _log("已连接中继 %s:%d" % (h, rp))
                with s.makefile("rb") as f:
                    for line in f:
                        if stop.is_set():
                            break
                        try:
                            m = json.loads(line)
                        except (ValueError, TypeError):
                            continue
                        if m.get("ok") is False:
                            break
                        if m.get("op") == "dial":
                            state("ready")
                            threading.Thread(target=_relay_dial,
                                args=(h,rp,rpw,ctx,str(m.get("session")),on_session_event),daemon=True).start()
        except OSError as e:
            _log("中继连接失败: %s" % type(e).__name__)
        state("offline")
        if stop.wait(10):
            return


def _relay_dial(h, p, rpw, ctx, sess, on_session_event=None):
    try:
        raw = socket.create_connection((h, p), timeout=15)
        raw.sendall((json.dumps({"role": "dial", "session": sess,
                                  "auth": _relay_auth(rpw, "dial", sess)})
                     + "\n").encode("utf-8"))
        tls = ctx.wrap_socket(raw, server_side=True)
    except Exception as e:
        _log("中继拨入失败: %s" % e)
        return
    handle_conn(tls, ("relay", 0), on_session_event)


# ---- UPnP 自动端口映射（供公网直接访问） ----

def _default_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return lan_ips()[0]


def _upnp_discover(timeout=3.0):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           "MAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n").encode("ascii")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(timeout)
    found = []
    seen = set()
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _addr = s.recvfrom(4096)
                text = data.decode("utf-8", "replace")
                for ln in text.splitlines():
                    if ln.lower().startswith("location:"):
                        loc = ln.split(":", 1)[1].strip()
                        if loc and loc not in seen:
                            seen.add(loc)
                            found.append(loc)
            except socket.timeout:
                break
    finally:
        s.close()
    return found


def _upnp_services(location):
    """从设备描述 XML 中取 (serviceType, controlURL) 列表。"""
    try:
        with urllib.request.urlopen(location, timeout=5) as r:
            xml = r.read().decode("utf-8", "replace")
    except Exception:
        return []
    base = urllib.parse.urlparse(location)
    base_url = "%s://%s" % (base.scheme, base.netloc)
    out = []
    for m in re.finditer(r"<service>(.*?)</service>", xml, re.S):
        svc = m.group(1)
        if re.search(r"WAN(IP|PPP)Connection", svc):
            st = re.search(r"<serviceType>(.*?)</serviceType>", svc, re.S)
            cu = re.search(r"<controlURL>(.*?)</controlURL>", svc, re.S)
            if st and cu:
                out.append((st.group(1).strip(),
                            urllib.parse.urljoin(base_url, cu.group(1).strip())))
    return out


def _upnp_soap(control_url, service_type, action, args_xml):
    body = (("<?xml version=\"1.0\"?>"
             "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\""
             " SOAP-ENV:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
             "<SOAP-ENV:Body><m:%s xmlns:m=\"%s\">%s</m:%s></SOAP-ENV:Body>"
             "</SOAP-ENV:Envelope>") % (action, service_type, args_xml, action)).encode("utf-8")
    req = urllib.request.Request(control_url, data=body, method="POST")
    req.add_header("Content-Type", "text/xml; charset=\"utf-8\"")
    req.add_header("SOAPACTION", '"%s#%s"' % (service_type, action))
    with urllib.request.urlopen(req, timeout=6) as r:
        return r.read()


def upnp_map_port(port, enable=True):
    """UPnP 增/删端口映射。返回 (公网IP或'', 网关描述)。失败抛异常。"""
    for loc in _upnp_discover():
        for st, cu in _upnp_services(loc):
            try:
                ext_ip = ""
                if enable:
                    try:
                        resp = _upnp_soap(cu, st, "GetExternalIPAddress", "")
                        m = re.search(r"<NewExternalIPAddress>(.*?)</NewExternalIPAddress>",
                                      resp.decode("utf-8", "replace"))
                        ext_ip = m.group(1) if m else ""
                    except Exception:
                        pass
                    args = ("<NewRemoteHost></NewRemoteHost>"
                            "<NewExternalPort>%d</NewExternalPort>"
                            "<NewProtocol>TCP</NewProtocol>"
                            "<NewInternalPort>%d</NewInternalPort>"
                            "<NewInternalClient>%s</NewInternalClient>"
                            "<NewEnabled>1</NewEnabled>"
                            "<NewPortMappingDescription>RatDesk</NewPortMappingDescription>"
                            "<NewLeaseDuration>0</NewLeaseDuration>") % (port, port, _default_local_ip())
                    _upnp_soap(cu, st, "AddPortMapping", args)
                else:
                    args = ("<NewRemoteHost></NewRemoteHost>"
                            "<NewExternalPort>%d</NewExternalPort>"
                            "<NewProtocol>TCP</NewProtocol>") % port
                    _upnp_soap(cu, st, "DeletePortMapping", args)
                return ext_ip, "%s @ %s" % (st, cu)
            except Exception:
                continue
    raise RuntimeError("未发现支持 UPnP 的路由器，或映射被路由器拒绝")


def wake_wol(mac):
    """Wake-on-LAN：向本机局域网广播唤醒包。"""
    hexs = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(hexs) != 12:
        raise ValueError("MAC 格式应为 AA-BB-CC-DD-EE-FF")
    pkt = b"\xff" * 6 + bytes.fromhex(hexs) * 16
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        for addr in ("255.255.255.255", "<broadcast>"):
            for port in (7, 9):
                try:
                    s.sendto(pkt, (addr, port))
                except OSError:
                    pass
    finally:
        s.close()


# ---------------------------------------------------------------------------
# 远程桌面（被控端）：GDI 抓屏 + SendInput 键鼠注入（纯 ctypes，零依赖）
#
# 管线（参考 Sunshine/Moonlight 的"变化驱动 + 分包流水线"思路）：
#   DIB 双缓冲抓屏（零拷贝、全程 BGRX 不做色彩转换）
#   → 64px 瓦片差分并合并成变化矩形（静止画面不出帧）
#   → 矩形像素按块并行 zlib，压完一块发一块（无 JSON/base64 开销）
#   → 画面活跃时连续抓屏，输入事件即时唤醒，输入之后追帧不受帧率上限约束
#
# 已知下限（本机实测）：GDI BitBlt 抓一屏恒定 16~18ms，与分辨率/CPU 无关 —— 是在等桌面
# 合成器的垂直同步节拍。Sunshine 用 DXGI Desktop Duplication 绕开它（新帧一出就通知），
# 但该接口在部分环境下不可用（实测某机器上 IDXGIOutput1 未实现，DuplicateOutput 返回
# DXGI_ERROR_INVALID_CALL），故保留 GDI 为唯一实现。
#
# 数据通道（desktop token）：
#   stream 连接：服务端 → 控制端。每个消息都是 [u32 长度][负载]，按负载首字节区分：
#     '{'  JSON 消息：{"op":"cursor"|"clip", ...}
#     0x02 帧头：u16 sw u16 sh | u8 flags(bit0 全帧) u8 scale | u16 nrect
#               | nrect × (u16 x u16 y u16 w u16 h) | u32 nchunk u32 raw_total
#     帧头之后紧跟 nchunk 个数据消息：u32 comp_len | u32 raw_len | 数据
#               （comp_len == raw_len 表示这一块没压缩；各块 zlib 流相互独立）
#   input 连接：控制端 → 服务端，JSON 消息（mm/md/mu/wh/kd/ku/quality/resync/…）
# ---------------------------------------------------------------------------

TILE = 64                         # 差异检测粒度（像素）
DESKTOP_FPS_MAX = 60
_DESKTOP_CHUNK = 128 * 1024       # 压缩/传输的分块大小：越小流水线重叠得越充分
_DESKTOP_SYNC_MAX = 192 * 1024    # 不超过这个大小的帧同步压缩，不走线程池
_JPEG_MIN_RAW = 96 * 1024         # 变化区超过 ~96KB 时改用原生 JPEG（局部小变动继续无损锐利）
_DEBUG_DT = os.environ.get("RATDESK_DEBUG") == "dt"     # 诊断：把每一帧的调度细节打到 stderr
_VIEW_DBG = os.environ.get("RATDESK_DEBUG") == "paint"  # 诊断：控制端画面渲染路径（排黑帧用）
QUALITY_PRESETS = {               # 画质档 → (分辨率缩放倍数, 帧率上限, zlib 级别)
    "auto":   (1, DESKTOP_FPS_MAX, 1),
    "fluent": (2, DESKTOP_FPS_MAX, 1),   # 流畅：半分辨率，带宽/耗时约 1/4
    "hd":     (1, DESKTOP_FPS_MAX, 1),   # 高清：原始分辨率
    "eco":    (2, 15, 6),                # 省流：公网/中继
}
_JPEG_QUALITY = {"auto": 76, "hd": 84, "fluent": 66, "eco": 48}
DESKTOP_FPS_DEF = DESKTOP_FPS_MAX  # 兼容旧参数名

_DESKTOP_OK = os.name == "nt"
_JPEG_OK = False


def _init_gdip_jpeg():
    """Windows 原生 GDI+ 零依赖 JPEG 编解码器（支持子矩形零拷贝直出）。"""
    global _JPEG_OK
    if not _DESKTOP_OK:
        return None
    try:
        import ctypes as ct
        from ctypes import wintypes as wt
        gdip = ct.windll.gdiplus
        ole32 = ct.windll.ole32
        k32 = ct.windll.kernel32

        class _SI(ct.Structure):
            _fields_ = [("GdiplusVersion", ct.c_uint32), ("DebugEventCallback", ct.c_void_p),
                        ("SuppressBackgroundThread", wt.BOOL), ("SuppressExternalCodecs", wt.BOOL)]

        class _GUID(ct.Structure):
            _fields_ = [("Data1", ct.c_ulong), ("Data2", ct.c_ushort),
                        ("Data3", ct.c_ushort), ("Data4", ct.c_ubyte * 8)]

        class _EP(ct.Structure):
            _fields_ = [("Guid", _GUID), ("NumberOfValues", ct.c_ulong),
                        ("Type", ct.c_ulong), ("Value", ct.c_void_p)]

        class _EPs(ct.Structure):
            _fields_ = [("Count", ct.c_uint), ("Parameter", _EP * 1)]

        class _Rect(ct.Structure):
            _fields_ = [("X", ct.c_int), ("Y", ct.c_int), ("Width", ct.c_int), ("Height", ct.c_int)]

        class _BD(ct.Structure):
            _fields_ = [("Width", ct.c_uint), ("Height", ct.c_uint), ("Stride", ct.c_int),
                        ("PixelFormat", ct.c_int), ("Scan0", ct.c_void_p), ("Reserved", ct.c_void_p)]

        tok = ct.c_void_p()
        si = _SI(1, None, False, False)
        if gdip.GdiplusStartup(ct.byref(tok), ct.byref(si), None) != 0:
            return None
        gdip.GdipCreateBitmapFromScan0.argtypes = [ct.c_int, ct.c_int, ct.c_int, ct.c_int,
                                                   ct.c_void_p, ct.POINTER(ct.c_void_p)]
        gdip.GdipSaveImageToStream.argtypes = [ct.c_void_p, ct.c_void_p,
                                               ct.POINTER(_GUID), ct.c_void_p]
        gdip.GdipCreateBitmapFromStream.argtypes = [ct.c_void_p, ct.POINTER(ct.c_void_p)]
        gdip.GdipBitmapLockBits.argtypes = [ct.c_void_p, ct.POINTER(_Rect), ct.c_uint,
                                            ct.c_int, ct.POINTER(_BD)]
        gdip.GdipBitmapUnlockBits.argtypes = [ct.c_void_p, ct.POINTER(_BD)]
        gdip.GdipDisposeImage.argtypes = [ct.c_void_p]
        ole32.CreateStreamOnHGlobal.argtypes = [ct.c_void_p, wt.BOOL, ct.POINTER(ct.c_void_p)]
        ole32.GetHGlobalFromStream.argtypes = [ct.c_void_p, ct.POINTER(ct.c_void_p)]
        k32.GlobalAlloc.restype = ct.c_void_p
        k32.GlobalAlloc.argtypes = [wt.UINT, ct.c_size_t]
        k32.GlobalLock.restype = ct.c_void_p
        k32.GlobalLock.argtypes = [ct.c_void_p]
        k32.GlobalUnlock.argtypes = [ct.c_void_p]

        clsid_jpg = _GUID(0x557CF401, 0x1A04, 0x11D3,
                          (ct.c_ubyte * 8)(0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E))
        enc_qual = _GUID(0x1D5BE4B5, 0xFA4A, 0x452D,
                         (ct.c_ubyte * 8)(0x9C, 0xDD, 0x5D, 0xB3, 0x51, 0x05, 0xE7, 0xEB))
        seek_t = ct.WINFUNCTYPE(ct.c_long, ct.c_void_p, ct.c_int64, ct.c_uint32, ct.POINTER(ct.c_uint64))
        rel_t = ct.WINFUNCTYPE(ct.c_ulong, ct.c_void_p)

        def encode_rect(cur_buf, stride, x, y, w, h, quality=76):
            bmp = ct.c_void_p()
            stm = ct.c_void_p()
            try:
                base = ct.addressof(cur_buf) + y * stride + x * 4
                if gdip.GdipCreateBitmapFromScan0(w, h, stride, 0x22009, base, ct.byref(bmp)) != 0:
                    return None
                if ole32.CreateStreamOnHGlobal(None, True, ct.byref(stm)) != 0:
                    return None
                qv = ct.c_ulong(max(25, min(95, int(quality))))
                ep = _EPs()
                ep.Count = 1
                ep.Parameter[0].Guid = enc_qual
                ep.Parameter[0].NumberOfValues = 1
                ep.Parameter[0].Type = 4
                ep.Parameter[0].Value = ct.addressof(qv)
                if gdip.GdipSaveImageToStream(bmp, stm, ct.byref(clsid_jpg), ct.byref(ep)) != 0:
                    return None
                hg = ct.c_void_p()
                if ole32.GetHGlobalFromStream(stm, ct.byref(hg)) != 0:
                    return None
                vtbl = ct.cast(ct.cast(stm, ct.POINTER(ct.c_void_p))[0], ct.POINTER(ct.c_void_p))
                pos = ct.c_uint64(0)
                seek_t(vtbl[5])(stm, 0, 1, ct.byref(pos))
                if pos.value <= 0:
                    return None
                ptr = k32.GlobalLock(hg)
                if not ptr:
                    return None
                try:
                    return ct.string_at(ptr, pos.value)
                finally:
                    k32.GlobalUnlock(hg)
            finally:
                if bmp.value:
                    gdip.GdipDisposeImage(bmp)
                if stm.value:
                    vtbl = ct.cast(ct.cast(stm, ct.POINTER(ct.c_void_p))[0], ct.POINTER(ct.c_void_p))
                    rel_t(vtbl[2])(stm)

        def decode_bgrx(jpg_bytes, expect_w, expect_h):
            n = len(jpg_bytes)
            hg = k32.GlobalAlloc(0x0002, n)
            if not hg:
                return None
            ptr = k32.GlobalLock(hg)
            if not ptr:
                return None
            ct.memmove(ptr, jpg_bytes, n)
            k32.GlobalUnlock(hg)
            stm = ct.c_void_p()
            bmp = ct.c_void_p()
            try:
                if ole32.CreateStreamOnHGlobal(hg, True, ct.byref(stm)) != 0:
                    return None
                if gdip.GdipCreateBitmapFromStream(stm, ct.byref(bmp)) != 0:
                    return None
                rc = _Rect(0, 0, expect_w, expect_h)
                bd = _BD()
                if gdip.GdipBitmapLockBits(bmp, ct.byref(rc), 1, 0x22009, ct.byref(bd)) != 0:
                    return None
                try:
                    row_bytes = expect_w * 4
                    if bd.Stride == row_bytes:
                        return ct.string_at(bd.Scan0, row_bytes * expect_h)
                    out = bytearray(row_bytes * expect_h)
                    for yy in range(expect_h):
                        out[yy * row_bytes:(yy + 1) * row_bytes] = ct.string_at(
                            bd.Scan0 + yy * bd.Stride, row_bytes)
                    return bytes(out)
                finally:
                    gdip.GdipBitmapUnlockBits(bmp, ct.byref(bd))
            finally:
                if bmp.value:
                    gdip.GdipDisposeImage(bmp)
                if stm.value:
                    vtbl = ct.cast(ct.cast(stm, ct.POINTER(ct.c_void_p))[0], ct.POINTER(ct.c_void_p))
                    rel_t(vtbl[2])(stm)

        _JPEG_OK = True
        return tok, encode_rect, decode_bgrx
    except Exception:
        _JPEG_OK = False
        return None


_GDIP_JPEG = _init_gdip_jpeg()


def _probe_x11():
    """探测 Linux 的 X11 图形会话（XWayland 也能用）。

    返回可用的 libX11 句柄；无 DISPLAY / 无 X 服务 / 非 Linux → None，
    此时 CLI 模式（文件/命令/中继）照常，仅桌面类操作明确报错。
    """
    if os.name == "nt" or not sys.platform.startswith("linux"):
        return None
    try:
        import ctypes
        x11 = ctypes.CDLL("libX11.so.6")
        x11.XOpenDisplay.restype = ctypes.c_void_p
        x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        d = x11.XOpenDisplay(None)
        if not d:
            return None
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
        x11.XCloseDisplay(d)
        return x11
    except Exception:
        return None


_X11 = _probe_x11()
_X11_OK = _X11 is not None

if _DESKTOP_OK:
    import ctypes as _ct
    from ctypes import wintypes as _wt

    _user32 = _ct.windll.user32
    _gdi32 = _ct.windll.gdi32

    class _BMIH(_ct.Structure):
        _fields_ = [("biSize", _wt.DWORD), ("biWidth", _wt.LONG), ("biHeight", _wt.LONG),
                    ("biPlanes", _wt.WORD), ("biBitCount", _wt.WORD),
                    ("biCompression", _wt.DWORD), ("biSizeImage", _wt.DWORD),
                    ("biXPelsPerMeter", _wt.LONG), ("biYPelsPerMeter", _wt.LONG),
                    ("biClrUsed", _wt.DWORD), ("biClrImportant", _wt.DWORD)]

    class _MI(_ct.Structure):
        _fields_ = [("dx", _wt.LONG), ("dy", _wt.LONG), ("mouseData", _wt.DWORD),
                    ("dwFlags", _wt.DWORD), ("time", _wt.DWORD),
                    ("dwExtraInfo", _wt.WPARAM)]

    class _KI(_ct.Structure):
        _fields_ = [("wVk", _wt.WORD), ("wScan", _wt.WORD), ("dwFlags", _wt.DWORD),
                    ("time", _wt.DWORD), ("dwExtraInfo", _wt.WPARAM)]

    class _IU(_ct.Union):
        _fields_ = [("mi", _MI), ("ki", _KI)]

    class _INPUT(_ct.Structure):
        _fields_ = [("type", _wt.DWORD), ("u", _IU)]

    # 这些 VK 需带 KEYEVENTF_EXTENDEDKEY（含左右 Win、Menu、右 Ctrl/Alt、导航与小键盘 /）
    _EXT_KEYS = {33, 34, 35, 36, 37, 38, 39, 40, 44, 45, 46, 91, 92, 93, 111, 144, 163, 165}

    # ---- 64 位下句柄/指针必须显式声明类型，否则会被截断成 32 位 ----
    _VP = _ct.c_void_p
    _kernel32 = _ct.windll.kernel32
    _user32.GetDC.restype = _VP
    _user32.GetDC.argtypes = [_VP]
    _user32.ReleaseDC.argtypes = [_VP, _VP]
    _user32.SendInput.argtypes = [_wt.UINT, _ct.c_void_p, _ct.c_int]
    _user32.MapVirtualKeyW.restype = _wt.UINT
    _user32.MapVirtualKeyW.argtypes = [_wt.UINT, _wt.UINT]
    _gdi32.CreateCompatibleDC.restype = _VP
    _gdi32.CreateCompatibleDC.argtypes = [_VP]
    _gdi32.CreateDIBSection.restype = _VP
    _gdi32.CreateDIBSection.argtypes = [_VP, _ct.c_void_p, _wt.UINT, _ct.POINTER(_VP), _VP, _wt.DWORD]
    _gdi32.SelectObject.restype = _VP
    _gdi32.SelectObject.argtypes = [_VP, _VP]
    _gdi32.BitBlt.argtypes = [_VP, _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int, _VP,
                              _ct.c_int, _ct.c_int, _wt.DWORD]
    _gdi32.StretchBlt.argtypes = _gdi32.BitBlt.argtypes + [_ct.c_int, _ct.c_int]
    _gdi32.SetStretchBltMode.argtypes = [_VP, _ct.c_int]
    _gdi32.DeleteObject.argtypes = [_VP]
    _gdi32.DeleteDC.argtypes = [_VP]

    # ---- 共享抓屏缓存：多个桌面会话并发时，屏幕 BitBlt 只做一次 ----
    # GDI 的屏幕 BitBlt 要等合成器节拍（约 16ms）；两个会话各自抓屏会在驱动层
    # 串行化，互相拖慢（实测单会话 15ms → 双会话 39ms，两端帧率都掉一半）。
    # 做法：整屏真抓 16ms 一次进共享 DIB；各会话从共享 DIB 做内存→内存的
    # BitBlt/StretchBlt（纯内存操作，不等节拍，约 1~3ms），互不挤占。
    _SHARED_GRAB = {"lock": threading.Lock(), "md": None, "hdib": None,
                    "arr": None, "w": 0, "h": 0, "t": 0.0, "ok_src": None}

    def _shared_grab_refresh(self, vw, vh):
        """确保共享 DIB 里有 12ms 内的整屏帧。失败返回 None（调用方走老路径）。"""
        sg = _SHARED_GRAB
        with sg["lock"]:
            now = time.perf_counter()
            if sg["hdib"] is None or sg["w"] != vw or sg["h"] != vh:
                if sg["hdib"]:
                    try:
                        _gdi32.DeleteObject(sg["hdib"])
                        _gdi32.DeleteDC(sg["md"])
                    except Exception:
                        pass
                    sg["hdib"] = None
                hdc = self._screen_dc()
                md = _gdi32.CreateCompatibleDC(hdc)
                bmi = _BMIH()
                bmi.biSize = _ct.sizeof(_BMIH)
                bmi.biWidth, bmi.biHeight = vw, -vh
                bmi.biPlanes, bmi.biBitCount = 1, 32
                bits = _VP()
                hdib = _gdi32.CreateDIBSection(hdc, _ct.byref(bmi), 0,
                                               _ct.byref(bits), None, 0)
                if not hdib or not bits.value:
                    if hdib:
                        _gdi32.DeleteObject(hdib)
                    _gdi32.DeleteDC(md)
                    return None
                _gdi32.SelectObject(md, hdib)
                sg.update(md=md, hdib=hdib, arr=None, w=vw, h=vh, t=0.0)
            if now - sg["t"] > 0.006:
                ok = 0
                src = None
                hdc = self._screen_dc()
                if hdc:
                    ok = _gdi32.BitBlt(sg["md"], 0, 0, vw, vh, hdc, 0, 0, 0x00CC0020)
                    src = "BitBlt"
                if not ok:
                    desk = _user32.GetDesktopWindow()
                    alt = _user32.GetDC(desk) if desk else None
                    if alt:
                        try:
                            ok = _gdi32.BitBlt(sg["md"], 0, 0, vw, vh, alt, 0, 0, 0x00CC0020)
                            src = "BitBlt/桌面DC"
                        finally:
                            try:
                                _user32.ReleaseDC(desk, alt)
                            except Exception:
                                pass
                if not ok:
                    try:
                        if _user32.PrintWindow(_user32.GetDesktopWindow(), sg["md"], 2):
                            ok, src = 1, "PrintWindow"
                    except Exception:
                        pass
                if ok:
                    sg["t"] = now
                    if src != sg["ok_src"]:
                        sg["ok_src"] = src
                        _log("共享抓屏: %s %dx%d" % (src, vw, vh))
                else:
                    return None
            return sg

    class _Grabber:
        """GDI 抓屏：DIB section 直读（省掉 GetDIBits 的二次拷贝）。

        两块 DIB 轮换充当 cur/prev，差分直接在显存映射上做，每帧零分配、零拷贝。
        缓冲以 ctypes 数组暴露：它的切片比较走 memcmp（1080 行约 1ms）。
        注意不能用 memoryview —— 它即使相等也逐元素比较，同样 1080 行要 30ms 以上。
        输出 BGRX（32bpp，Windows 原生布局），整条管线不做色彩转换。
        """

        def __init__(self):
            self._hdc = None
            self._pair = None          # [(md, hdib, ctypes 数组), ...]
            self._key = None           # (sw, sh)
            self._cur = 0
            self._valid = False        # 另一块 DIB 里的上一帧是否可用

        def _screen_dc(self):
            """屏幕 DC。GetDC(NULL) 不可用时回退到桌面窗口的 DC。"""
            if not self._hdc:
                self._hdc = _user32.GetDC(None)
                self._hdc_src = "screen"
                if not self._hdc:
                    self._hdc = _user32.GetDC(_user32.GetDesktopWindow())
                    self._hdc_src = "desktop-window"
            return self._hdc

        def _release(self):
            for md, hdib, _mv in self._pair or []:
                try:
                    _gdi32.DeleteObject(hdib)
                    _gdi32.DeleteDC(md)
                except Exception:
                    pass
            self._pair = None

        def _make_pair(self, sw, sh):
            hdc = self._screen_dc()
            pair = []
            for _ in range(2):
                md = _gdi32.CreateCompatibleDC(hdc)
                bmi = _BMIH()
                bmi.biSize = _ct.sizeof(_BMIH)
                bmi.biWidth, bmi.biHeight = sw, -sh      # 负高度 = 自顶向下
                bmi.biPlanes, bmi.biBitCount = 1, 32
                bits = _VP()
                hdib = _gdi32.CreateDIBSection(hdc, _ct.byref(bmi), 0, _ct.byref(bits), None, 0)
                if not hdib or not bits.value:
                    raise OSError("CreateDIBSection 失败（%dx%d）" % (sw, sh))
                if not _gdi32.SelectObject(md, hdib):
                    raise OSError("SelectObject(DIB) 失败")
                pair.append((md, hdib, (_ct.c_char * (sw * sh * 4)).from_address(bits.value)))
            return pair

        def close(self):
            """释放 DIB 与 DC。每个远程桌面会话结束必须调用，否则每次泄漏约 40MB。"""
            self._release()
            if self._hdc:
                try:
                    _user32.ReleaseDC(None, self._hdc)
                except Exception:
                    pass
                self._hdc = None
            self._key = None
            self._valid = False

        def grab(self, scale=1, mx=0, my=0, mw=0, mh=0):
            """抓一个显示器的画面（虚拟屏坐标 mx,my 起的 mw×mh 区域）。

            返回 (cur, prev 或 None, 屏宽, 屏高, 发送宽, 发送高)。

            三条抓屏路径依次尝试，哪条通用哪条（不同图形栈/会话状态下可用性不同）：
              1. BitBlt/StretchBlt  源 = GetDC(NULL)          （常规）
              2. BitBlt/StretchBlt  源 = GetDC(桌面窗口)      （会话表面不给屏幕 DC 时）
              3. PrintWindow(桌面窗口, PW_RENDERFULLCONTENT)  （让窗口自己渲染，仅原分辨率）
            """
            if not mw or not mh:                     # 未指定 → 整块物理桌面
                mw, mh = _physical_desktop()
                mx = my = 0
            sw, sh = max(1, mw // scale), max(1, mh // scale)
            if self._key != (sw, sh):
                self._release()
                self._pair = self._make_pair(sw, sh)
                self._key = (sw, sh)
                self._valid = False
                self._cur = 1
            self._cur = 1 - self._cur
            md = self._pair[self._cur][0]
            hdc = self._screen_dc()
            if not hdc:
                raise OSError("无法获取屏幕 DC（GetDC 返回 NULL）")

            ok = 0
            used = None
            # 首选：共享 DIB（多会话并发时屏幕只真抓一次；单会话也省 vsync 等待的竞争）
            try:
                vw, vh = _physical_desktop()
                sg = self._shared_grab_refresh(vw, vh)
            except Exception:
                sg = None
            if sg is not None:
                with sg["lock"]:
                    if scale == 1 and (mx, my, mw, mh) == (0, 0, vw, vh):
                        ok = _gdi32.BitBlt(md, 0, 0, sw, sh, sg["md"], mx, my, 0x00CC0020)
                    else:
                        _gdi32.SetStretchBltMode(md, 4)
                        ok = _gdi32.StretchBlt(md, 0, 0, sw, sh, sg["md"],
                                               mx, my, mw, mh, 0x00CC0020)
                        if not ok:
                            _gdi32.SetStretchBltMode(md, 3)
                            ok = _gdi32.StretchBlt(md, 0, 0, sw, sh, sg["md"],
                                                   mx, my, mw, mh, 0x00CC0020)
                used = "共享DIB" if ok else None

            if not ok and hdc:                           # 老路径 1：直接抓屏
                if scale == 1:
                    ok = _gdi32.BitBlt(md, 0, 0, sw, sh, hdc, mx, my, 0x00CC0020)      # SRCCOPY
                    used = "BitBlt"
                else:
                    # HALFTONE：缩小取样时做平滑过滤，半分辨率下文字/线条不发锯齿；
                    # 部分驱动不支持时退回 COLORONCOLOR（丢像素，画质差但总能用）
                    _gdi32.SetStretchBltMode(md, 4)
                    ok = _gdi32.StretchBlt(md, 0, 0, sw, sh, hdc, mx, my, mw, mh, 0x00CC0020)
                    if not ok:
                        _gdi32.SetStretchBltMode(md, 3)
                        ok = _gdi32.StretchBlt(md, 0, 0, sw, sh, hdc, mx, my, mw, mh, 0x00CC0020)
                    used = "StretchBlt"

            if not ok:                               # 备用 1：换源 DC
                desk = _user32.GetDesktopWindow()
                alt = _user32.GetDC(desk) if desk else None
                if alt:
                    try:
                        if scale == 1:
                            ok = _gdi32.BitBlt(md, 0, 0, sw, sh, alt, mx, my, 0x00CC0020)
                        else:
                            _gdi32.SetStretchBltMode(md, 3)
                            ok = _gdi32.StretchBlt(md, 0, 0, sw, sh, alt,
                                                   mx, my, mw, mh, 0x00CC0020)
                        used = "BitBlt/桌面DC"
                    finally:
                        try:
                            _user32.ReleaseDC(desk, alt)
                        except Exception:
                            pass

            if not ok and scale == 1:                # 备用 2：让桌面窗口自己渲染
                try:
                    if _user32.PrintWindow(_user32.GetDesktopWindow(), md, 2):
                        ok = 1
                        used = "PrintWindow"
                except Exception:
                    pass

            prev = self._pair[1 - self._cur][2] if self._valid else None
            self._valid = True
            if ok and used != getattr(self, "_used_src", None):
                self._used_src = used
                _log("抓屏方式: %s" % used)
            if not ok:
                # 现场诊断（注意：这里还没清 _hdc，能打印真实句柄）
                try:
                    pw_, ph_ = _physical_desktop()
                except Exception:
                    pw_, ph_ = -1, -1
                try:
                    gdi_err = _k32.GetLastError()
                except Exception:
                    gdi_err = -1
                _log("抓屏失败诊断：hdc=%s(%s) md=%s 请求=%dx%d@(%d,%d) 物理桌面=%sx%s "
                     "会话=%s 输入桌面=%s GDI错误=%d"
                     % (hdc, getattr(self, "_hdc_src", "?"), md, mw, mh, mx, my,
                        pw_, ph_, _session_connect_state(), _input_desktop_name(), gdi_err))
                self._hdc = None                     # 下次重建 DC
                self._valid = False
                raise OSError("抓屏失败（BitBlt/StretchBlt/PrintWindow 都不可用，请求 %dx%d）"
                              % (mw, mh))
            return self._pair[self._cur][2], prev, mw, mh, sw, sh

    def inject_mouse(flags, dx, dy, data=0):
        inp = _INPUT()
        inp.type = 0
        inp.u.mi = _MI(dx, dy, data, flags, 0)
        if not _user32.SendInput(1, _ct.byref(inp), _ct.sizeof(_INPUT)):
            raise OSError("SendInput 失败")

    def inject_key(vk, up=False):
        flags = 0x0002 if up else 0
        if vk in _EXT_KEYS:
            flags |= 0x0001
        scan = _user32.MapVirtualKeyW(vk, 0) & 0xFF
        inp = _INPUT()
        inp.type = 1
        inp.u.ki = _KI(vk, scan, flags, 0, 0)
        if not _user32.SendInput(1, _ct.byref(inp), _ct.sizeof(_INPUT)):
            raise OSError("SendInput 失败")

    # ---- 平台无关的注入原语（desktop_input_loop 只调这四个；Linux/X11 提供同名实现） ----
    _SetThreadDpiCtx = getattr(_user32, "SetThreadDpiAwarenessContext", None)
    if _SetThreadDpiCtx:
        _SetThreadDpiCtx.restype = _ct.c_void_p
        _SetThreadDpiCtx.argtypes = [_ct.c_void_p]

    def _dpi_aware_begin():
        """把当前线程临时切成"每显示器 DPI 感知"，返回原上下文。

        为什么要这么做：serve 进程为了 Tk 界面字号是 DPI 不感知的，而
        SendInput 的绝对坐标归一化会按调用线程的 DPI 上下文做虚拟化 ——
        在 120% 缩放的机器上，注入 950 实际落在 749（纵向被乘了 1/1.2），
        表现为"指针实际位置比显示位置靠上"。临时切感知后坐标按物理值直通。
        """
        if _SetThreadDpiCtx:
            try:
                return _SetThreadDpiCtx(_ct.c_void_p(-4))     # PER_MONITOR_AWARE_V2
            except Exception:
                return None
        return None

    def _dpi_aware_end(old):
        if _SetThreadDpiCtx and old:
            try:
                _SetThreadDpiCtx(_ct.c_void_p(old))
            except Exception:
                pass

    def inject_move_abs(vx, vy):
        """绝对移动到虚拟桌面像素坐标 (vx, vy)。"""
        vx0, vy0, vsw, vsh = _virtual_rect()
        old = _dpi_aware_begin()
        try:
            inject_mouse(0x0001 | 0x8000 | 0x4000,      # MOVE|ABSOLUTE|VIRTUALDESK
                         int((vx - vx0) * 65535 / (vsw - 1)),
                         int((vy - vy0) * 65535 / (vsh - 1)))
        finally:
            _dpi_aware_end(old)

    def cursor_pos_phys():
        """当前光标的物理像素坐标（与 window_rect/paint 的坐标空间一致）。"""
        old = _dpi_aware_begin()
        try:
            pt = _wt.POINT()
            _user32.GetCursorPos(_ct.byref(pt))
            return pt.x, pt.y
        finally:
            _dpi_aware_end(old)

    def inject_move_rel(dx, dy):
        """相对移动鼠标（外接鼠标指针捕获 / 游戏视角用；dx/dy 为相对位移）。"""
        dx, dy = int(dx), int(dy)
        if dx or dy:
            inject_mouse(0x0001, dx, dy)             # MOUSEEVENTF_MOVE（无 ABSOLUTE = 相对）

    def inject_button(btn, down):
        """btn: 1左 2右 3中 4X1(后退) 5X2(前进)。"""
        btn = min(5, max(1, int(btn)))
        if btn <= 3:
            flags = (0x0002 if down else 0x0004) << ((btn - 1) * 2)
            inject_mouse(flags, 0, 0)
        else:
            flags = 0x0080 if down else 0x0100       # MOUSEEVENTF_XDOWN / MOUSEEVENTF_XUP
            data = 1 if btn == 4 else 2              # XBUTTON1 / XBUTTON2
            inject_mouse(flags, 0, 0, data)

    def inject_wheel(d):
        """垂直滚轮，d>0 向上。"""
        inject_mouse(0x0800, 0, 0, int(d) * 120 & 0xFFFFFFFF)

    def inject_wheel_h(d):
        """水平滚轮，d>0 向右。"""
        inject_mouse(0x1000, 0, 0, int(d) * 120 & 0xFFFFFFFF)

    def cursor_pos():
        pt = _wt.POINT()
        _user32.GetCursorPos(_ct.byref(pt))
        return pt.x, pt.y

    def key_toggled(vk):
        return bool(_user32.GetKeyState(vk) & 1)

    # ---- 剪贴板（ctypes 直读直写；PowerShell 起进程要 ~400ms，这里 ~1ms） ----
    _CF_UNICODETEXT = 13
    _kernel32.GlobalAlloc.restype = _VP
    _kernel32.GlobalAlloc.argtypes = [_wt.UINT, _ct.c_size_t]
    _kernel32.GlobalFree.argtypes = [_VP]
    _kernel32.GlobalLock.restype = _VP
    _kernel32.GlobalLock.argtypes = [_VP]
    _kernel32.GlobalUnlock.argtypes = [_VP]
    _user32.OpenClipboard.argtypes = [_VP]
    _user32.GetClipboardData.restype = _VP
    _user32.GetClipboardData.argtypes = [_wt.UINT]
    _user32.SetClipboardData.restype = _VP
    _user32.SetClipboardData.argtypes = [_wt.UINT, _VP]

    def _open_clipboard(tries=8):
        for i in range(tries):                 # 剪贴板可能被别的进程短暂占用
            if _user32.OpenClipboard(None):
                return True
            time.sleep(0.015)
        return False

    def clip_get_text():
        """读系统剪贴板文本。被占用时返回 None；无文本返回 ''。"""
        if not _open_clipboard():
            return None
        try:
            h = _user32.GetClipboardData(_CF_UNICODETEXT)
            if not h:
                return ""
            p = _kernel32.GlobalLock(h)
            if not p:
                return ""
            try:
                return _ct.wstring_at(p)
            finally:
                _kernel32.GlobalUnlock(h)
        finally:
            _user32.CloseClipboard()

    def clip_set_text(text):
        data = str(text).encode("utf-16-le") + b"\x00\x00"
        h = _kernel32.GlobalAlloc(0x0042, len(data))     # GMEM_MOVEABLE | GMEM_ZEROINIT
        if not h:
            raise OSError("GlobalAlloc 失败")
        p = _kernel32.GlobalLock(h)
        _ct.memmove(p, data, len(data))
        _kernel32.GlobalUnlock(h)
        if not _open_clipboard():
            _kernel32.GlobalFree(h)
            raise OSError("剪贴板正被其他程序占用")
        try:
            _user32.EmptyClipboard()
            if not _user32.SetClipboardData(_CF_UNICODETEXT, h):
                _kernel32.GlobalFree(h)
                raise OSError("SetClipboardData 失败")
            # 成功后内存归系统所有，不能释放
        finally:
            _user32.CloseClipboard()

    # ---- 光标形状：把系统光标句柄反查成名字，供控制端本地渲染同款光标 ----
    _CUR_SHAPES = {"arrow": 32512, "ibeam": 32513, "wait": 32514, "cross": 32515,
                   "uparrow": 32516, "sizenwse": 32643, "sizenesw": 32642, "sizewe": 32644,
                   "sizens": 32645, "sizeall": 32646, "no": 32648, "hand": 32649,
                   "appstarting": 32650, "help": 32651}
    _user32.LoadCursorW.restype = _VP
    _user32.LoadCursorW.argtypes = [_VP, _VP]
    _CURSOR_NAMES = {}
    for _name, _idc in _CUR_SHAPES.items():
        _h = _user32.LoadCursorW(None, _VP(_idc))
        if _h:
            _CURSOR_NAMES[_h] = _name

    class _CURSORINFO(_ct.Structure):
        _fields_ = [("cbSize", _wt.DWORD), ("flags", _wt.DWORD),
                    ("hCursor", _VP), ("ptScreenPos", _wt.POINT)]

    def cursor_state():
        """返回 (shape, x, y, visible)：物理桌面坐标，供相对鼠标模式渲染远端光标。"""
        ci = _CURSORINFO()
        ci.cbSize = _ct.sizeof(_CURSORINFO)
        old = _dpi_aware_begin()
        try:
            ok = _user32.GetCursorInfo(_ct.byref(ci))
        finally:
            _dpi_aware_end(old)
        if not ok:
            return "arrow", 0, 0, True
        return (_CURSOR_NAMES.get(ci.hCursor, "arrow"),     # 程序自带光标按箭头处理
                int(ci.ptScreenPos.x), int(ci.ptScreenPos.y),
                bool(ci.flags & 0x0001))                    # CURSOR_SHOWING

    def cursor_shape():
        return cursor_state()[0]

    # ---- 显示器枚举（多显示器支持） ----
    #
    # 坐标系有两套，必须各自用对，否则 200% DPI 缩放下会串味：
    #   * 抓屏/BitBlt：物理像素。EnumDisplaySettings 给物理矩形，BitBlt 也是 1:1 拷物理像素。
    #     （GetSystemMetrics 在 DPI 无感知进程里返回逻辑像素 1368x912，用它会拷成左上角裁切）
    #   * 鼠标注入：SendInput 绝对坐标按物理虚拟屏归一化，所以归一化也要用物理矩形。
    # 界面（Tk）仍用逻辑像素，不受影响。
    class _DISPLAY_DEVICE(_ct.Structure):
        _fields_ = [("cb", _wt.DWORD), ("DeviceName", _wt.WCHAR * 32),
                    ("DeviceString", _wt.WCHAR * 128), ("StateFlags", _wt.DWORD),
                    ("DeviceID", _wt.WCHAR * 128), ("DeviceKey", _wt.WCHAR * 128)]

    _user32.EnumDisplayDevicesW.restype = _wt.BOOL
    _user32.EnumDisplayDevicesW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _ct.c_void_p, _wt.DWORD]
    _user32.EnumDisplaySettingsW.restype = _wt.BOOL
    _user32.EnumDisplaySettingsW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _ct.c_void_p]

    # DEVMODEW 字段偏移（Win32 头文件）：dmSize@68 dmPosition@76 dmPelsWidth@172 dmPelsHeight@176
    _DEVMODE_SIZE = 220

    def _list_monitors():
        """枚举接入桌面的显示器（物理像素）[{x,y,w,h,primary}]，主屏排第一。"""
        out, i = [], 0
        dd = _DISPLAY_DEVICE()
        dd.cb = _ct.sizeof(_DISPLAY_DEVICE)
        while _user32.EnumDisplayDevicesW(None, i, _ct.byref(dd), 0):
            if dd.StateFlags & 1:                  # ATTACHED_TO_DESKTOP
                dm = _ct.create_string_buffer(256)
                struct.pack_into("<H", dm, 68, _DEVMODE_SIZE)
                if _user32.EnumDisplaySettingsW(dd.DeviceName, 0xFFFFFFFF, dm):
                    x, y = struct.unpack_from("<ii", dm, 76)
                    w, h = struct.unpack_from("<II", dm, 172)
                    if w > 0 and h > 0:
                        out.append({"x": x, "y": y, "w": w, "h": h,
                                    "primary": bool(dd.StateFlags & 0x4)})   # PRIMARY_DEVICE
            i += 1
        out.sort(key=lambda m: (not m["primary"], m["y"], m["x"]))
        return out

    _gdi32.GetDeviceCaps.argtypes = [_ct.c_void_p, _ct.c_int]

    def _physical_desktop():
        """物理桌面尺寸兜底：DESKTOPHORZRES=118 / DESKTOPVERTRES=117，不受 DPI 虚拟化影响。"""
        try:
            hdc = _user32.GetDC(None)
            try:
                w = _gdi32.GetDeviceCaps(hdc, 118)
                h = _gdi32.GetDeviceCaps(hdc, 117)
            finally:
                _user32.ReleaseDC(None, hdc)
            if w > 0 and h > 0:
                return w, h
        except Exception:
            pass
        return max(1, _user32.GetSystemMetrics(0)), max(1, _user32.GetSystemMetrics(1))

    def _virtual_rect():
        """物理虚拟桌面 (left, top, width, height)。鼠标注入归一化必须用它。"""
        mons = _list_monitors()
        if not mons:
            w, h = _physical_desktop()
            return 0, 0, w, h
        left = min(m["x"] for m in mons)
        top = min(m["y"] for m in mons)
        right = max(m["x"] + m["w"] for m in mons)
        bottom = max(m["y"] + m["h"] for m in mons)
        return left, top, max(1, right - left), max(1, bottom - top)

    # ---- 会话状态探测（锁屏/断开时没有可抓的桌面表面） ----
    _wts = _ct.WinDLL("wtsapi32")
    _wts.WTSQuerySessionInformationW.restype = _wt.BOOL
    _wts.WTSQuerySessionInformationW.argtypes = [
        _ct.c_void_p, _wt.DWORD, _ct.c_int, _ct.POINTER(_ct.c_void_p), _ct.POINTER(_wt.DWORD)]
    _wts.WTSFreeMemory.argtypes = [_ct.c_void_p]
    _kernel32.ProcessIdToSessionId.argtypes = [_wt.DWORD, _ct.POINTER(_wt.DWORD)]
    _user32.OpenInputDesktop.restype = _ct.c_void_p
    _user32.OpenInputDesktop.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
    _user32.CloseDesktop.argtypes = [_ct.c_void_p]
    _user32.GetUserObjectInformationW.argtypes = [
        _ct.c_void_p, _ct.c_int, _ct.c_void_p, _wt.DWORD, _ct.POINTER(_wt.DWORD)]

    _WTS_STATE = {0: "Active", 1: "Connected", 2: "ConnectQuery", 3: "Shadow",
                  4: "Disconnected", 5: "Idle", 6: "Listen", 7: "Reset",
                  8: "Down", 9: "Init"}

    def _session_connect_state():
        sid = _wt.DWORD()
        try:
            _kernel32.ProcessIdToSessionId(_kernel32.GetCurrentProcessId(), _ct.byref(sid))
            ptr = _ct.c_void_p()
            n = _wt.DWORD()
            if _wts.WTSQuerySessionInformationW(None, sid.value, 8,   # WTSConnectState
                                                _ct.byref(ptr), _ct.byref(n)):
                try:
                    return _WTS_STATE.get(_ct.cast(ptr, _ct.POINTER(_ct.c_int))[0], "?")
                finally:
                    _wts.WTSFreeMemory(ptr)
        except Exception:
            pass
        return "?"

    def _input_desktop_name():
        """当前交互桌面名：'Default' = 正常未锁屏；取不到 = 锁屏/安全桌面。"""
        h = _user32.OpenInputDesktop(0, False, 0x0001 | 0x0100)
        if not h:
            return None
        try:
            buf = _ct.create_unicode_buffer(128)
            need = _wt.DWORD()
            if _user32.GetUserObjectInformationW(h, 2, buf, _ct.sizeof(buf), _ct.byref(need)):
                return buf.value
            return ""
        finally:
            _user32.CloseDesktop(h)

    def _capture_block_state():
        """为什么抓不到屏：('ok'|'locked'|'disconnected', 给用户看的原因)。"""
        st = _session_connect_state()
        if st == "Disconnected":
            return "disconnected", ("被控端的远程桌面会话已断开（Windows 在断开 RDP 时会自动锁屏，"
                                    "锁屏后程序无法截屏）")
        name = _input_desktop_name()
        if name is None:
            return "locked", "被控端已锁屏（锁屏桌面是安全桌面，普通程序无权截取）"
        if name and name.lower() != "default":
            return "locked", "被控端当前不在普通桌面（%s）" % name
        return "ok", ""

    def _is_remote_session():
        """本进程是否跑在 RDP 会话里（这种会话不被显示时截不到屏）。"""
        try:
            return bool(_user32.GetSystemMetrics(0x1000))      # SM_REMOTESESSION
        except Exception:
            return False

    def _current_session_id():
        sid = _wt.DWORD()
        if _kernel32.ProcessIdToSessionId(_kernel32.GetCurrentProcessId(),
                                          _ct.byref(sid)):
            return int(sid.value)
        return None

    def switch_session_to_console():
        """把当前会话切回本机物理控制台（tscon /dest:console，远程行业的经典手法）。

        RDP 会话只有在"被显示"时才有可截取的桌面表面；切回物理控制台后，
        会话由本机显示器持续渲染——不锁屏、随时可截。之后用 RatDesk 观看
        本机就不再依赖 RDP 窗口是否可见。
        需要管理员权限（会弹 UAC）；执行后 RDP 客户端会断开（预期行为）。
        返回所执行的命令文本。
        """
        if os.name != "nt":
            raise RuntimeError("仅支持 Windows")
        sid = _current_session_id()
        if sid is None:
            raise RuntimeError("无法获取当前会话 ID")
        script = ("Start-Process -Verb RunAs -FilePath cmd "
                  "-ArgumentList '/c tscon %d /dest:console'" % sid)
        subprocess.Popen(["powershell", "-NoProfile", "-Command", script],
                         creationflags=0x08000000)          # CREATE_NO_WINDOW
        return "tscon %d /dest:console" % sid
    def _monitors_or_default():
        """枚举显示器；失败或为空时退回"整块物理桌面"（永不返回空列表）。

        空列表会让画面流 mons[0] 直接 IndexError 并静默断开——真实踩过。
        """
        try:
            mons = [m for m in _list_monitors() if m.get("w", 0) > 0 and m.get("h", 0) > 0]
        except Exception:
            mons = []
        if mons:
            return mons
        w, h = _physical_desktop()
        return [{"x": 0, "y": 0, "w": w, "h": h, "primary": True}]

    # ---- 高精度睡眠 ----
    # Windows 上 time.sleep / Event.wait 会被量化到 ~15.6ms 的系统定时器节拍：
    # 想等 2ms 实际等 15ms，想要 33ms 的帧周期实际是 46ms（帧率被压到 21 帧/s）。
    # timeBeginPeriod(1) 在 Win11 上进程不在前台时不起作用，只有高精度定时器可靠。
    _HT_LOCAL = threading.local()               # 定时器句柄必须每线程独享：被别的线程重新武装会让等待者永远等下去
    _kernel32.CreateWaitableTimerExW.restype = _VP
    _kernel32.CreateWaitableTimerExW.argtypes = [_VP, _wt.LPCWSTR, _wt.DWORD, _wt.DWORD]
    _kernel32.SetWaitableTimer.argtypes = [_VP, _ct.POINTER(_ct.c_longlong),
                                           _wt.LONG, _wt.LONG, _VP, _wt.BOOL]
    _kernel32.WaitForSingleObject.restype = _wt.DWORD
    _kernel32.WaitForSingleObject.argtypes = [_VP, _wt.DWORD]
    _kernel32.CloseHandle.argtypes = [_VP]
    _TIMER_ALL_ACCESS = 0x001F0003
    _TIMER_HIGH_RES = 0x0002                    # CREATE_WAITABLE_TIMER_HIGH_RESOLUTION（Win10 1803+）
    _probe = _kernel32.CreateWaitableTimerExW(None, None, _TIMER_HIGH_RES, _TIMER_ALL_ACCESS)
    _HTIMER_OK = bool(_probe)
    if _probe:
        _kernel32.CloseHandle(_probe)

    def _hsleep_win(sec):
        """高精度 sleep（误差约 0.5ms）。系统不支持时回退 time.sleep。"""
        if sec <= 0:
            return
        if _HTIMER_OK:
            h = getattr(_HT_LOCAL, "h", None)
            if h is None:
                h = _HT_LOCAL.h = _kernel32.CreateWaitableTimerExW(
                    None, None, _TIMER_HIGH_RES, _TIMER_ALL_ACCESS)
            due = _ct.c_longlong(-int(sec * 1e7))          # 负数 = 相对时间，单位 100ns
            if _kernel32.SetWaitableTimer(h, _ct.byref(due), 0, 0, None, 0):
                _kernel32.WaitForSingleObject(h, 5000)
                return
        time.sleep(sec)

    _hsleep = _hsleep_win

    # 诊断用：QPC 原始计数（全系统同一基准，可跨进程对齐时间线；perf_counter 的基准是各进程自己的）
    _kernel32.QueryPerformanceCounter.argtypes = [_ct.POINTER(_ct.c_longlong)]
    _kernel32.QueryPerformanceFrequency.argtypes = [_ct.POINTER(_ct.c_longlong)]

    def _qpc():
        c = _ct.c_longlong()
        _kernel32.QueryPerformanceCounter(_ct.byref(c))
        return c.value

    def _qpc_freq():
        f = _ct.c_longlong()
        _kernel32.QueryPerformanceFrequency(_ct.byref(f))
        return f.value or 1

elif _X11_OK:
    # ---------------- Linux / X11 平台层（XWayland 会话同样适用） ----------------
    # 与 Windows 块提供同一套接口：_Grabber / inject_* / clip_* / _list_monitors /
    # _physical_desktop / _virtual_rect / _capture_block_state / cursor_shape。
    # X11 ZPixmap(32bpp) 小端布局就是 BGRX，与 GDI 完全一致 —— 画面流协议零改动。
    # 抓屏 XGetImage（本机 socket，1080p 约 5~10ms）；注入 XTest；多屏 Xinerama。
    import ctypes as _ct

    _x11 = _X11
    _x11.XOpenDisplay.restype = _ct.c_void_p
    _x11.XOpenDisplay.argtypes = [_ct.c_char_p]
    _x11.XCloseDisplay.argtypes = [_ct.c_void_p]
    _x11.XDefaultRootWindow.restype = _ct.c_ulong
    _x11.XDefaultRootWindow.argtypes = [_ct.c_void_p]
    _x11.XDefaultScreen.restype = _ct.c_int
    _x11.XDefaultScreen.argtypes = [_ct.c_void_p]
    _x11.XDisplayWidth.restype = _ct.c_int
    _x11.XDisplayWidth.argtypes = [_ct.c_void_p, _ct.c_int]
    _x11.XDisplayHeight.restype = _ct.c_int
    _x11.XDisplayHeight.argtypes = [_ct.c_void_p, _ct.c_int]
    _x11.XFlush.argtypes = [_ct.c_void_p]
    _x11.XFree.argtypes = [_ct.c_void_p]
    _x11.XKeysymToKeycode.restype = _ct.c_ubyte
    _x11.XKeysymToKeycode.argtypes = [_ct.c_void_p, _ct.c_ulong]

    class _XImage(_ct.Structure):
        """XImage：读 XGetImage 的返回值，也给 XCreateImage 当输出缓冲用。

        尾部 6 个函数指针必须保留 —— XCreateImage 会往里写，少声明会越界踩内存。
        """
        _fields_ = [("width", _ct.c_int), ("height", _ct.c_int), ("xoffset", _ct.c_int),
                    ("format", _ct.c_int), ("data", _ct.c_void_p),
                    ("byte_order", _ct.c_int), ("bitmap_unit", _ct.c_int),
                    ("bitmap_bit_order", _ct.c_int), ("bitmap_pad", _ct.c_int),
                    ("depth", _ct.c_int), ("bytes_per_line", _ct.c_int),
                    ("bits_per_pixel", _ct.c_int),
                    ("red_mask", _ct.c_ulong), ("green_mask", _ct.c_ulong),
                    ("blue_mask", _ct.c_ulong), ("obdata", _ct.c_void_p),
                    ("create_image", _ct.c_void_p), ("destroy_image", _ct.c_void_p),
                    ("get_pixel", _ct.c_void_p), ("put_pixel", _ct.c_void_p),
                    ("sub_image", _ct.c_void_p), ("add_pixel", _ct.c_void_p)]

    _x11.XGetImage.restype = _ct.POINTER(_XImage)
    _x11.XGetImage.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_int, _ct.c_int,
                               _ct.c_int, _ct.c_int, _ct.c_ulong, _ct.c_int]
    _x11.XDestroyImage.argtypes = [_ct.POINTER(_XImage)]
    # root → Pixmap 中转（XWayland/部分合成器不许直接 XGetImage root，会 BadMatch）
    _x11.XCreatePixmap.restype = _ct.c_ulong
    _x11.XCreatePixmap.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_uint,
                                   _ct.c_uint, _ct.c_uint]
    _x11.XFreePixmap.argtypes = [_ct.c_void_p, _ct.c_ulong]
    _x11.XCreateGC.restype = _ct.c_void_p
    _x11.XCreateGC.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_ulong, _ct.c_void_p]
    _x11.XFreeGC.argtypes = [_ct.c_void_p, _ct.c_void_p]
    _x11.XCopyArea.restype = _ct.c_bool
    _x11.XCopyArea.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_ulong,
                               _ct.c_void_p, _ct.c_int, _ct.c_int, _ct.c_int,
                               _ct.c_int, _ct.c_int, _ct.c_int]
    _x11.XGetGeometry.restype = _ct.c_bool
    _x11.XGetGeometry.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_void_p,
                                  _ct.POINTER(_ct.c_int), _ct.POINTER(_ct.c_int),
                                  _ct.POINTER(_ct.c_uint), _ct.POINTER(_ct.c_uint),
                                  _ct.POINTER(_ct.c_uint), _ct.POINTER(_ct.c_uint)]
    _x11.XQueryTree.restype = _ct.c_bool
    _x11.XQueryTree.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_void_p,
                                _ct.c_void_p, _ct.POINTER(_ct.c_void_p),
                                _ct.POINTER(_ct.c_uint)]
    _x11.XTranslateCoordinates.restype = _ct.c_bool
    _x11.XTranslateCoordinates.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_ulong,
                                           _ct.c_int, _ct.c_int,
                                           _ct.POINTER(_ct.c_int), _ct.POINTER(_ct.c_int),
                                           _ct.POINTER(_ct.c_ulong)]
    _x11.XSetForeground.argtypes = [_ct.c_void_p, _ct.c_void_p, _ct.c_ulong]
    _x11.XFillRectangle.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_void_p,
                                    _ct.c_int, _ct.c_int, _ct.c_uint, _ct.c_uint]
    _ZPIXMAP = 2
    _ALL_PLANES = 0xFFFFFFFF

    # Composite：XWayland / 重定向合成会话下，root 里没有窗口内容，
    # 必须逐个窗口取 pixmap 再合成（传统 X11 会话根本不走这条路）
    try:
        _xc = _ct.CDLL("libXcomposite.so.1")
        _xc.XCompositeQueryExtension.restype = _ct.c_bool
        _xc.XCompositeQueryExtension.argtypes = [_ct.c_void_p,
                                                 _ct.POINTER(_ct.c_int),
                                                 _ct.POINTER(_ct.c_int)]
        _xc.XCompositeRedirectSubwindows.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_int]
        _xc.XCompositeNameWindowPixmap.restype = _ct.c_ulong
        _xc.XCompositeNameWindowPixmap.argtypes = [_ct.c_void_p, _ct.c_ulong]
        _COMP_AUTO = 0             # CompositeRedirectAutomatic
        _PICT_ARGB32 = 0           # PictStandardARGB32
    except OSError:
        _xc = None
        _PICT_ARGB32 = 0

    # Xlib 默认的错误处理会直接 exit 整个进程：换成静默返回，
    # 让 XGetImage 的 NULL 返回值成为可捕获的 Python 异常。
    _XERR_CB = _ct.CFUNCTYPE(_ct.c_int, _ct.c_void_p, _ct.c_void_p)

    def _x11_quiet_err(_dpy, _ev):
        return 0

    _XERR_KEEP = _XERR_CB(_x11_quiet_err)          # 必须保活：Xlib 只存函数指针
    _x11.XSetErrorHandler(_XERR_KEEP)

    # ---- 键盘映射：协议里键码统一用 Windows VK，注入前换算成 X keysym ----
    _VK_XK = {
        8: 0xFF08, 9: 0xFF09, 13: 0xFF0D, 16: 0xFFE1, 17: 0xFFE3, 18: 0xFFE9,
        19: 0xFF13, 20: 0xFFE5, 27: 0xFF1B, 32: 0x20,
        33: 0xFF55, 34: 0xFF56, 35: 0xFF57, 36: 0xFF50,
        37: 0xFF51, 38: 0xFF52, 39: 0xFF53, 40: 0xFF54,
        44: 0xFF61, 45: 0xFF63, 46: 0xFFFF, 91: 0xFFEB, 92: 0xFFEC, 93: 0xFF67,
        106: 0xFFAA, 107: 0xFFAB, 109: 0xFFAD, 110: 0xFFAE, 111: 0xFFAF,
        144: 0xFF7F, 145: 0xFF14,
        160: 0xFFE1, 161: 0xFFE2, 162: 0xFFE3, 163: 0xFFE4,
        164: 0xFFE9, 165: 0xFFEA,
        173: 0x1008FF12, 174: 0x1008FF11, 175: 0x1008FF13,
        176: 0x1008FF17, 177: 0x1008FF16, 178: 0x1008FF15, 179: 0x1008FF14,
        186: 0x3B, 187: 0x3D, 188: 0x2C, 189: 0x2D, 190: 0x2E, 191: 0x2F,
        192: 0x60, 219: 0x5B, 220: 0x5C, 221: 0x5D, 222: 0x27, 226: 0x3C,
    }
    for _i in range(10):
        _VK_XK[0x30 + _i] = 0x30 + _i              # 主键盘数字
        _VK_XK[0x60 + _i] = 0xFFB0 + _i            # 小键盘数字
    for _i in range(26):
        _VK_XK[0x41 + _i] = 0x61 + _i              # 字母（X keysym 用小写）
    for _i in range(24):
        _VK_XK[0x70 + _i] = 0xFFBE + _i            # F1..F24

    _xtst = _ct.CDLL("libXtst.so.6")
    _xtst.XTestFakeMotionEvent.argtypes = [_ct.c_void_p, _ct.c_int, _ct.c_int, _ct.c_ulong]
    _xtst.XTestFakeRelativeMotionEvent.argtypes = [_ct.c_void_p, _ct.c_int, _ct.c_int, _ct.c_ulong]
    _xtst.XTestFakeKeyEvent.argtypes = [_ct.c_void_p, _ct.c_uint, _ct.c_bool, _ct.c_ulong]
    _xtst.XTestFakeButtonEvent.argtypes = [_ct.c_void_p, _ct.c_uint, _ct.c_bool, _ct.c_ulong]

    try:
        _xinerama = _ct.CDLL("libXinerama.so.1")

        class _XineramaScr(_ct.Structure):
            _fields_ = [("screen_number", _ct.c_int), ("x_org", _ct.c_short),
                        ("y_org", _ct.c_short), ("width", _ct.c_short),
                        ("height", _ct.c_short)]

        _xinerama.XineramaQueryScreens.restype = _ct.POINTER(_XineramaScr)
        _xinerama.XineramaQueryScreens.argtypes = [_ct.c_void_p, _ct.POINTER(_ct.c_int)]
    except OSError:
        _xinerama = None

    # 共享 Display 只用于低频查询（枚举屏幕等）；热路径（抓屏/注入）各自独占连接
    # —— Xlib 的单个 Display 不是线程安全的，独立连接之间则互不干扰。
    _SHARED = {"dpy": None}
    _SHARED_LOCK = threading.RLock()

    def _x11_dpy():
        with _SHARED_LOCK:
            if _SHARED["dpy"] is None:
                _SHARED["dpy"] = _x11.XOpenDisplay(None)
            return _SHARED["dpy"]

    def _list_monitors():
        mons = []
        try:
            with _SHARED_LOCK:
                dpy = _x11_dpy()
                if _xinerama is not None and dpy:
                    n = _ct.c_int(0)
                    arr = _xinerama.XineramaQueryScreens(dpy, _ct.byref(n))
                    if arr:
                        for i in range(n.value):
                            s = arr[i]
                            mons.append({"x": int(s.x_org), "y": int(s.y_org),
                                         "w": int(s.width), "h": int(s.height),
                                         "primary": i == 0})
                        _x11.XFree(arr)
        except Exception:
            mons = []
        return mons

    def _physical_desktop():
        with _SHARED_LOCK:
            dpy = _x11_dpy()
            if not dpy:
                raise OSError("X 显示不可用")
            scr = _x11.XDefaultScreen(dpy)
            return _x11.XDisplayWidth(dpy, scr), _x11.XDisplayHeight(dpy, scr)

    def _virtual_rect():
        w, h = _physical_desktop()
        return 0, 0, w, h

    def _monitors_or_default():
        try:
            mons = [m for m in _list_monitors() if m.get("w", 0) > 0 and m.get("h", 0) > 0]
        except Exception:
            mons = []
        if mons:
            return mons
        w, h = _physical_desktop()
        return [{"x": 0, "y": 0, "w": w, "h": h, "primary": True}]

    class _Grabber:
        """X11 抓屏：XGetImage 读 root 窗口，输出 BGRX（与 Windows 版同接口）。

        cur/prev 双缓冲供差分；缩放用最近邻抽样（memoryview cast 成 32 位像素后
        按步长切片，全程 C 速度，纯 Python 里没有更快的零依赖做法）。
        """

        def __init__(self):
            self._dpy = None
            self._pair = []             # 缩放后的 cur/prev（ctypes 数组，memcmp 友好）
            self._full = None           # 原分辨率中转缓冲
            self._key = None            # (sw, sh)
            self._cur = 0
            self._valid = False
            self._pm = 0                # 抓屏中转 Pixmap
            self._gc = None
            self._pic_dst = 0           # 中转面的 XRender Picture（ARGB 合成用）
            self._depth = 24
            self._mode = None           # None=未定 / direct / composite / relay
            self._redirected = False

        def _display(self):
            if not self._dpy:
                self._dpy = _x11.XOpenDisplay(None)
                if not self._dpy:
                    raise OSError("无法打开 X 显示（DISPLAY=%s）"
                                  % os.environ.get("DISPLAY"))
            return self._dpy

        def _alloc(self, sw, sh, mw, mh):
            self._pair = [(_ct.c_char * (sw * sh * 4))() for _ in range(2)]
            self._full = (_ct.c_char * (mw * mh * 4))()
            self._key = (sw, sh)
            self._valid = False
            self._cur = 1
            dpy = self._display()
            if self._pm:
                _x11.XFreePixmap(dpy, self._pm)
            if self._gc:
                _x11.XFreeGC(dpy, self._gc)
            if self._pic_dst and _xr is not None:
                try:
                    _xr.XRenderFreePicture(dpy, self._pic_dst)
                except Exception:
                    pass
            self._pic_dst = 0
            root = _x11.XDefaultRootWindow(dpy)
            # 优先 32 位中转面：现代窗口是 ARGB(depth 32)，24 位面拷不进去（BadMatch）
            self._depth = 24
            for d in (32, 24):
                probe = _x11.XCreatePixmap(dpy, root, 8, 8, d)
                if probe:
                    _x11.XFreePixmap(dpy, probe)
                    self._depth = d
                    break
            self._pm = _x11.XCreatePixmap(dpy, root, mw, mh, self._depth)
            self._gc = _x11.XCreateGC(dpy, self._pm, 0, None)
            if _xr is not None and self._depth == 32:
                fmt = _xr.XRenderFindStandardFormat(dpy, _PICT_ARGB32)
                if fmt:
                    self._pic_dst = _xr.XRenderCreatePicture(
                        dpy, self._pm, fmt, 0)

        def close(self):
            if self._dpy:
                if self._pic_dst and _xr is not None:
                    try:
                        _xr.XRenderFreePicture(self._dpy, self._pic_dst)
                    except Exception:
                        pass
                if self._pm:
                    _x11.XFreePixmap(self._dpy, self._pm)
                if self._gc:
                    _x11.XFreeGC(self._dpy, self._gc)
                _x11.XCloseDisplay(self._dpy)
            self._dpy = None
            self._pair = []
            self._full = None
            self._key = None
            self._valid = False
            self._pm = 0
            self._gc = None
            self._pic_dst = 0

        def _capture(self, dpy, root, mx, my, mw, mh):
            """三级抓屏策略，首次抓取时选定并记忆。

            direct    —— 传统 X11 会话：root 里就是整屏（最快，含所有窗口）
            composite —— XWayland/合成会话：root 是空的，逐窗口取 pixmap 合成
            relay     —— 无 Composite 可用：至少把 root 背景拷出来（降级）
            """
            if self._mode is None:
                xi = _x11.XGetImage(dpy, root, mx, my, mw, mh,
                                    _ALL_PLANES, _ZPIXMAP)
                if xi:
                    self._mode = "direct"
                    _log("抓屏方式: X11 direct")
                    return xi
                ok_ext = False
                if _xc is not None:
                    ev, er = _ct.c_int(), _ct.c_int()
                    ok_ext = bool(_xc.XCompositeQueryExtension(
                        dpy, _ct.byref(ev), _ct.byref(er)))
                if ok_ext:
                    _xc.XCompositeRedirectSubwindows(dpy, root, _COMP_AUTO)
                    self._redirected = True
                    self._mode = "composite"
                    _log("抓屏方式: X11 composite（逐窗口合成）")
                else:
                    self._mode = "relay"
                    _log("抓屏方式: X11 relay（root 中转，合成会话下可能只有背景）")
            if self._mode == "direct":
                return _x11.XGetImage(dpy, root, mx, my, mw, mh,
                                      _ALL_PLANES, _ZPIXMAP)
            if self._mode == "composite":
                self._compose_windows(dpy, root, mx, my, mw, mh)
            else:
                _x11.XCopyArea(dpy, root, self._pm, self._gc, mx, my, mw, mh, 0, 0)
            return _x11.XGetImage(dpy, self._pm, 0, 0, mw, mh,
                                  _ALL_PLANES, _ZPIXMAP)

        def _draw_window(self, dpy, root, wid, mx, my, mw, mh):
            """把一个窗口可见部分画到中转面；ARGB(32 位) 走 XRender Over 混合。"""
            rx, ry, ch = _ct.c_int(), _ct.c_int(), _ct.c_ulong()
            if not _x11.XTranslateCoordinates(dpy, wid, root, 0, 0,
                                              _ct.byref(rx), _ct.byref(ry),
                                              _ct.byref(ch)):
                return
            gx, gy = rx.value, ry.value
            rr2, lx, ly = _ct.c_ulong(), _ct.c_int(), _ct.c_int()
            gw, gh, bw, wd = (_ct.c_uint() for _ in range(4))
            if not _x11.XGetGeometry(dpy, wid, _ct.byref(rr2), _ct.byref(lx),
                                     _ct.byref(ly), _ct.byref(gw), _ct.byref(gh),
                                     _ct.byref(bw), _ct.byref(wd)):
                return
            if gw.value < 1 or gh.value < 1:
                return
            sx, sy = max(0, mx - gx), max(0, my - gy)
            dx, dy = max(0, gx - mx), max(0, gy - my)
            cw = min(gw.value - sx, mw - dx)
            chh = min(gh.value - sy, mh - dy)
            if cw <= 0 or chh <= 0:
                return
            px = _xc.XCompositeNameWindowPixmap(dpy, wid)
            if not px:
                return                       # 未映射/不可合成：跳过
            try:
                if wd.value == 32 and self._pic_dst and _xr is not None:
                    fmt = _xr.XRenderFindStandardFormat(dpy, _PICT_ARGB32)
                    src = _xr.XRenderCreatePicture(dpy, px, fmt, 0) if fmt else 0
                    if src:
                        try:
                            _xr.XRenderComposite(dpy, 3, src, 0, self._pic_dst,
                                                 sx, sy, 0, 0, dx, dy, cw, chh)
                            return
                        finally:
                            _xr.XRenderFreePicture(dpy, src)
                if wd.value == self._depth:
                    _x11.XCopyArea(dpy, px, self._pm, self._gc,
                                   sx, sy, cw, chh, dx, dy)
            finally:
                _x11.XFreePixmap(dpy, px)

        def _draw_tree(self, dpy, root, parent, mx, my, mw, mh, depth, budget):
            """按叠放顺序（底→顶）：先画自己，再递归子窗口（子在其父之上）。"""
            rr, par = _ct.c_ulong(), _ct.c_ulong()
            kids = _ct.c_void_p()
            nk = _ct.c_uint()
            if not _x11.XQueryTree(dpy, parent, _ct.byref(rr), _ct.byref(par),
                                   _ct.byref(kids), _ct.byref(nk)):
                return
            ids = []
            if kids.value and nk.value:
                arr = _ct.cast(kids.value, _ct.POINTER(_ct.c_ulong))
                ids = [arr[i] for i in range(nk.value)]
            if kids.value:
                _x11.XFree(kids)
            for wid in ids:
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                self._draw_window(dpy, root, wid, mx, my, mw, mh)
                if depth < 8:
                    self._draw_tree(dpy, root, wid, mx, my, mw, mh,
                                    depth + 1, budget)

        def _compose_windows(self, dpy, root, mx, my, mw, mh):
            """XWayland 下 root 是空的：整棵窗口树按叠放顺序合成到中转面。"""
            _x11.XSetForeground(dpy, self._gc, 0)
            _x11.XFillRectangle(dpy, self._pm, self._gc, 0, 0, mw, mh)
            self._draw_tree(dpy, root, root, mx, my, mw, mh, 0, [400])

        @staticmethod
        def _copy_rows(xi, dst, w, h):
            """XImage 数据 → dst 缓冲（处理 bytes_per_line 的行距/对齐填充）。"""
            src = xi.contents.data
            bpl = xi.contents.bytes_per_line
            d = _ct.addressof(dst)
            if bpl == w * 4:
                _ct.memmove(d, src, w * h * 4)
            else:
                for y in range(h):
                    _ct.memmove(d + y * w * 4, src + y * bpl, w * 4)

        def grab(self, scale=1, mx=0, my=0, mw=0, mh=0):
            """抓 root 窗口 (mx,my) 起的 mw×mh 区域，缩放到 1/scale。"""
            if not mw or not mh:
                mw, mh = _physical_desktop()
                mx = my = 0
            sw, sh = max(1, mw // scale), max(1, mh // scale)
            dpy = self._display()
            root = _x11.XDefaultRootWindow(dpy)
            if self._key != (sw, sh):
                self._alloc(sw, sh, mw, mh)
            xi = self._capture(dpy, root, mx, my, mw, mh)
            if not xi:
                raise OSError("抓屏失败（%dx%d@%d,%d）——区域超出屏幕或显示已断开"
                              % (mw, mh, mx, my))
            try:
                im = xi.contents
                if im.bits_per_pixel != 32 or im.depth not in (24, 32) \
                        or im.byte_order != 0:
                    raise OSError("X11 画面格式不支持（bpp=%d depth=%d order=%d），"
                                  "需要 32bpp 小端真彩色"
                                  % (im.bits_per_pixel, im.depth, im.byte_order))
                # Pixmap 来源的 XImage 掩码字段为 0（只有窗口 visual 才填），
                # 此时按 X11 32bpp 小端 = BGRX 的标准布局处理
                if (im.red_mask or im.green_mask or im.blue_mask) and not (
                        im.red_mask == 0xFF0000 and im.green_mask == 0xFF00
                        and im.blue_mask == 0xFF):
                    raise OSError("X11 色彩掩码非常规（r=%x g=%x b=%x）"
                                  % (im.red_mask, im.green_mask, im.blue_mask))
                self._cur = 1 - self._cur
                out = self._pair[self._cur]
                if scale == 1 and im.bytes_per_line == mw * 4:
                    _ct.memmove(out, im.data, sw * sh * 4)
                else:
                    self._copy_rows(xi, self._full, mw, mh)
                    fmv = memoryview(self._full).cast("B")   # c_char 数组是 'c' 格式，先转字节
                    rowb = sw * 4
                    for y in range(sh):
                        off = (y * scale) * mw * 4
                        out[y * rowb:(y + 1) * rowb] = \
                            fmv[off:off + mw * 4].cast("I")[0::scale][:sw].tobytes()
            finally:
                _x11.XDestroyImage(xi)
            prev = self._pair[1 - self._cur] if self._valid else None
            self._valid = True
            return out, prev, mw, mh, sw, sh

    # ---- 输入注入：XTest（独立线程各自持有 Display 连接） ----
    _TL_IN = threading.local()

    def _inject_dpy():
        d = getattr(_TL_IN, "dpy", None)
        if d is None:
            d = _TL_IN.dpy = _x11.XOpenDisplay(None)
            if not d:
                raise OSError("无法打开 X 显示进行输入注入")
        return d

    def inject_move_abs(vx, vy):
        dpy = _inject_dpy()
        _xtst.XTestFakeMotionEvent(dpy, -1, int(vx), int(vy), 0)
        _x11.XFlush(dpy)

    def inject_move_rel(dx, dy):
        dx, dy = int(dx), int(dy)
        if dx or dy:
            dpy = _inject_dpy()
            _xtst.XTestFakeRelativeMotionEvent(dpy, dx, dy, 0)
            _x11.XFlush(dpy)

    # 协议按钮号(1左 2右 3中 4X1后退 5X2前进) → X11 按钮号(1左 2中 3右 8后退 9前进)
    _X11_BTN = {1: 1, 2: 3, 3: 2, 4: 8, 5: 9}

    def inject_button(btn, down):
        xb = _X11_BTN.get(int(btn))
        if not xb:
            return
        dpy = _inject_dpy()
        _xtst.XTestFakeButtonEvent(dpy, xb, bool(down), 0)
        _x11.XFlush(dpy)

    def inject_wheel(d):
        dpy = _inject_dpy()
        b = 4 if int(d) > 0 else 5                     # X 惯例：4 上 5 下
        _xtst.XTestFakeButtonEvent(dpy, b, True, 0)
        _xtst.XTestFakeButtonEvent(dpy, b, False, 0)
        _x11.XFlush(dpy)

    def inject_wheel_h(d):
        dpy = _inject_dpy()
        b = 7 if int(d) > 0 else 6                     # X 惯例：6 左 7 右
        _xtst.XTestFakeButtonEvent(dpy, b, True, 0)
        _xtst.XTestFakeButtonEvent(dpy, b, False, 0)
        _x11.XFlush(dpy)

    def inject_key(vk, up=False):
        ks = _VK_XK.get(int(vk) & 0xFF)
        if ks is None:
            return                                      # 协议外的键：忽略，别断会话
        dpy = _inject_dpy()
        code = _x11.XKeysymToKeycode(dpy, ks)
        if not code:
            return
        _xtst.XTestFakeKeyEvent(dpy, code, not up, 0)
        _x11.XFlush(dpy)

    _x11.XQueryPointer.restype = _ct.c_bool
    _x11.XQueryPointer.argtypes = [_ct.c_void_p, _ct.c_ulong,
                                   _ct.POINTER(_ct.c_ulong), _ct.POINTER(_ct.c_ulong),
                                   _ct.POINTER(_ct.c_int), _ct.POINTER(_ct.c_int),
                                   _ct.POINTER(_ct.c_int), _ct.POINTER(_ct.c_int),
                                   _ct.POINTER(_ct.c_uint)]

    def cursor_pos():
        dpy = _inject_dpy()
        root = _x11.XDefaultRootWindow(dpy)
        r, c = _ct.c_ulong(), _ct.c_ulong()
        rx, ry, wx, wy = _ct.c_int(), _ct.c_int(), _ct.c_int(), _ct.c_int()
        mask = _ct.c_uint()
        if not _x11.XQueryPointer(dpy, root, _ct.byref(r), _ct.byref(c), _ct.byref(rx),
                                  _ct.byref(ry), _ct.byref(wx), _ct.byref(wy),
                                  _ct.byref(mask)):
            return 0, 0
        return rx.value, ry.value

    def key_toggled(vk):
        return False                                    # 指示灯状态同步暂不支持

    def cursor_shape():
        return "arrow"

    def cursor_state():
        cx, cy = cursor_pos()
        return "arrow", cx, cy, True

    # ---- 剪贴板：优先 xclip/xsel，Wayland 会话用 wl-clipboard ----
    def clip_get_text():
        for args in (["xclip", "-o", "-selection", "clipboard"],
                     ["xsel", "-ob"],
                     ["wl-paste", "--no-newline"]):
            if shutil.which(args[0]):
                try:
                    r = subprocess.run(args, capture_output=True, timeout=5)
                    if r.returncode == 0:
                        return r.stdout.decode("utf-8", "replace")
                except Exception:
                    pass
        return None                                     # 无可用工具：上层报错

    def clip_set_text(text):
        data = str(text).encode("utf-8")
        for args in (["xclip", "-selection", "clipboard"],
                     ["xsel", "-bi"],
                     ["wl-copy"]):
            if shutil.which(args[0]):
                subprocess.run(args, input=data, capture_output=True, timeout=5)
                return
        raise OSError("未安装 xclip / xsel / wl-clipboard，无法读写剪贴板"
                      "（Debian/Ubuntu: sudo apt install xclip）")

    def _msgbox_backend(text):
        for args in (["zenity", "--info", "--title", "RatDesk", "--text", str(text)],
                     ["xmessage", "-nearmouse", str(text)],
                     ["notify-send", "-a", "RatDesk", str(text)]):
            if shutil.which(args[0]):
                subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
                return True
        print("[RatDesk 消息] %s" % text)
        return False

    def _screenshot_png():
        """整屏截图 → PNG（把 BGRX 的 X 字节强制为 255 不透明，按 RGBA 编码）。"""
        g = _Grabber()
        try:
            cur, _prev, _mw, _mh, sw, sh = g.grab(1)
            memoryview(cur).cast("B")[3::4] = b"\xff" * (sw * sh)   # X → 不透明
            return _png_image4(bytes(cur), sw, sh)
        finally:
            g.close()

    def _capture_block_state():
        return "ok", ""            # X 服务器始终渲染，锁屏/屏保不妨碍 XGetImage

    def _is_remote_session():
        return False

    def switch_session_to_console():
        raise RuntimeError("仅 Windows RDP 会话支持切换到物理控制台")

    _hsleep = time.sleep          # Linux 的 nanosleep 本来就是高精度，无需特殊处理

    def _qpc():
        return int(time.perf_counter() * 1e9)

    def _qpc_freq():
        return 1000000000

else:
    _hsleep = time.sleep

    def _qpc():
        return int(time.perf_counter() * 1e9)

    def _qpc_freq():
        return 1000000000

    def _is_remote_session():
        return False

    def switch_session_to_console():
        raise RuntimeError("仅 Windows RDP 会话支持切换到物理控制台")


# ---- 虚拟 Xbox 360 手柄后端（Windows: 纯 ctypes 直连 ViGEmBus；Linux: /dev/uinput） ----

if os.name == "nt":
    import ctypes as _vct
    from ctypes import wintypes as _vwt

    _vk32 = _vct.WinDLL("kernel32", use_last_error=True)
    _vsa = _vct.WinDLL("setupapi", use_last_error=True)
    _VVP = _vct.c_void_p
    _V_INVALID_HANDLE = (1 << (_vct.sizeof(_VVP) * 8)) - 1

    class _VG_GUID(_vct.Structure):
        _fields_ = [("Data1", _vwt.DWORD), ("Data2", _vwt.WORD),
                    ("Data3", _vwt.WORD), ("Data4", _vct.c_ubyte * 8)]

    class _VG_SP_IF(_vct.Structure):
        _fields_ = [("cbSize", _vwt.DWORD), ("InterfaceClassGuid", _VG_GUID),
                    ("Flags", _vwt.DWORD), ("Reserved", _vct.c_size_t)]

    class _VG_OVERLAPPED(_vct.Structure):
        _fields_ = [("Internal", _vct.c_size_t), ("InternalHigh", _vct.c_size_t),
                    ("Offset", _vwt.DWORD), ("OffsetHigh", _vwt.DWORD),
                    ("hEvent", _VVP)]

    class _VG_CHECK_VER(_vct.Structure):
        _fields_ = [("Size", _vwt.ULONG), ("Version", _vwt.ULONG)]

    class _VG_PLUGIN(_vct.Structure):
        _fields_ = [("Size", _vwt.ULONG), ("SerialNo", _vwt.ULONG),
                    ("TargetType", _vwt.ULONG), ("VendorId", _vwt.USHORT),
                    ("ProductId", _vwt.USHORT)]

    class _VG_SERIAL(_vct.Structure):
        _fields_ = [("Size", _vwt.ULONG), ("SerialNo", _vwt.ULONG)]

    class _VG_XUSB_REPORT(_vct.Structure):
        _fields_ = [("wButtons", _vwt.USHORT), ("bLeftTrigger", _vct.c_ubyte),
                    ("bRightTrigger", _vct.c_ubyte), ("sThumbLX", _vct.c_short),
                    ("sThumbLY", _vct.c_short), ("sThumbRX", _vct.c_short),
                    ("sThumbRY", _vct.c_short)]

    class _VG_XUSB_SUBMIT(_vct.Structure):
        _fields_ = [("Size", _vwt.ULONG), ("SerialNo", _vwt.ULONG),
                    ("Report", _VG_XUSB_REPORT)]

    class _VG_XUSB_NOTIFY(_vct.Structure):
        _fields_ = [("Size", _vwt.ULONG), ("SerialNo", _vwt.ULONG),
                    ("LargeMotor", _vct.c_ubyte), ("SmallMotor", _vct.c_ubyte),
                    ("LedNumber", _vct.c_ubyte)]

    # {96E42B22-F5E9-42F8-B043-ED0F932F014F} — ViGEmBus 设备接口 GUID
    _VG_BUS_GUID = _VG_GUID(
        0x96E42B22, 0xF5E9, 0x42F8,
        (_vct.c_ubyte * 8)(0xB0, 0x43, 0xED, 0x0F, 0x93, 0x2F, 0x01, 0x4F))

    def _vg_ioctl(fn, access):
        # FILE_DEVICE_BUS_EXTENDER (0x2A), METHOD_BUFFERED (0)
        return (0x0000002A << 16) | (access << 14) | (fn << 2)

    _VG_IOCTL_PLUGIN = _vg_ioctl(0x801 + 0x000, 0x0002)
    _VG_IOCTL_UNPLUG = _vg_ioctl(0x801 + 0x001, 0x0002)
    _VG_IOCTL_CHECK_VER = _vg_ioctl(0x801 + 0x002, 0x0002)
    _VG_IOCTL_WAIT_READY = _vg_ioctl(0x801 + 0x003, 0x0002)
    _VG_IOCTL_XUSB_NOTIFY = _vg_ioctl(0x801 + 0x200, 0x0003)
    _VG_IOCTL_XUSB_SUBMIT = _vg_ioctl(0x801 + 0x201, 0x0002)

    _vsa.SetupDiGetClassDevsW.restype = _VVP
    _vsa.SetupDiGetClassDevsW.argtypes = [_vct.POINTER(_VG_GUID), _vwt.LPCWSTR, _VVP, _vwt.DWORD]
    _vsa.SetupDiEnumDeviceInterfaces.restype = _vwt.BOOL
    _vsa.SetupDiEnumDeviceInterfaces.argtypes = [_VVP, _VVP, _vct.POINTER(_VG_GUID), _vwt.DWORD, _VVP]
    _vsa.SetupDiGetDeviceInterfaceDetailW.restype = _vwt.BOOL
    _vsa.SetupDiGetDeviceInterfaceDetailW.argtypes = [_VVP, _VVP, _VVP, _vwt.DWORD, _vct.POINTER(_vwt.DWORD), _VVP]
    _vsa.SetupDiDestroyDeviceInfoList.argtypes = [_VVP]

    _vk32.CreateFileW.restype = _VVP
    _vk32.CreateFileW.argtypes = [_vwt.LPCWSTR, _vwt.DWORD, _vwt.DWORD, _VVP, _vwt.DWORD, _vwt.DWORD, _VVP]
    _vk32.DeviceIoControl.restype = _vwt.BOOL
    _vk32.DeviceIoControl.argtypes = [_VVP, _vwt.DWORD, _VVP, _vwt.DWORD, _VVP, _vwt.DWORD,
                                      _vct.POINTER(_vwt.DWORD), _vct.POINTER(_VG_OVERLAPPED)]
    _vk32.GetOverlappedResult.restype = _vwt.BOOL
    _vk32.GetOverlappedResult.argtypes = [_VVP, _vct.POINTER(_VG_OVERLAPPED), _vct.POINTER(_vwt.DWORD), _vwt.BOOL]
    _vk32.CreateEventW.restype = _VVP
    _vk32.CreateEventW.argtypes = [_VVP, _vwt.BOOL, _vwt.BOOL, _vwt.LPCWSTR]
    _vk32.SetEvent.argtypes = [_VVP]
    _vk32.ResetEvent.argtypes = [_VVP]
    _vk32.WaitForSingleObject.restype = _vwt.DWORD
    _vk32.WaitForSingleObject.argtypes = [_VVP, _vwt.DWORD]
    _vk32.WaitForMultipleObjects.restype = _vwt.DWORD
    _vk32.WaitForMultipleObjects.argtypes = [_vwt.DWORD, _vct.POINTER(_VVP), _vwt.BOOL, _vwt.DWORD]
    _vk32.CancelIoEx.restype = _vwt.BOOL
    _vk32.CancelIoEx.argtypes = [_VVP, _vct.POINTER(_VG_OVERLAPPED)]
    _vk32.CloseHandle.argtypes = [_VVP]

    def _vigem_find_paths():
        """枚举本机所有已启用的 ViGEmBus 设备路径。"""
        paths = []
        dev_info = _vsa.SetupDiGetClassDevsW(_vct.byref(_VG_BUS_GUID), None, None, 0x02 | 0x10)
        if not dev_info or dev_info == _V_INVALID_HANDLE:
            return paths
        try:
            idx = 0
            if_data = _VG_SP_IF()
            if_data.cbSize = _vct.sizeof(_VG_SP_IF)
            cb_detail = 8 if _vct.sizeof(_VVP) == 8 else 6
            while _vsa.SetupDiEnumDeviceInterfaces(dev_info, None, _vct.byref(_VG_BUS_GUID),
                                                   idx, _vct.byref(if_data)):
                idx += 1
                req = _vwt.DWORD(0)
                _vsa.SetupDiGetDeviceInterfaceDetailW(dev_info, _vct.byref(if_data), None, 0,
                                                      _vct.byref(req), None)
                if req.value <= 4:
                    continue
                buf = _vct.create_string_buffer(req.value)
                struct.pack_into("<I", buf, 0, cb_detail)
                if _vsa.SetupDiGetDeviceInterfaceDetailW(dev_info, _vct.byref(if_data), buf,
                                                         req.value, None, None):
                    paths.append(_vct.wstring_at(_vct.addressof(buf) + 4))
        finally:
            _vsa.SetupDiDestroyDeviceInfoList(dev_info)
        return paths

    def gamepad_backend_info():
        if _vigem_find_paths():
            return "vigem", True, "ViGEmBus 虚拟 Xbox 手柄驱动可用"
        return "none", False, "未检测到 ViGEmBus 驱动，请在被控端安装 ViGEmBus"

    class _GamepadSession:
        """单会话虚拟 Xbox 360 手柄管理器（最多 4 路，基于 ViGEmBus 原生 IOCTL）。"""

        def __init__(self, on_rumble=None):
            self._lock = threading.Lock()
            self._hbus = None
            self._ev = None
            self._slots = {}            # slot(0..3) -> {"serial": int, "stop": HANDLE, "thr": Thread}
            self._on_rumble = on_rumble
            self._failed_msg = None

        def _ioctl(self, code, in_buf, out_buf=None, timeout_ms=5000):
            if not self._hbus or not self._ev:
                return False, 6
            _vk32.ResetEvent(self._ev)
            ov = _VG_OVERLAPPED()
            ov.hEvent = self._ev
            xfer = _vwt.DWORD(0)
            out_p = _vct.byref(out_buf) if out_buf is not None else None
            out_sz = _vct.sizeof(out_buf) if out_buf is not None else 0
            ok = _vk32.DeviceIoControl(self._hbus, code, _vct.byref(in_buf), _vct.sizeof(in_buf),
                                       out_p, out_sz, _vct.byref(xfer), _vct.byref(ov))
            if not ok:
                err = _vct.get_last_error()
                if err != 997:                      # ERROR_IO_PENDING
                    return False, err
            wr = _vk32.WaitForSingleObject(self._ev, timeout_ms)
            if wr != 0:
                _vk32.CancelIoEx(self._hbus, _vct.byref(ov))
                return False, 1460                  # ERROR_TIMEOUT
            if not _vk32.GetOverlappedResult(self._hbus, _vct.byref(ov), _vct.byref(xfer), False):
                return False, _vct.get_last_error()
            return True, 0

        def _ensure_bus(self):
            if self._hbus:
                return True, ""
            paths = _vigem_find_paths()
            if not paths:
                return False, "未检测到 ViGEmBus 驱动，请在被控端安装 ViGEmBus"
            ev = _vk32.CreateEventW(None, True, False, None)
            if not ev:
                return False, "CreateEvent 失败"
            flags = 0x80 | 0x20000000 | 0x80000000 | 0x40000000   # NORMAL|NO_BUFFERING|WRITE_THROUGH|OVERLAPPED
            for p in paths:
                h = _vk32.CreateFileW(p, 0x80000000 | 0x40000000, 1 | 2, None, 3, flags, None)
                if not h or h == _V_INVALID_HANDLE:
                    continue
                self._hbus, self._ev = h, ev
                ver = _VG_CHECK_VER(_vct.sizeof(_VG_CHECK_VER), 0x0001)
                ok, _err = self._ioctl(_VG_IOCTL_CHECK_VER, ver, timeout_ms=2000)
                if ok:
                    return True, ""
                _vk32.CloseHandle(h)
                self._hbus = None
            _vk32.CloseHandle(ev)
            self._ev = None
            return False, "无法打开或校验 ViGEmBus 设备（驱动版本不匹配或无权限）"

        def _rumble_loop(self, slot, serial, stop_ev):
            io_ev = _vk32.CreateEventW(None, True, False, None)
            if not io_ev:
                return
            waits = (_VVP * 2)(stop_ev, io_ev)
            last = (0, 0)
            try:
                while True:
                    hbus = self._hbus
                    if not hbus:
                        break
                    _vk32.ResetEvent(io_ev)
                    ov = _VG_OVERLAPPED()
                    ov.hEvent = io_ev
                    req = _VG_XUSB_NOTIFY(_vct.sizeof(_VG_XUSB_NOTIFY), serial, 0, 0, 0)
                    xfer = _vwt.DWORD(0)
                    ok = _vk32.DeviceIoControl(
                        hbus, _VG_IOCTL_XUSB_NOTIFY, _vct.byref(req), req.Size,
                        _vct.byref(req), req.Size, _vct.byref(xfer), _vct.byref(ov))
                    if not ok and _vct.get_last_error() != 997:
                        break
                    wr = _vk32.WaitForMultipleObjects(2, waits, False, 0xFFFFFFFF)
                    if wr == 0:
                        _vk32.CancelIoEx(hbus, _vct.byref(ov))
                        break
                    if wr != 1:
                        break
                    if not _vk32.GetOverlappedResult(hbus, _vct.byref(ov), _vct.byref(xfer), False):
                        break
                    pair = (int(req.LargeMotor), int(req.SmallMotor))
                    if pair != last and self._on_rumble:
                        last = pair
                        try:
                            self._on_rumble(slot, pair[0], pair[1])
                        except Exception:
                            pass
            finally:
                _vk32.CloseHandle(io_ev)

        def add(self, slot, name=""):
            slot = max(0, min(3, int(slot)))
            with self._lock:
                if slot in self._slots:
                    return True, "vigem", "虚拟 Xbox 手柄 #%d 已就绪" % (slot + 1)
                ok, err_msg = self._ensure_bus()
                if not ok:
                    self._failed_msg = err_msg
                    return False, "none", err_msg
                serial = 0
                for cand in range(1, 17):
                    pl = _VG_PLUGIN(_vct.sizeof(_VG_PLUGIN), cand, 0, 0x045E, 0x028E)
                    pok, _ = self._ioctl(_VG_IOCTL_PLUGIN, pl, timeout_ms=3000)
                    if pok:
                        wr = _VG_SERIAL(_vct.sizeof(_VG_SERIAL), cand)
                        wok, werr = self._ioctl(_VG_IOCTL_WAIT_READY, wr, timeout_ms=5000)
                        if wok or werr == 87:        # 87 = ERROR_INVALID_PARAMETER (pre-1.17)
                            serial = cand
                            break
                        self._ioctl(_VG_IOCTL_UNPLUG, wr, timeout_ms=2000)
                if not serial:
                    return False, "vigem", "ViGEmBus 无空闲虚拟手柄槽位"
                stop_ev = _vk32.CreateEventW(None, True, False, None)
                thr = None
                if stop_ev and self._on_rumble:
                    thr = threading.Thread(
                        target=self._rumble_loop, args=(slot, serial, stop_ev),
                        daemon=True, name="ratdesk-xusb-rumble-%d" % slot)
                    thr.start()
                self._slots[slot] = {"serial": serial, "stop": stop_ev, "thr": thr}
                self._failed_msg = None
                _log("虚拟 Xbox 360 手柄已接入: slot=%d serial=%d (%s)" % (slot, serial, name or "Xbox"))
                return True, "vigem", "虚拟 Xbox 360 手柄 #%d 已接入" % (slot + 1)

        def update(self, slot, buttons, lt, rt, lx, ly, rx, ry):
            slot = max(0, min(3, int(slot)))
            if slot not in self._slots:
                if self._failed_msg:
                    return False
                ok, _be, _msg = self.add(slot)
                if not ok:
                    return False
            with self._lock:
                info = self._slots.get(slot)
                if not info:
                    return False
                sub = _VG_XUSB_SUBMIT()
                sub.Size = _vct.sizeof(_VG_XUSB_SUBMIT)
                sub.SerialNo = info["serial"]
                sub.Report.wButtons = int(buttons) & 0xFFFF
                sub.Report.bLeftTrigger = max(0, min(255, int(lt)))
                sub.Report.bRightTrigger = max(0, min(255, int(rt)))
                sub.Report.sThumbLX = max(-32768, min(32767, int(lx)))
                sub.Report.sThumbLY = max(-32768, min(32767, int(ly)))
                sub.Report.sThumbRX = max(-32768, min(32767, int(rx)))
                sub.Report.sThumbRY = max(-32768, min(32767, int(ry)))
                ok, _ = self._ioctl(_VG_IOCTL_XUSB_SUBMIT, sub, timeout_ms=500)
                return ok

        def reset_all(self):
            for s in list(self._slots.keys()):
                try:
                    self.update(s, 0, 0, 0, 0, 0, 0, 0)
                except Exception:
                    pass

        def remove(self, slot):
            slot = max(0, min(3, int(slot)))
            with self._lock:
                info = self._slots.pop(slot, None)
                if not info:
                    return
                if info.get("stop"):
                    _vk32.SetEvent(info["stop"])
                try:
                    un = _VG_SERIAL(_vct.sizeof(_VG_SERIAL), info["serial"])
                    self._ioctl(_VG_IOCTL_UNPLUG, un, timeout_ms=2000)
                except Exception:
                    pass
                thr = info.get("thr")
                if thr and thr.is_alive():
                    thr.join(timeout=0.5)
                if info.get("stop"):
                    _vk32.CloseHandle(info["stop"])
                _log("虚拟 Xbox 360 手柄已拔出: slot=%d serial=%d" % (slot, info["serial"]))

        def close(self):
            for s in list(self._slots.keys()):
                self.remove(s)
            with self._lock:
                if self._hbus:
                    try:
                        _vk32.CloseHandle(self._hbus)
                    except Exception:
                        pass
                    self._hbus = None
                if self._ev:
                    try:
                        _vk32.CloseHandle(self._ev)
                    except Exception:
                        pass
                    self._ev = None

else:
    def gamepad_backend_info():
        if os.path.exists("/dev/uinput") and os.access("/dev/uinput", os.W_OK):
            return "uinput", True, "/dev/uinput 虚拟 Xbox 手柄可用"
        return "none", False, "未找到可写的 /dev/uinput（需加载 uinput 模块并赋予写权限）"

    class _GamepadSession:
        """Linux 虚拟 Xbox 360 手柄管理器（纯标准库 fcntl + /dev/uinput）。"""

        _UI_SET_EVBIT = 0x40045564
        _UI_SET_KEYBIT = 0x40045565
        _UI_SET_ABSBIT = 0x40045567
        _UI_DEV_CREATE = 0x5501
        _UI_DEV_DESTROY = 0x5502
        _EV_SYN, _EV_KEY, _EV_ABS = 0x00, 0x01, 0x03
        # XUSB 位掩码 → Linux BTN_*（不含十字键，十字键走 ABS_HAT0X/Y）
        _BTN_MAP = (
            (0x1000, 0x130), (0x2000, 0x131), (0x4000, 0x133), (0x8000, 0x134),
            (0x0100, 0x136), (0x0200, 0x137), (0x0020, 0x13A), (0x0010, 0x13B),
            (0x0400, 0x13C), (0x0040, 0x13D), (0x0080, 0x13E),
        )
        # ABS_X=0, ABS_Y=1, ABS_Z=2(LT), ABS_RX=3, ABS_RY=4, ABS_RZ=5(RT), HAT0X=16, HAT0Y=17
        _ABS_RANGES = {
            0: (-32768, 32767), 1: (-32768, 32767), 2: (0, 255),
            3: (-32768, 32767), 4: (-32768, 32767), 5: (0, 255),
            16: (-1, 1), 17: (-1, 1),
        }

        def __init__(self, on_rumble=None):
            self._lock = threading.Lock()
            self._slots = {}
            self._failed_msg = None

        def add(self, slot, name=""):
            slot = max(0, min(3, int(slot)))
            with self._lock:
                if slot in self._slots:
                    return True, "uinput", "虚拟 Xbox 手柄 #%d 已就绪" % (slot + 1)
                try:
                    import fcntl
                    fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
                except OSError as e:
                    self._failed_msg = "打开 /dev/uinput 失败: %s" % e
                    return False, "none", self._failed_msg
                try:
                    fcntl.ioctl(fd, self._UI_SET_EVBIT, self._EV_SYN)
                    fcntl.ioctl(fd, self._UI_SET_EVBIT, self._EV_KEY)
                    fcntl.ioctl(fd, self._UI_SET_EVBIT, self._EV_ABS)
                    for _, code in self._BTN_MAP:
                        fcntl.ioctl(fd, self._UI_SET_KEYBIT, code)
                    absmax, absmin, absfuzz, absflat = [0] * 64, [0] * 64, [0] * 64, [0] * 64
                    for ac, (lo, hi) in self._ABS_RANGES.items():
                        fcntl.ioctl(fd, self._UI_SET_ABSBIT, ac)
                        absmin[ac], absmax[ac] = lo, hi
                    dev_name = b"Microsoft X-Box 360 pad"[:79].ljust(80, b"\x00")
                    uud = struct.pack(
                        "<80sHHHHI64i64i64i64i",
                        dev_name, 0x0003, 0x045E, 0x028E, 0x0110, 0,
                        *absmax, *absmin, *absfuzz, *absflat)
                    os.write(fd, uud)
                    fcntl.ioctl(fd, self._UI_DEV_CREATE)
                except OSError as e:
                    os.close(fd)
                    self._failed_msg = "创建 uinput 手柄失败: %s" % e
                    return False, "none", self._failed_msg
                self._slots[slot] = fd
                self._failed_msg = None
                _log("Linux 虚拟 Xbox 360 手柄已接入: slot=%d (%s)" % (slot, name or "Xbox"))
                return True, "uinput", "虚拟 Xbox 360 手柄 #%d 已接入" % (slot + 1)

        def update(self, slot, buttons, lt, rt, lx, ly, rx, ry):
            slot = max(0, min(3, int(slot)))
            if slot not in self._slots:
                if self._failed_msg:
                    return False
                if not self.add(slot)[0]:
                    return False
            with self._lock:
                fd = self._slots.get(slot)
                if fd is None:
                    return False
                b = int(buttons) & 0xFFFF
                evs = []
                for mask, code in self._BTN_MAP:
                    evs.append((self._EV_KEY, code, 1 if (b & mask) else 0))
                hat_x = (1 if (b & 0x0008) else 0) - (1 if (b & 0x0004) else 0)
                hat_y = (1 if (b & 0x0002) else 0) - (1 if (b & 0x0001) else 0)
                # Linux xpad 约定 ABS_Y/RY 向上为负，与 XInput 相反
                ly_l = max(-32768, min(32767, -int(ly)))
                ry_l = max(-32768, min(32767, -int(ry)))
                for ac, val in (
                    (0, max(-32768, min(32767, int(lx)))), (1, ly_l),
                    (2, max(0, min(255, int(lt)))),
                    (3, max(-32768, min(32767, int(rx)))), (4, ry_l),
                    (5, max(0, min(255, int(rt)))),
                    (16, hat_x), (17, hat_y),
                ):
                    evs.append((self._EV_ABS, ac, val))
                evs.append((self._EV_SYN, 0, 0))
                try:
                    os.write(fd, b"".join(struct.pack("@llHHi", 0, 0, t, c, v) for t, c, v in evs))
                    return True
                except OSError:
                    return False

        def reset_all(self):
            for s in list(self._slots.keys()):
                self.update(s, 0, 0, 0, 0, 0, 0, 0)

        def remove(self, slot):
            slot = max(0, min(3, int(slot)))
            with self._lock:
                fd = self._slots.pop(slot, None)
                if fd is not None:
                    try:
                        import fcntl
                        fcntl.ioctl(fd, self._UI_DEV_DESTROY)
                    except Exception:
                        pass
                    try:
                        os.close(fd)
                    except Exception:
                        pass

        def close(self):
            for s in list(self._slots.keys()):
                self.remove(s)


_QPC_HZ = _qpc_freq()


def _qpc_sec():
    return _qpc() / _QPC_HZ


def _wait_wake(ev, timeout):
    """等待事件被置位，最多 timeout 秒；返回事件当前是否置位。

    短超时用高精度定时器分段等待，这样既能被及时唤醒，又不会在到点后多睡十几毫秒。
    """
    if timeout <= 0:
        return ev.is_set()
    if timeout >= 0.25 or _hsleep is time.sleep:
        return ev.wait(timeout)
    end = time.perf_counter() + timeout
    while not ev.is_set():
        rem = end - time.perf_counter()
        if rem <= 0:
            break
        _hsleep(min(rem, 0.001))
    return ev.is_set()


def _changed_rects(cur, prev, sw, sh, T=TILE):
    """比较前后两屏，返回变化矩形 [(x, y, w, h)]（像素）。

    先按整行 memcmp 快速排除静止的瓦片行，再把变化的瓦片按行合并成连续段、
    上下相邻的段继续合并成矩形。全屏变化时收敛为 1 个矩形，局部变化时就是局部。
    """
    stride = sw * 4
    tcols = (sw + T - 1) // T
    rects, active = [], []            # active: [tx0, tx1, y0, y1]，仍可向下生长
    for ty in range((sh + T - 1) // T):
        ya, yb = ty * T, min((ty + 1) * T, sh)
        row_dirty = False
        for y in range(ya, yb):
            o = y * stride
            if cur[o:o + stride] != prev[o:o + stride]:
                row_dirty = True
                break
        runs = []
        if row_dirty:
            probes = 0
            for tx in range(tcols):
                x0, x1 = tx * T * 4, min((tx + 1) * T, sw) * 4
                if probes > 300:
                    hit = True          # 极端破碎的画面：保守起见把余下的都当作已变化
                else:
                    hit = False
                    for y in range(ya, yb):
                        probes += 1
                        o = y * stride
                        if cur[o + x0:o + x1] != prev[o + x0:o + x1]:
                            hit = True
                            break
                if hit:
                    if runs and runs[-1][1] == tx:       # 与上一段连着
                        runs[-1][1] = tx + 1
                    else:
                        runs.append([tx, tx + 1])
        nxt = []
        used = [False] * len(active)
        for a, b in runs:
            merged = False
            for i, r in enumerate(active):
                if not used[i] and a <= r[1] and r[0] <= b:       # 列范围重叠或紧邻
                    r[0], r[1], r[3] = min(r[0], a), max(r[1], b), yb
                    used[i] = True
                    nxt.append(r)
                    merged = True
                    break
            if not merged:
                nxt.append([a, b, ya, yb])
        for i, r in enumerate(active):
            if not used[i]:
                rects.append((r[0] * T, r[2], min(r[1] * T, sw) - r[0] * T, r[3] - r[2]))
        active = nxt
    for r in active:
        rects.append((r[0] * T, r[2], min(r[1] * T, sw) - r[0] * T, r[3] - r[2]))
    return rects


def _extract_rect(buf, stride, x, y, w, h):
    """把 BGRX 缓冲里的一个矩形按行拷成紧凑块。"""
    x0 = x * 4
    rw = w * 4
    if rw == stride:                               # 全宽矩形：行与行本来就连续
        return buf[y * stride:(y + h) * stride]
    return b"".join([buf[(y + i) * stride + x0:(y + i) * stride + x0 + rw] for i in range(h)])


def _blit_rect(buf, stride, x, y, w, h, data, off=0):
    """把紧凑块写回带行跨度的缓冲（_extract_rect 的逆操作）。"""
    x0 = x * 4
    rw = w * 4
    for i in range(h):
        o = (y + i) * stride + x0
        buf[o:o + rw] = data[off:off + rw]
        off += rw


_ZPOOL = None
_ZPOOL_LOCK = threading.Lock()


def _zpool():
    """zlib 释放 GIL，用常驻线程池并行压缩/解压（16 核机器上整帧压缩 21ms → 13ms）。"""
    global _ZPOOL
    with _ZPOOL_LOCK:
        if _ZPOOL is None:
            _ZPOOL = ThreadPoolExecutor(max_workers=min(16, os.cpu_count() or 2))
    return _ZPOOL


def _frame_header(sw, sh, scale, rects, full, nchunk, raw_total, jpeg=False):
    flags = (1 if full else 0) | (2 if jpeg else 0)
    return b"".join([
        struct.pack(">BHHBBH", 2, sw, sh, flags, scale, len(rects)),
        b"".join([struct.pack(">HHHH", *r) for r in rects]),
        struct.pack(">II", nchunk, raw_total)])


def _send_jpeg_frame(tls, sw, sh, scale, rect, jpg, full):
    """发送单矩形 JPEG 帧（flags bit1=1，nrect=1，nchunk=1，头与载荷一次 sendall）。"""
    n = len(jpg)
    head = _frame_header(sw, sh, scale, [rect], full, 1, n, jpeg=True)
    blob = b"".join([struct.pack(">I", len(head)), head,
                     struct.pack(">III", n + 8, n, n), jpg])
    t_s0 = time.perf_counter()
    tls.sendall(blob)
    return len(blob), time.perf_counter() - t_s0


def _send_frame(tls, sw, sh, scale, rects, raw, full, level):
    """编码并发送一帧：1 个帧头包 + nchunk 个数据包，流水线化。

    每块压完立即发送，与后面各块的压缩重叠；对端也是收到一块解一块。
    单块压不动（收益不到一成）就直接发原始数据，对端也省了解压。
    数据包格式：u32 comp_len | u32 raw_len | 数据（两者相等 = 未压缩）。
    返回 (线上字节数, 发送耗时秒) —— 发送耗时单独返回：
    它反映链路是否跟得上，节奏控制要用它，但不该算进编码预算。
    """
    CH = _DESKTOP_CHUNK
    n = len(raw)
    bounds = [(a, min(a + CH, n)) for a in range(0, n, CH)]
    head = _frame_header(sw, sh, scale, rects, full, len(bounds), n)
    if n <= _DESKTOP_SYNC_MAX:
        # 小帧（鼠标移动、局部刷新这类最常见的交互帧）就地同步压缩，
        # 并把帧头与所有分块拼成一次 sendall：省去多次 TLS 记录头与 TCP 分片。
        parts = [struct.pack(">I", len(head)), head]
        for a, b in bounds:
            c = zlib.compress(raw[a:b], level)
            if len(c) >= (b - a) * 0.90:
                c = raw[a:b]
            parts.append(struct.pack(">III", len(c) + 8, len(c), b - a))
            parts.append(c)
        blob = b"".join(parts)
        t_s0 = time.perf_counter()
        tls.sendall(blob)
        return len(blob), time.perf_counter() - t_s0
    pool = _zpool()
    # 后面的块先丢给线程池在后台压，当前线程就地压首块，并把帧头 + 首块合并一次发出
    futs = [pool.submit(zlib.compress, raw[a:b], level) for a, b in bounds[1:]]
    a, b = bounds[0]
    c = zlib.compress(raw[a:b], level)
    if len(c) >= (b - a) * 0.90:
        c = raw[a:b]
    first_blob = b"".join([struct.pack(">I", len(head)), head,
                           struct.pack(">III", len(c) + 8, len(c), b - a), c])
    t_s0 = time.perf_counter()
    tls.sendall(first_blob)
    t_send = time.perf_counter() - t_s0
    sent = len(first_blob)
    for (a, b), f in zip(bounds[1:], futs):
        c = f.result()
        if len(c) >= (b - a) * 0.90:
            c = raw[a:b]
        blk = b"".join([struct.pack(">III", len(c) + 8, len(c), b - a), c])
        t_s0 = time.perf_counter()
        tls.sendall(blk)
        t_send += time.perf_counter() - t_s0
        sent += len(blk)
    return sent, t_send


def _png_chunk(tag, payload):
    return (struct.pack(">I", len(payload)) + tag + payload
            + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF))


def _png_image(rgb, cols, rows):
    """最小 PNG 编码器（8bit RGB，zlib 压缩，全 C 速度）。供 tkinter 显示远端瓦片。"""
    stride = cols * 3
    raw = bytearray(rows * (stride + 1))
    p = 0
    for y in range(rows):
        raw[p] = 0                      # filter: None
        raw[p + 1:p + 1 + stride] = rgb[y * stride:(y + 1) * stride]
        p += stride + 1
    ihdr = struct.pack(">IIBBBBB", cols, rows, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 1))
            + _png_chunk(b"IEND", b""))


def _png_image4(rgba, cols, rows):
    """PNG 编码器（8bit RGBA）：X11 截图直接复用 BGRX→(X=255) 的缓冲，零转换。"""
    stride = cols * 4
    raw = bytearray(rows * (stride + 1))
    p = 0
    for y in range(rows):
        raw[p] = 0                      # filter: None
        raw[p + 1:p + 1 + stride] = rgba[y * stride:(y + 1) * stride]
        p += stride + 1
    ihdr = struct.pack(">IIBBBBB", cols, rows, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 1))
            + _png_chunk(b"IEND", b""))


def desktop_stream_loop(tls, rec):
    """远程桌面画面流：变化驱动。

    - 画面活跃（有输入、或上一帧仍有变化）时连续抓屏：抓屏约 16ms，主要是在等桌面合成器
      的垂直同步，连续抓才能把这段时间藏进合成周期里，而不是发一帧歇一歇。
    - 画面静止后逐步退避（4ms → 50ms），任何输入事件都会立刻唤醒。
    - "auto" 画质自适应分辨率：编码耗时持续超出帧预算就降到半分辨率（数据量约 1/4），
      恢复为局部小变化并稳定一会儿后再切回原始分辨率。
    """
    try:
        # 20 秒：健康的内网客户端不会让 sendall 卡这么久；卡住说明对端已失联/崩溃，
        # 早点回收线程与 40MB 位图（以前是 600 秒，孤儿会话会把内存吃光导致抓屏失败）
        tls.settimeout(20)
        wake = rec.setdefault("wake", threading.Event())
        ack_ev = rec.setdefault("ack_ev", threading.Event())
        ev_q = rec.setdefault("stream_events", queue.Queue())
        use_ack = bool(rec.get("use_ack"))
        use_jpeg = bool(rec.get("use_jpeg")) and (_GDIP_JPEG is not None)
        sent_seq = 0
        max_inflight = 3           # 在途帧窗口：3 帧既能跑满 30~60fps 管线，又严格锁死排队延迟
        auto_jq = _JPEG_QUALITY["auto"]
        grab = _Grabber()
        mons = rec.get("mons") or _monitors_or_default()
        if not mons:                              # 理论上不会发生，防御性兜底
            mons = _monitors_or_default()
        mon_idx = max(0, min(int(rec.get("mon") or 0), len(mons) - 1))
        key = None                 # (sw, sh)，变化即发全帧
        cur_shape = None
        clip_last = None
        t_shape = t_clip = 0.0
        idle = 0.004               # 静止时的探测间隔，逐步退避到 50ms
        active_until = 0.0
        hot_until = 0.0            # 输入之后的一小段时间：连续追帧
        t_next = t_hot = 0.0
        changed_last = False       # 上一屏是否发了帧
        base_scale = max(1, int(rec.get("max_scale") or 1))   # 控制端屏幕宽度决定的下限
        auto_scale = base_scale
        slow = fast = 0
        scale_switch_t = 0.0       # 上次自适应切换时刻：4 秒驻留，防止来回切造成画质闪烁
        while True:
            q = rec.get("quality", "auto")
            p_scale, fps_max, level = QUALITY_PRESETS.get(q, QUALITY_PRESETS["auto"])
            scale = auto_scale if q == "auto" else p_scale
            budget = 1.0 / fps_max
            now = time.perf_counter()
            # 追帧（抓完立刻再抓）：刚有输入、或画面活跃但还没抓到变化。
            # 输入之后不受帧率上限约束 —— 那一屏若还没包含输入引起的重绘，必须马上补抓。
            # 但链路已经积压时不再追帧：抢抓出来的帧只会排在 TCP 队列后面，
            # 既到不了也没意义，按节奏走的下一帧抓的本来就是最新画面。
            chase = (not rec.get("link_behind")) and (
                now < hot_until or (not changed_last and now < active_until))
            if chase:
                wait = max(0.0, t_hot - now)
            elif changed_last:
                wait = max(0.0, t_next - now)       # 刚发过帧：按画质档的帧率上限走
            else:
                wait = idle                         # 静止：退避探测
            triggered = _wait_wake(wake, wait)
            wake.clear()
            if triggered:
                active_until = hot_until = time.perf_counter() + 0.15
                # 稍等系统把注入的事件派发出去（抓屏本身会等到下一次桌面合成）
                _hsleep(0.001)
            if use_ack and sent_seq - rec.get("acked_seq", 0) >= max_inflight:
                # 在途帧已达窗口上限：等控制端消费完再抓新屏，防止 TCP/Wi-Fi 积压旧帧
                t_w = time.perf_counter()
                while sent_seq - rec.get("acked_seq", 0) >= max_inflight:
                    if rec.get("input_closed") or time.perf_counter() - t_w > 0.35:
                        break
                    ack_ev.wait(0.03)
                    ack_ev.clear()
            mons = rec.get("mons") or mons                 # 可能被 mon 操作替换
            want_idx = max(0, min(int(rec.get("mon") or 0), len(mons) - 1))
            mon_changed = want_idx != mon_idx
            mon_idx = want_idx
            if not mons:
                break
            m = mons[mon_idx]
            t0 = time.perf_counter()
            cur = None
            last_err = None
            for attempt in range(3):
                try:
                    cur, prev, w, h, sw, sh = grab.grab(scale, m["x"], m["y"], m["w"], m["h"])
                    last_err = None
                    break
                except OSError as e:
                    last_err = e
                    # 重来一次：丢掉旧的屏幕 DC 与 DIB（分辨率变化/会话重连后它们会失效），
                    # 并重新枚举显示器（拔插屏、改分辨率会让旧矩形越界）
                    grab.close()
                    fresh = _monitors_or_default()
                    rec["mons"] = fresh
                    mons = fresh
                    mon_idx = max(0, min(mon_idx, len(mons) - 1))
                    m = mons[mon_idx]
                    if attempt >= 1:
                        # 前两次都没成：改用"实际桌面表面"尺寸抓（整屏）。
                        # EnumDisplaySettings 报的是配置的模式尺寸，RDP 窗口缩放/最小化后
                        # 会话实际表面可能更小，按旧尺寸 BitBlt 必然越界。
                        pw_, ph_ = _physical_desktop()
                        m = {"x": 0, "y": 0, "w": pw_, "h": ph_, "primary": True}
                        mons = [m]
                        rec["mons"] = mons
                        mon_idx = 0
                        rec["resync"] = True
                    time.sleep(0.15 * (attempt + 1))
            if last_err is not None:
                state, why = _capture_block_state()
                if state == "ok":
                    # 会话是 Active、桌面也正常，但就是抓不到：
                    # 常见于 RDP 客户端最小化/被完全遮住——会话没有被显示，系统不提供画面表面。
                    state = "no-surface"
                    why = ("被控端画面当前不可截取：该会话没有被显示"
                           "（RDP 客户端最小化、或被其他窗口完全遮住时常见）。"
                           "把被控端的 RDP 窗口显示出来即可自动恢复。")
                rec["paused"] = True
                _log("桌面流暂停：%s（每 0.5 秒重试，恢复后自动继续）" % why)
                try:
                    send_msg(tls, {"op": "paused", "reason": state, "msg": why})
                except Exception:
                    return
                waited = 0
                while True:
                    # 暂停期间直接试抓一帧：成功就说明真的恢复了（解锁/窗口重新显示）
                    try:
                        cur, prev, w, h, sw, sh = grab.grab(scale, m["x"], m["y"],
                                                            m["w"], m["h"])
                        last_err = None
                        break
                    except OSError:
                        pass
                    if waited % 40 == 39:           # 每 20 秒一次心跳，顺带探测对端是否还在
                        try:
                            send_msg(tls, {"op": "paused", "reason": state, "msg": why})
                        except Exception:
                            return
                    _hsleep(0.5)
                    waited += 1
                rec["paused"] = False
                _log("被控端画面恢复，继续推送")
                try:
                    send_msg(tls, {"op": "resumed"})
                except Exception:
                    return
                rec["resync"] = True
                wake.set()
                t0 = time.perf_counter()
                t_grab = 0.0
            t_grab = time.perf_counter() - t0
            t_hot = t0 + (0.010 if fps_max >= 60 else 0.016)   # 追帧节拍匹配 60Hz/30Hz 合成周期
            rec["cur_scale"] = scale                # 输入注入换算虚拟屏坐标要用
            if _DEBUG_DT:
                print("[DT] %.6f trig=%d wait=%.1f grab=%.1f"
                      % (_qpc_sec() - (time.perf_counter() - t0), 1 if triggered else 0, wait * 1000,
                         (time.perf_counter() - t0) * 1000), file=sys.stderr, flush=True)
            full = prev is None or (sw, sh) != key or rec.get("resync") or mon_changed
            rec["resync"] = False
            if full:
                key = (sw, sh)
                rects = [(0, 0, sw, sh)]
            else:
                rects = _changed_rects(cur, prev, sw, sh)
            # 顺带捎带光标形状/位置/可见性与远端剪贴板变化（走同一条连接，JSON 消息）
            now = time.perf_counter()
            if now - t_shape > 0.033:
                t_shape = now
                shp, cx, cy, vis = cursor_state()
                in_mon = (m["x"] <= cx < m["x"] + m["w"]
                          and m["y"] <= cy < m["y"] + m["h"])
                cfx = max(0, min(sw - 1, (cx - m["x"]) // scale))
                cfy = max(0, min(sh - 1, (cy - m["y"]) // scale))
                cvis = bool(vis and in_mon)
                cinfo = (shp, cfx, cfy, cvis)
                if cinfo != cur_shape:
                    cur_shape = cinfo
                    send_msg(tls, {"op": "cursor", "shape": shp,
                                   "x": cfx, "y": cfy, "vis": cvis})
            if now - t_clip > 0.5 and rec.get("clip_sync") and not SERVER_RO:
                t_clip = now
                txt = clip_get_text()
                if txt is not None and txt != clip_last:
                    clip_last = txt
                    send_msg(tls, {"op": "clip", "text": txt})
            while True:
                try:
                    send_msg(tls, ev_q.get_nowait())
                except queue.Empty:
                    break
            if not rects:
                idle = min(idle * 1.6 + 0.004, 0.05)
                changed_last = False
                if _DEBUG_DT:
                    print("[DT]     无变化 idle=%.1f" % (idle * 1000), file=sys.stderr, flush=True)
                continue
            idle = 0.004
            changed_last = True
            active_until = time.perf_counter() + 0.15       # 画面还在动：保持连续抓屏
            stride = sw * 4
            t_diff = time.perf_counter() - t0
            changed_bytes = sum(r[2] * r[3] for r in rects) * 4
            jpg_sent = False
            if use_jpeg and changed_bytes >= _JPEG_MIN_RAW:
                # 大面积变化（滚动/拖窗/视频/全帧）：用 Windows 原生 GDI+ 零拷贝直出 JPEG，
                # 体积比无损 zlib 小 15~25 倍、安卓端硬件加速 5ms 直解，把帧率从 7~10fps 拉到 30~60fps
                bx0 = min(r[0] for r in rects)
                by0 = min(r[1] for r in rects)
                bx1 = max(r[0] + r[2] for r in rects)
                by1 = max(r[1] + r[3] for r in rects)
                bw, bh = bx1 - bx0, by1 - by0
                if bw >= 32 and bh >= 32:
                    jq = auto_jq if q == "auto" else _JPEG_QUALITY.get(q, 76)
                    jpg = _GDIP_JPEG[1](cur, stride, bx0, by0, bw, bh, jq)
                    if jpg:
                        t_ext = time.perf_counter() - t0
                        nbytes, t_send = _send_jpeg_frame(tls, sw, sh, scale, (bx0, by0, bw, bh), jpg, full)
                        jpg_sent = True
            if not jpg_sent:
                raw = b"".join([_extract_rect(cur, stride, *r) for r in rects])
                t_ext = time.perf_counter() - t0
                nbytes, t_send = _send_frame(tls, sw, sh, scale, rects, raw, full, level)
            sent_seq += 1
            rec["sent_seq"] = sent_seq
            t_proc = time.perf_counter() - t0
            t_enc = t_proc - t_send               # 编码耗时（不含网络发送）
            rec["stat"] = {"ms": t_proc * 1000, "enc": t_enc * 1000,
                           "send": t_send * 1000, "scale": scale,
                           "rects": len(rects), "bytes": nbytes, "jpeg": jpg_sent}
            # 链路是否跟不上：一帧的发送比帧周期还长，或在途帧达到窗口上限，说明对端/链路来不及消化，
            # 这时再按帧率上限猛灌只会让"输入→画面"延迟越堆越高（实测 p90 312ms）。
            inflight = (sent_seq - rec.get("acked_seq", 0)) if use_ack else 0
            link_behind = (t_send > budget) or (inflight >= max_inflight)
            rec["link_behind"] = link_behind
            if q == "auto" and jpg_sent:
                # 链路吃紧时动态微调 JPEG 质量（76 → 52）保帧率，流畅后再平滑回升
                if t_send > 0.022 or inflight >= max_inflight:
                    auto_jq = max(52, auto_jq - 4)
                elif t_send < 0.008 and inflight <= 1 and auto_jq < _JPEG_QUALITY["auto"]:
                    auto_jq = min(_JPEG_QUALITY["auto"], auto_jq + 2)
            if _DEBUG_DT:
                print("[DT]     发帧 rects=%d %.0fKB 合计=%.1fms scale=%d (抓屏 %.1f 差分 %.1f 提取 %.1f 发送 %.1f)"
                      % (len(rects), nbytes / 1024, t_proc * 1000, scale,
                         t_grab * 1000, (t_diff - t_grab) * 1000,
                         (t_ext - t_diff) * 1000, t_send * 1000),
                      file=sys.stderr, flush=True)
            if q == "auto":
                changed = sum(r[2] * r[3] for r in rects) / float(sw * sh)
                # 自适应分辨率只看编码耗时。之前把网络发送也算进预算：
                # 链路一慢就永久掉到半分辨率（"画质很糊"），而 CPU 其实很闲。
                # 网络慢的正确做法是按发送耗时降帧率（下面的节奏控制）。
                if t_enc > budget * 2.5:
                    slow += 1
                    fast = 0
                elif t_enc < budget * 0.8:
                    fast += 1
                    slow = 0
                else:
                    slow = fast = 0
                if (slow >= 8 and base_scale == 1 and auto_scale < 2
                        and time.perf_counter() - scale_switch_t > 4.0):
                    auto_scale = 2
                    slow = fast = 0
                    scale_switch_t = time.perf_counter()
                    _log("画质自适应：编码 %.0fms 超预算，降到半分辨率（至少维持 4 秒）"
                         % (t_enc * 1000))
                elif fast >= 30 and auto_scale > base_scale and time.perf_counter() - scale_switch_t > 4.0:
                    auto_scale = base_scale
                    slow = fast = 0
                    scale_switch_t = time.perf_counter()
                    _log("画质自适应：编码 %.0fms 恢复正常，切回原始分辨率"
                         % (t_enc * 1000))
            # 帧间节奏 = max(帧率上限, 上一帧发送耗时)。链路饱和时按它的
            # 实际吞吐走，TCP 队列保持在 1 帧左右，延迟稳定在一帧时间内。
            t_next = t0 + max(budget, t_send)
    except (ConnectionError, ssl.SSLError, socket.timeout) as e:
        _log("桌面流结束：控制端断开（%s）" % type(e).__name__)
    except OSError as e:
        _log("桌面流结束：系统错误 %s" % e)
        _notify_stream_end(tls, "被控端抓屏失败（%s）" % e)
    except ValueError as e:
        _log("桌面流结束：数据异常 %s" % e)
        _notify_stream_end(tls, "被控端画面数据异常（%s）" % e)
    except Exception as e:
        _log("桌面流异常: %s: %s" % (type(e).__name__, e))
        _notify_stream_end(tls, "被控端内部错误（%s: %s）" % (type(e).__name__, e))
    finally:
        try:
            grab.close()          # 必须释放，否则每个会话泄漏约 40MB
        except Exception:
            pass
        try:
            tls.close()
        except Exception:
            pass


def _notify_stream_end(tls, msg):
    """画面流异常结束时，把原因发给控制端，省得它只看到"连接被对端关闭"。"""
    try:
        send_msg(tls, {"op": "stream_end", "msg": msg})
    except Exception:
        pass


def desktop_input_loop(tls, rec):
    """远程桌面输入：收控制端键鼠/Xbox 手柄事件并注入；唤醒画面流；仅查看模式忽略注入。"""
    wake = rec.setdefault("wake", threading.Event())
    ev_q = rec.setdefault("stream_events", queue.Queue())

    def _push_stream(msg):
        ev_q.put(msg)
        wake.set()

    def _on_rumble(slot, lm, sm):
        _push_stream({"op": "rumble", "id": slot, "lm": lm, "sm": sm})

    pads = _GamepadSession(on_rumble=_on_rumble)
    try:
        tls.settimeout(1800)
        ack_ev = rec.setdefault("ack_ev", threading.Event())
        down = set()                      # 远端仍处于按下状态的按键，失焦时统一释放
        while True:
            m = recv_msg(tls)
            op = m.get("op")
            if op == "ack":
                seq = int(m.get("seq") or 0)
                if seq > rec.get("acked_seq", 0):
                    rec["acked_seq"] = seq
                    ack_ev.set()
                continue
            if op == "bye":
                send_msg(tls, {"ok": True})
                return
            if op == "quality":
                rec["quality"] = m.get("q") if m.get("q") in QUALITY_PRESETS else "auto"
                continue
            if op == "resync":
                rec["resync"] = True
                wake.set()
                continue
            if op == "clipsync":
                rec["clip_sync"] = bool(m.get("on", True))
                continue
            if op == "mon":
                n = int(m.get("i") or 0)
                if 0 <= n < len(rec.get("mons") or []):
                    rec["mon"] = n
                    rec["resync"] = True            # 流循环据此强制发全帧
                    wake.set()
                continue
            if op == "release":           # 控制端窗口失焦：松开所有键、鼠标键与手柄输入
                for vk in list(down):
                    try:
                        inject_key(vk, up=True)
                    except Exception:
                        pass
                down.clear()
                for btn in (1, 2, 3, 4, 5):
                    try:
                        inject_button(btn, False)
                    except Exception:
                        pass
                pads.reset_all()
                continue
            if op == "clip":
                if not rec.get("ro"):
                    try:
                        clip_set_text(m.get("text") or "")
                        rec["clip_last"] = m.get("text") or ""
                    except Exception as e:
                        _log("写入剪贴板失败: %s" % e)
                continue
            if op == "view":
                rec["ro"] = bool(m.get("ro"))
                continue
            if op == "pad_del":
                pads.remove(int(m.get("id") or 0))
                continue
            if rec.get("ro"):
                continue
            if op == "pad_add":
                slot = max(0, min(3, int(m.get("id") or 0)))
                ok, backend, msg = pads.add(slot, str(m.get("name") or ""))
                _push_stream({"op": "pad_status", "id": slot, "ok": ok,
                              "backend": backend, "msg": msg})
                continue
            if rec.get("paused") and op in ("mm", "mr", "md", "mu", "wh", "whh", "kd", "ku", "pad"):
                continue        # 画面暂停时看不到远端，注入键鼠/手柄等于盲操作，屏蔽掉
            try:
                if op == "mm":
                    # 控制端发来的是"当前显示器画面内"的坐标；还原成虚拟屏坐标。
                    # 注入用平台原语：Windows 走 SendInput(VIRTUALDESK)，X11 走 XTest
                    mons_i = rec.get("mons") or []
                    if mons_i:
                        mon = mons_i[max(0, min(int(rec.get("mon") or 0),
                                                len(mons_i) - 1))]
                    else:
                        pw, ph = _physical_desktop()
                        mon = {"x": 0, "y": 0, "w": pw, "h": ph}
                    sc = rec.get("cur_scale") or 1
                    vx = mon["x"] + int(m.get("x", 0)) * sc
                    vy = mon["y"] + int(m.get("y", 0)) * sc
                    vx = min(max(vx, mon["x"]), mon["x"] + mon["w"] - 1)   # 夹在当前屏内
                    vy = min(max(vy, mon["y"]), mon["y"] + mon["h"] - 1)
                    inject_move_abs(vx, vy)
                elif op == "mr":        # 相对鼠标位移（外接鼠标指针捕获 / 游戏视角）
                    dx = int(m.get("dx") or 0)
                    dy = int(m.get("dy") or 0)
                    if dx or dy:
                        inject_move_rel(dx, dy)
                elif op in ("md", "mu"):
                    inject_button(int(m.get("btn") or 1), op == "md")
                elif op == "wh":
                    inject_wheel(int(m.get("d") or 0))
                elif op == "whh":       # 横向滚动
                    inject_wheel_h(int(m.get("d") or 0))
                elif op in ("kd", "ku"):
                    vk = int(m.get("vk") or 0)
                    if 0 < vk < 0xFF:
                        inject_key(vk, up=(op == "ku"))
                        if op == "kd":
                            down.add(vk)
                        else:
                            down.discard(vk)
                elif op == "pad":       # Xbox 360 虚拟手柄状态帧
                    slot = max(0, min(3, int(m.get("id") or 0)))
                    pads.update(slot,
                                int(m.get("b") or 0),
                                int(m.get("lt") or 0), int(m.get("rt") or 0),
                                int(m.get("lx") or 0), int(m.get("ly") or 0),
                                int(m.get("rx") or 0), int(m.get("ry") or 0))
                else:
                    continue
                wake.set()
                if _DEBUG_DT:
                    print("[DT] %.6f 输入 %s 已注入并唤醒" % (_qpc_sec(), op),
                          file=sys.stderr, flush=True)
            except Exception as e:
                _log("输入注入失败: %s" % e)
    except (ConnectionError, ssl.SSLError, socket.timeout, OSError, ValueError):
        pass
    finally:
        rec["input_closed"] = True
        try:
            rec.get("ack_ev") and rec["ack_ev"].set()
            rec.get("wake") and rec["wake"].set()
        except Exception:
            pass
        try:
            pads.close()
        except Exception:
            pass
        try:
            tls.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 控制端
# ---------------------------------------------------------------------------


class Progress:
    """多线程共享的传输进度显示（cb 提供时不打印，改回调 GUI）。"""

    def __init__(self, total, label, cb=None):
        self.total = total
        self.done = 0
        self.lock = threading.Lock()
        self.label = label
        self.t0 = time.time()
        self.last = self.t0
        self.last_done = 0
        self.stop = False
        self.cb = cb
        self.tty = sys.stdout.isatty()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def add(self, n):
        with self.lock:
            self.done += n

    def _speed(self, interval=0.5):
        now = time.time()
        with self.lock:
            dt = now - self.last
            if dt < interval:
                return None
            spd = (self.done - self.last_done) / dt
            self.last = now
            self.last_done = self.done
        return spd

    def _run(self):
        while not self.stop:
            time.sleep(0.4)
            spd = self._speed()
            if spd is None:
                continue
            with self.lock:
                done, total = self.done, self.total
            if self.cb:
                try:
                    self.cb(done, total, spd)
                except Exception:
                    pass
                continue
            if not self.tty:
                continue
            pct = done * 100.0 / total if total else 100
            eta = (total - done) / spd if spd > 1 else 0
            sys.stdout.write("\r  %s %6.1f%%  %s/%s  %8.1f MB/s  剩余 %s   "
                             % (self.label, pct, human_size(done), human_size(total),
                                spd / 1e6, ("%d:%02d" % (eta // 60, eta % 60)) if eta else "--"))
            sys.stdout.flush()

    def finish(self, ok=True):
        self.stop = True
        self.thread.join(timeout=1)
        elapsed = time.time() - self.t0
        with self.lock:
            done, total = self.done, self.total
        avg = done / elapsed / 1e6 if elapsed > 0 else 0
        if self.cb:
            try:
                self.cb(done, total, avg * 1e6)
            except Exception:
                pass
            return elapsed, avg
        if self.tty:
            sys.stdout.write("\r" + " " * 100 + "\r")
        tag = "完成" if ok and done >= total else ("中断" if done else "失败")
        print("  %s %s / %.1f s / 平均 %.1f MB/s" % (tag, human_size(done), elapsed, avg))
        return elapsed, avg


class Cli:
    def __init__(self, transport, password, trust):
        self.transport = transport
        self.label = transport.label
        self.trust = trust
        self._password = password      # 供断线重连复用（不落盘）
        self.fp = None
        self.user = None
        self.host = None
        self.cwd_srv = None
        self.t0 = time.time()
        self.ctl_lock = threading.RLock()   # 控制连接单通道，call 必须串行
        self._open(password)

    # ---- 连接 ----
    def _pin_fp(self, fp):
        if self.fp is not None:
            if fp != self.fp:
                raise RemoteError("数据通道证书指纹与控制通道不一致，连接环境异常！")
            return
        pin_fingerprint(self.label, fp, self.trust)
        self.fp = fp

    def _open(self, password):
        tls = self.transport.open(self.trust)
        try:
            self.fp = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            tls.settimeout(60)
            nc = secrets.token_bytes(16)
            send_msg(tls, {"op": "auth1", "nc": nc.hex(), "ver": PROTO_VER, "app": VERSION})
            r = recv_msg(tls)
            if not r.get("ok"):
                raise RemoteError(r.get("error", "服务器拒绝"))
            salt = bytes.fromhex(r["salt"])
            key = _derive_key(password, salt)
            proof = hmac.new(key, b"ratdesk-c" + nc + salt, hashlib.sha256).hexdigest()
            send_msg(tls, {"op": "auth2", "proof": proof})
            r = recv_msg(tls)
            if not r.get("ok"):
                raise RemoteError(r.get("error", "认证失败"))
            expect = hmac.new(key, b"ratdesk-s" + salt + nc, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, str(r.get("proof") or "")):
                raise RemoteError("服务器身份校验失败")
            self.user = r.get("user")
            self.host = r.get("host")
            self.cwd_srv = r.get("cwd")
            self.app_ver = r.get("app") or "?"
            self.tls = tls
            if r.get("ver") and r["ver"] != PROTO_VER:
                print("提示：对端协议版本 v%s（应用 v%s）与本机协议 v%s 不一致，"
                      "远程桌面可能无法显示，请两端使用同一版本"
                      % (r["ver"], r.get("app") or "?", PROTO_VER))
        except Exception:
            try:
                tls.close()
            except Exception:
                pass
            raise

    def _data_conn(self):
        return self.transport.open(self.trust)

    def close(self):
        try:
            send_msg(self.tls, {"op": "bye"})
        except Exception:
            pass
        try:
            self.tls.close()
        except Exception:
            pass

    # ---- 控制 ----
    def call(self, op, **kw):
        with self.ctl_lock:
            send_msg(self.tls, dict(op=op, **kw))
            r = recv_msg(self.tls)
        if not r.get("ok"):
            raise RemoteError(r.get("error", "操作失败"))
        if r.get("cwd"):
            self.cwd_srv = r["cwd"]
        return r

    def ping_ms(self):
        """测一次控制通道往返延迟（ms）。兼容老版服务端（无 op_ping 时自动回退 pwd）。"""
        op = getattr(self, "_ping_op", "ping")
        t0 = time.perf_counter()
        try:
            with self.ctl_lock:
                send_msg(self.tls, {"op": op})
                r = recv_msg(self.tls)
        except Exception:
            return None
        ms = (time.perf_counter() - t0) * 1000.0
        if not r.get("ok") and op == "ping":
            self._ping_op = "pwd"
            return self.ping_ms()
        return ms if r.get("ok") else None

    def reopen(self):
        """断线重连（复用原密码与指纹信任）。"""
        try:
            self.tls.close()
        except Exception:
            pass
        self._open(self._password)

    # ---- 传输 ----
    def _worker_put(self, token, seq, off, ln, local, prog, errors, done_cb=None):
        if ln <= 0:
            return
        last = None
        for attempt in range(3):   # 数据流中断自动重试（按范围重放，幂等）
            sent = 0
            try:
                s = self._data_conn()
                try:
                    s.settimeout(600)
                    send_msg(s, {"token": token, "seq": seq, "offset": off, "length": ln})
                    with open(local, "rb") as f:
                        f.seek(off)
                        left = ln
                        while left > 0:
                            n = min(CHUNK, left)
                            data = f.read(n)
                            if not data:
                                raise ConnectionError("本地文件读取提前结束")
                            s.sendall(data)
                            sent += len(data)
                            prog.add(len(data))
                            left -= len(data)
                    if done_cb:
                        done_cb()
                    last = None
                    break
                finally:
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception as e:
                last = e
                prog.add(-sent)   # 回退已计进度
                time.sleep(0.3 * (attempt + 1))
        if last is not None:
            errors.append(last)

    def _worker_get(self, token, seq, off, ln, local, prog, errors, done_cb=None):
        if ln <= 0:
            return
        last = None
        for attempt in range(3):
            got = 0
            try:
                s = self._data_conn()
                try:
                    s.settimeout(600)
                    send_msg(s, {"token": token, "seq": seq, "offset": off, "length": ln})
                    with open(local, "r+b") as f:
                        f.seek(off)
                        left = ln
                        buf = bytearray(CHUNK)
                        view = memoryview(buf)
                        while left > 0:
                            want = min(CHUNK, left)
                            r = s.recv_into(view[:want], want)
                            if r == 0:
                                raise ConnectionError("数据流中断")
                            f.write(view[:r])
                            got += r
                            prog.add(r)
                            left -= r
                    if done_cb:
                        done_cb()
                    last = None
                    break
                finally:
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception as e:
                last = e
                prog.add(-got)
                time.sleep(0.3 * (attempt + 1))
        if last is not None:
            errors.append(last)

    def _worker_batch_put(self, token, group, prog, errors):
        """小文件批量上传：一条连接上连续发 [名长][名][大小][数据] 帧；EOF 后等服务端 ACK。"""
        last = None
        for attempt in range(3):
            sent = 0
            try:
                s = self._data_conn()
                try:
                    s.settimeout(600)
                    send_msg(s, {"token": token, "mode": "batch_put"})
                    for fp, rel, sz in group:
                        name = rel.encode("utf-8")
                        s.sendall(struct.pack(">I", len(name)) + name + struct.pack(">Q", sz))
                        with open(fp, "rb") as f:
                            left = sz
                            while left > 0:
                                n = min(CHUNK, left)
                                data = f.read(n)
                                if not data:
                                    raise ConnectionError("本地文件读取提前结束")
                                s.sendall(data)
                                sent += len(data)
                                prog.add(len(data))
                                left -= len(data)
                    s.sendall(struct.pack(">I", 0))   # EOF 帧
                    ack = recv_msg(s)   # 服务端确认整组落盘（静默断连在此暴露并重试）
                    if not ack.get("ok"):
                        raise ConnectionError("服务端未确认")
                    last = None
                    break
                finally:
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception as e:
                last = e
                prog.add(-sent)
                time.sleep(0.3 * (attempt + 1))
        if last is not None:
            errors.append(last)

    def _worker_batch_get(self, token, idx, k, lbase, prog, errors, done_set):
        """小文件批量下载：读帧写本地，EOF 帧后等服务端 ACK。"""
        last = None
        for attempt in range(3):
            try:
                s = self._data_conn()
                try:
                    s.settimeout(600)
                    send_msg(s, {"token": token, "mode": "batch_get", "idx": idx, "k": k})
                    buf = bytearray(CHUNK)
                    view = memoryview(buf)
                    while True:
                        (nl,) = struct.unpack(">I", recv_exact(s, 4))
                        if nl == 0:
                            break
                        rel = recv_exact(s, nl).decode("utf-8")
                        (sz,) = struct.unpack(">Q", recv_exact(s, 8))
                        lp = os.path.join(lbase, *rel.split("/"))
                        os.makedirs(os.path.dirname(lp) or ".", exist_ok=True)
                        with open(lp, "wb") as f:
                            left = sz
                            while left > 0:
                                want = min(CHUNK, left)
                                r = s.recv_into(view[:want], want)
                                if r == 0:
                                    raise ConnectionError("数据流中断")
                                f.write(view[:r])
                                prog.add(r)
                                left -= r
                        done_set.add(rel)
                    ack = recv_msg(s)
                    if not ack.get("ok"):
                        raise ConnectionError("服务端未确认")
                    last = None
                    break
                finally:
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception as e:
                last = e
                time.sleep(0.3 * (attempt + 1))
        if last is not None:
            errors.append(last)

    def _transfer(self, direction, local, remote, streams, prog_cb=None):
        """direction: 'put' 本地→远程, 'get' 远程→本地（单文件，支持断点续传）"""
        if direction == "put":
            size = os.path.getsize(local)
            r = self.call("put_file", path=remote, size=size,
                          nstreams=streams or auto_streams(size))
            token, ranges = r["token"], r["ranges"]
            done_srv = [list(x) for x in (r.get("done") or [])]
        else:
            d = os.path.dirname(os.path.abspath(local))
            os.makedirs(d, exist_ok=True)
            sidecar = local + ".lpart"
            prev = None
            if os.path.exists(sidecar) and os.path.exists(local):
                try:
                    with open(sidecar, encoding="utf-8") as f:
                        prev = json.load(f)
                except Exception:
                    prev = None
            # 沿用上次分段参数，保证 ranges 对齐才能续传
            ns = streams or (prev or {}).get("nstreams") or 0
            r = self.call("get_file", path=remote, nstreams=ns or 0)
            size = r["size"]
            token, ranges = r["token"], r["ranges"]
            done_srv = []
            if prev and prev.get("size") == size and os.path.exists(local) \
                    and os.path.getsize(local) <= size:
                done_srv = [list(x) for x in (prev.get("done") or [])]
            if not done_srv:
                with open(local, "wb"):
                    pass   # 全新传输：清空旧文件   # 全新传输：清空旧文件

        todo = [rg for rg in ranges if rg not in done_srv]
        resumed_bytes = sum(ln for _, ln in done_srv)
        if done_srv and prog_cb is None:
            print("  断点续传：跳过已完成 %d/%d 段（%s）"
                  % (len(done_srv), len(ranges), human_size(resumed_bytes)))
        if not os.path.exists(local):
            with open(local, "wb"):
                pass

        sidecar = local + ".lpart" if direction == "get" else None
        done_lock = threading.Lock()
        prog = Progress(size, "↑" if direction == "put" else "↓", cb=prog_cb)
        if resumed_bytes:
            prog.add(resumed_bytes)

        def make_cb(off, ln):
            def cb():
                if direction == "get":
                    with done_lock:
                        done_srv.append([off, ln])
                        try:
                            tmp = sidecar + ".tmp"
                            with open(tmp, "w", encoding="utf-8") as f:
                                json.dump({"size": size, "nstreams": len(ranges),
                                           "done": done_srv}, f)
                            os.replace(tmp, sidecar)
                        except OSError:
                            pass
            return cb

        errors = []
        threads = []
        for i, (off, ln) in enumerate(todo):
            fn = self._worker_put if direction == "put" else self._worker_get
            t = threading.Thread(target=fn,
                                 args=(token, i, off, ln, local, prog, errors, make_cb(off, ln)))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        prog.finish(not errors)
        if errors:
            raise RemoteError("传输失败: %s（重跑同一命令可断点续传）" % errors[0])
        if direction == "put":
            r = self.call("put_end", path=remote, size=size)   # 成功后服务端清理 .lpart
            if r.get("size") != size:
                raise RemoteError("远端大小校验不一致: %s != %s" % (r.get("size"), size))
        else:
            got = os.path.getsize(local)
            if got != size:
                raise RemoteError("本地大小校验不一致: %s != %s" % (got, size))
            try:
                if os.path.exists(sidecar):
                    os.remove(sidecar)
            except OSError:
                pass

    def put(self, local, remote=None, streams=0, prog_cb=None):
        local = os.path.abspath(local)
        if not os.path.exists(local):
            raise RemoteError("本地不存在: %s" % local)
        if os.path.isdir(local):
            base = remote or os.path.basename(local.rstrip("\\/")) or "."
            dirs, files, total = [], [], 0
            for root, dnames, fnames in os.walk(local):
                dnames[:] = [d for d in dnames if not d.startswith(".")]
                for d in dnames:
                    dirs.append(os.path.relpath(os.path.join(root, d), local).replace(os.sep, "/"))
                for fn in fnames:
                    fp = os.path.join(root, fn)
                    sz = os.path.getsize(fp)
                    files.append((fp, os.path.relpath(fp, local).replace(os.sep, "/"), sz))
                    total += sz
            if prog_cb is None:
                print("上传目录 %s → %s （%d 个文件, %s）"
                      % (local, base, len(files), human_size(total)))
            self.call("mkdirs", path=base, dirs=dirs)
            prog = Progress(total, "↑", cb=prog_cb)
            t0 = time.time()
            errors = []
            SMALL = 8 * 1024 * 1024
            small = [(fp, rel, sz) for (fp, rel, sz) in files if sz < SMALL]
            big = [(fp, rel, sz) for (fp, rel, sz) in files if sz >= SMALL]

            # 小文件打包批量传（4 条并发连接 + 服务端对账，静默丢失自动补传）
            if small:
                pending = small
                rounds = 0
                while pending and rounds < 3:
                    rounds += 1
                    r = self.call("put_batch", path=base)
                    groups = _balance_groups(pending, 4)
                    ths = []
                    for grp in groups:
                        th = threading.Thread(target=self._worker_batch_put,
                                              args=(r["token"], grp, prog, []), daemon=True)
                        th.start()
                        ths.append(th)
                    for th in ths:
                        th.join()
                    end = self.call("put_batch_end", token=r["token"])
                    done = set(end.get("done") or [])
                    pending = [ent for ent in pending if ent[1] not in done]
                if pending:
                    errors.append(RuntimeError("批量上传 %d 个文件未送达" % len(pending)))

            # 大文件：2 个文件并行（各自带多流分段；控制调用经 ctl_lock 串行）
            if big:
                idx_iter = iter(range(len(big)))
                idx_lock = threading.Lock()

                def big_worker():
                    while True:
                        with idx_lock:
                            i = next(idx_iter, None)
                        if i is None or errors:
                            return
                        fp, rel, sz = big[i]
                        rp = base.rstrip("/") + "/" + rel
                        r = self.call("put_file", path=rp, size=sz,
                                      nstreams=streams or auto_streams(sz))
                        ths = []
                        for j, (off, ln) in enumerate(r["ranges"]):
                            t = threading.Thread(target=self._worker_put,
                                                 args=(r["token"], j, off, ln, fp, prog, errors),
                                                 daemon=True)
                            t.start()
                            ths.append(t)
                        for t in ths:
                            t.join()

                tws = [threading.Thread(target=big_worker, daemon=True)
                       for _ in range(min(2, len(big)))]
                for t in tws:
                    t.start()
                for t in tws:
                    t.join()

            prog.finish(not errors)
            if errors:
                raise RemoteError("传输失败: %s" % errors[0])
            return time.time() - t0
        remote = remote or os.path.basename(local.replace("\\", "/"))
        t0 = time.time()
        self._transfer("put", local, remote, streams, prog_cb=prog_cb)
        return time.time() - t0

    def get(self, remote, local=None, streams=0, prog_cb=None):
        local = local or os.path.basename(remote.replace("\\", "/").rstrip("/"))
        r = self.call("get_begin", path=remote)
        if r["kind"] == "batch":
            base = r["base"]
            batch, big = r["batch"], r["big"]
            total = r.get("total") or (sum(f["size"] for f in batch) + sum(f["size"] for f in big))
            if prog_cb is None:
                print("下载目录 %s → %s （小文件 %d + 大文件 %d, %s）"
                      % (remote, local, len(batch), len(big), human_size(total)))
            lbase = os.path.abspath(local)
            os.makedirs(lbase, exist_ok=True)
            for d in r.get("dirs", []):   # 空目录也要同步
                os.makedirs(os.path.join(lbase, *d.split("/")), exist_ok=True)
            prog = Progress(total, "↓", cb=prog_cb)
            t0 = time.time()
            errors = []
            # 小文件批量（服务端按 idx::k 切片，多连接并发；缺失对账补传）
            if batch:
                expected = {e["rel"] for e in batch}
                received = set()
                only = None
                rounds = 0
                while rounds < 3:
                    rounds += 1
                    rr = r if only is None else self.call("get_begin", path=remote, only=only)
                    if rr.get("kind") != "batch":
                        errors.append(RuntimeError("批量补传响应异常"))
                        break
                    batch2 = rr["batch"]
                    if not batch2:
                        break
                    k = max(1, min(4, len(batch2)))
                    done_local = set()
                    ths = []
                    for i in range(k):
                        th = threading.Thread(target=self._worker_batch_get,
                                              args=(rr["token"], i, k, lbase, prog, [], done_local),
                                              daemon=True)
                        th.start()
                        ths.append(th)
                    for th in ths:
                        th.join()
                    received |= done_local
                    missing = [e["rel"] for e in batch2 if e["rel"] not in done_local]
                    if not missing:
                        break
                    only = missing
                still_missing = expected - received
                if still_missing:
                    errors.append(RuntimeError("批量下载 %d 个文件未送达" % len(still_missing)))
            # 大文件：2 个并行（各自带多流分段）
            if big:
                idx_iter = iter(range(len(big)))
                idx_lock = threading.Lock()

                def big_worker():
                    while True:
                        with idx_lock:
                            i = next(idx_iter, None)
                        if i is None or errors:
                            return
                        ent = big[i]
                        rp = base.rstrip("\\/") + "\\" + ent["rel"].replace("/", "\\")
                        lp = os.path.join(lbase, *ent["rel"].split("/"))
                        rr = self.call("get_file", path=rp,
                                       nstreams=streams or auto_streams(ent["size"]))
                        os.makedirs(os.path.dirname(lp) or ".", exist_ok=True)
                        with open(lp, "wb"):
                            pass
                        if ent["size"] == 0:
                            continue
                        ths = []
                        for j, (off, ln) in enumerate(rr["ranges"]):
                            t = threading.Thread(target=self._worker_get,
                                                 args=(rr["token"], j, off, ln, lp, prog, errors),
                                                 daemon=True)
                            t.start()
                            ths.append(t)
                        for t in ths:
                            t.join()

                tws = [threading.Thread(target=big_worker, daemon=True)
                       for _ in range(min(2, len(big)))]
                for t in tws:
                    t.start()
                for t in tws:
                    t.join()
            prog.finish(not errors)
            if errors:
                raise RemoteError("传输失败: %s" % errors[0])
            return time.time() - t0
        t0 = time.time()
        self._transfer("get", local, remote, streams, prog_cb=prog_cb)
        return time.time() - t0

    # ---- 其它 ----
    def speedtest(self, mb, conns=4):
        """双向吞吐测试（多连接，反映真实多流吞吐），返回 (down_MBps, up_MBps)。"""
        mb = min(int(mb), SPEED_CAP)
        conns = max(1, min(conns, mb))
        per_mb = max(1, mb // conns)
        # 控制连接是单通道，令牌必须串行获取
        toks_d = [self.call("speed_begin", mb=per_mb, dir="down") for _ in range(conns)]
        toks_u = [self.call("speed_begin", mb=per_mb, dir="up") for _ in range(conns)]
        res = {"down": [], "up": []}
        lock = threading.Lock()

        def one(tok, direction):
            s = self._data_conn()
            try:
                s.settimeout(600)
                size = tok["size"]
                send_msg(s, {"token": tok["token"], "mode": "speed", "dir": direction,
                             "size": size})
                if direction == "down":
                    left = size
                    buf = bytearray(CHUNK)
                    while left > 0:
                        want = min(CHUNK, left)
                        n = s.recv_into(buf, want)
                        if n == 0:
                            raise ConnectionError("测速流中断")
                        left -= n
                else:
                    buf = _pattern_buf()
                    sent = 0
                    while sent < size:
                        n = min(CHUNK, size - sent)
                        s.sendall(buf[:n] if n != CHUNK else buf)
                        sent += n
                ack = recv_msg(s)
                with lock:
                    res[direction].append((ack["bytes"], ack["elapsed"]))
            finally:
                try:
                    s.close()
                except Exception:
                    pass

        ths = [threading.Thread(target=one, args=(t, "down"), daemon=True) for t in toks_d]
        for th in ths:
            th.start()
        for th in ths:
            th.join()
        ths = [threading.Thread(target=one, args=(t, "up"), daemon=True) for t in toks_u]
        for th in ths:
            th.start()
        for th in ths:
            th.join()
        if not res["down"] or not res["up"]:
            raise ConnectionError("测速未完成")
        down = sum(b for b, _ in res["down"]) / max(e for _, e in res["down"]) / 1e6
        up = sum(b for b, _ in res["up"]) / max(e for _, e in res["up"]) / 1e6
        return down, up


# ---------------------------------------------------------------------------
# 交互 REPL / 单命令模式
# ---------------------------------------------------------------------------

HELP = """命令列表：
  help                          显示本帮助
  ls [路径]                     列出远端目录
  cd <路径>                     切换远端目录
  pwd                           显示远端当前目录
  stat <路径>                   查看远端文件/目录信息
  get <远端路径> [本地路径]      下载文件/整个目录（多流并发）
  put <本地路径> [远端路径]      上传文件/整个目录（多流并发）
  exec <命令…>  /  !<命令…>     在远端执行命令并返回输出
  screen [保存名.png]           截取远端屏幕（Windows）
  msg <文本>                    在远端弹消息框（Windows）
  info                          远端系统信息
  speedtest [MB]                双向吞吐测试（默认 256MB）
  clip                          显示远端剪贴板；clip <文本> 写入远端剪贴板
  wake <MAC>                    向本地网络发送 Wake-on-LAN 唤醒包
  mkdir <路径>                  远端建目录
  del <路径>                    删除远端文件/目录（需确认）
  status                        连接状态
  quit / exit                   退出"""


def _split(line):
    try:
        parts = shlex.split(line, posix=False)
    except ValueError:
        parts = line.split()
    out = []
    for p in parts:
        if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'":
            p = p[1:-1]
        out.append(p)
    return out


def _confirm(prompt):
    try:
        ans = input(prompt + " [y/N] ").strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


def repl_once(cli, line):
    """执行一条 REPL 命令。返回 False 表示退出。"""
    line = line.strip()
    if not line:
        return True
    if line.startswith("!"):
        return _cmd_exec(cli, line[1:].strip())
    parts = _split(line)
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in ("quit", "exit", "q"):
        return False
    elif cmd == "help":
        print(HELP)
    elif cmd == "status":
        print("  连接: %s" % cli.label)
        print("  对端: %s@%s  (协议 v%d)" % (cli.user, cli.host, PROTO_VER))
        print("  指纹: %s" % fp_display(cli.fp))
        print("  远端目录: %s" % cli.cwd_srv)
        print("  已连接: %d 秒" % int(time.time() - cli.t0))
    elif cmd == "ls":
        a = args[0] if args else "."
        r = cli.call("ls", path=a)
        print("  目录: %s  （%d 项）" % (cli.cwd_srv if a == "." else a, len(r["entries"])))
        for e in r["entries"]:
            m = time.strftime("%Y-%m-%d %H:%M", time.localtime(e["m"]))
            if e["d"]:
                print("  %s   <DIR>        %s" % (m, e["n"]))
            else:
                print("  %s  %11s  %s" % (m, human_size(e["s"]), e["n"]))
    elif cmd == "cd":
        r = cli.call("cd", path=args[0] if args else ".")
        print("  %s" % r["cwd"])
    elif cmd == "pwd":
        print("  %s" % cli.call("pwd")["cwd"])
    elif cmd == "stat":
        r = cli.call("stat", path=args[0])
        t = "目录" if r["isdir"] else "文件"
        print("  %s  %s  %s  mtime=%s"
              % (t, r["path"] if "path" in r else args[0],
                 human_size(r["size"]) if not r["isdir"] else "-",
                 time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["mtime"]))))
    elif cmd == "get":
        if not args:
            print("  用法: get <远端路径> [本地路径]")
            return True
        cli.get(args[0], args[1] if len(args) > 1 else None, streams=CLI_STREAMS[0])
    elif cmd == "put":
        if not args:
            print("  用法: put <本地路径> [远端路径]")
            return True
        cli.put(args[0], args[1] if len(args) > 1 else None, streams=CLI_STREAMS[0])
    elif cmd == "exec":
        return _cmd_exec(cli, line[4:].strip())
    elif cmd == "screen":
        r = cli.call("screen")
        name = args[0] if args else time.strftime("screen_%Y%m%d_%H%M%S.png")
        data = base64.b64decode(r["png"])
        with open(name, "wb") as f:
            f.write(data)
        print("  已保存 %s (%s)" % (os.path.abspath(name), human_size(len(data))))
    elif cmd == "msg":
        if not args:
            print("  用法: msg <文本>")
            return True
        cli.call("msg", text=line[3:].strip())
        print("  已发送弹窗")
    elif cmd == "info":
        r = cli.call("info")
        print("  主机: %s   用户: %s" % (r["host"], r["user"]))
        print("  系统: %s" % r["platform"])
        print("  CPU: %s 核   Python: %s" % (r["cpu"], r["python"]))
        if "mem_total" in r:
            print("  内存: %s / 共 %s" % (human_size(r["mem_free"]) + " 可用", human_size(r["mem_total"])))
        if "disk_total" in r:
            print("  磁盘(%s): 共 %s，可用 %s" % (r["cwd"], human_size(r["disk_total"]), human_size(r["disk_free"])))
    elif cmd == "speedtest":
        down, up = cli.speedtest(int(args[0]) if args else 256)
        print("吞吐测试 (%d MB, 服务端实测):" % (int(args[0]) if args else 256))
        print("  服务端 → 本机: %8.1f MB/s" % down)
        print("  本机 → 服务端: %8.1f MB/s" % up)
    elif cmd == "clip":
        if not args:
            r = cli.call("clip_get")
            print(r["text"] or "  (远端剪贴板为空)")
        else:
            cli.call("clip_set", text=line[4:].strip())
            print("  已写入远端剪贴板")
    elif cmd == "wake":
        if not args:
            print("  用法: wake AA-BB-CC-DD-EE-FF")
        else:
            wake_wol(args[0])
            print("  已在本地网络广播唤醒包")
    elif cmd == "mkdir":
        cli.call("mkdir", path=args[0])
        print("  已创建")
    elif cmd == "del":
        if not args:
            print("  用法: del <路径>")
            return True
        try:
            st = cli.call("stat", path=args[0])
            kind = "目录（含全部内容）" if st["isdir"] else "文件"
        except RemoteError:
            kind = "?"
        if _confirm("  确认删除远端%s: %s" % (kind, args[0])):
            cli.call("del", path=args[0])
            print("  已删除")
        else:
            print("  已取消")
    else:
        print("  未知命令: %s （help 查看帮助）" % cmd)
    return True


def _cmd_exec(cli, cmdline):
    if not cmdline:
        print("  用法: exec <命令> 或 !<命令>")
        return True
    r = cli.call("exec", cmd=cmdline)
    if r["out"]:
        print(r["out"], end="" if r["out"].endswith("\n") else "\n")
    if r["err"]:
        print("[stderr] " + r["err"], end="" if r["err"].endswith("\n") else "\n")
    print("  [退出码 %s, %.2fs]" % (r["code"], r["elapsed"]))
    return True


CLI_STREAMS = [0]


def run_client(transport, password, trust, command, streams):
    CLI_STREAMS[0] = streams or 0
    cli = Cli(transport, password, trust)
    print("已连接 %s@%s [%s]  指纹 %s"
          % (cli.user, cli.host, cli.label, fp_display(cli.fp)[:12] + "…"))
    if command:
        for seg in command.split(";"):
            seg = seg.strip()
            if seg and not repl_once(cli, seg):
                break
        cli.close()
        return 0
    print("输入 help 查看命令。quit 退出。\n")
    try:
        while True:
            try:
                line = input("ratdesk %s@%s:%s> " % (cli.user, cli.host,
                                                     (cli.cwd_srv or "").replace("\\", "/")))
            except EOFError:
                break
            try:
                if not repl_once(cli, line):
                    break
            except RemoteError as e:
                print("  [远端] %s" % e)
            except (ConnectionError, ssl.SSLError, socket.timeout, OSError) as e:
                if command:
                    print("  连接断开: %s" % e)
                    return 1
                print("  连接断开: %s，尝试重连…" % e)
                reconnected = False
                for wait in range(3):
                    time.sleep(1 + wait)
                    try:
                        cli.reopen()
                        reconnected = True
                        print("  已重连 %s，会话继续。" % cli.label)
                        break
                    except Exception:
                        continue
                if not reconnected:
                    print("  重连失败（3 次），退出。")
                    return 1
            except KeyboardInterrupt:
                print("  （已中断当前操作）")
    except KeyboardInterrupt:
        pass
    cli.close()
    return 0


def _console_command(transport, password, trust=False):
    """在新控制台窗口打开交互 REPL（GUI 用）。"""
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "connect"]
        if transport.mode == "direct":
            cmd += [transport.host, "--port", str(transport.port)]
        else:
            cmd += ["--relay", "%s:%d" % (transport.relay_host, transport.relay_port),
                    "--id", transport.ident]
        cmd += ["-p", password, "--trust"]
        subprocess.Popen(["cmd", "/c", "start", "RatDesk"] + cmd,
                         creationflags=0x08000000)  # CREATE_NO_WINDOW for the launcher
        return
    py = sys.executable
    script = os.path.abspath(sys.argv[0])
    cmd = [py, script, "connect"]
    if transport.mode == "direct":
        cmd += [transport.host, "--port", str(transport.port)]
    else:
        cmd += ["--relay", "%s:%d" % (transport.relay_host, transport.relay_port),
                "--id", transport.ident]
    cmd += ["-p", password, "--trust"]
    if os.name == "nt":
        subprocess.Popen(["cmd", "/c", "start", "RatDesk"] + cmd)
    else:
        subprocess.Popen(cmd)


# ---------------------------------------------------------------------------
# 双击菜单模式（无参数启动）
# ---------------------------------------------------------------------------

MENU_CFG_PATH = os.path.join(DATA_DIR, "menu.json")


def _menu_cfg():
    try:
        with open(MENU_CFG_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_menu_cfg(d):
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        with open(MENU_CFG_PATH, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def _pause():
    try:
        input("\n按回车键返回菜单…")
    except EOFError:
        pass


def _ask_int(prompt, default):
    s = input(prompt).strip()
    if not s:
        return default
    try:
        return int(s)
    except ValueError:
        print("输入无效，使用默认值 %d" % default)
        return default


def _menu_serve(cfg):
    saved_pw = cfg.get("serve_pw")
    if saved_pw:
        if input("使用已保存的密码? [Y/n] ").strip().lower() == "n":
            saved_pw = None
    if saved_pw:
        pw = saved_pw
        print("使用保存的密码。")
    else:
        pw = _env_password() or getpass.getpass("设置连接密码: ")
        if not pw:
            print("密码不能为空")
            return
        if os.environ.get("RATDESK_PASSWORD"):
            pass
        elif getpass.getpass("再输入一次确认: ") != pw:
            print("两次输入不一致")
            return
        if input("记住密码到本机配置（明文保存，仅建议自己的电脑）? [y/N] ").strip().lower() == "y":
            cfg["serve_pw"] = pw
            _save_menu_cfg(cfg)
            print("已保存到 %s" % MENU_CFG_PATH)
    port = _ask_int("端口 [47777]: ", cfg.get("serve_port") or DEFAULT_PORT)
    cfg["serve_port"] = port
    root = input("限定文件操作目录(--root，留空不限制): ").strip()
    cfg["serve_root"] = root
    relay = input("中继服务器 host:port[:中继密码]（留空=不用，供公网访问）: ").strip()
    cfg["serve_relay"] = relay
    _save_menu_cfg(cfg)
    upnp = input("尝试 UPnP 自动映射端口(供公网访问)? [y/N] ").strip().lower() in ("y", "yes")
    serve("0.0.0.0", port, pw, root or None, relay=relay or None, upnp=upnp)


def _menu_connect(cfg):
    print("连接方式: [1] 直连IP（局域网/公网映射）  [2] 中继ID（经中继服务器，公网穿透）")
    mode = input("选择 [1]: ").strip() or "1"
    if mode == "2":
        relay = input("中继服务器 host:port[:中继密码]: ").strip()
        ident = input("目标机ID(6位): ").strip()
        if not relay or not ident:
            print("参数不完整")
            return
        transport = RelayTransport(relay, ident)
        cfg["connect_mode"] = "relay"
        cfg["connect_relay"], cfg["connect_id"] = relay, transport.ident
    else:
        last_ip = cfg.get("connect_ip", "")
        ip = input("对方IP%s: " % ("[默认 %s]" % last_ip if last_ip else "")).strip() or last_ip
        if not ip:
            print("IP 不能为空")
            return
        port = _ask_int("端口 [47777]: ", cfg.get("connect_port") or DEFAULT_PORT)
        transport = DirectTransport(ip, port)
        cfg["connect_mode"], cfg["connect_ip"], cfg["connect_port"] = "direct", ip, port
    pw = _env_password() or getpass.getpass("密码: ")
    if not pw:
        print("密码不能为空")
        return
    _save_menu_cfg(cfg)
    print()
    rc = run_client(transport, pw, False, None, 0)
    if rc:
        print("连接已结束（代码 %d）" % rc)


def _menu():
    while True:
        print()
        print("=" * 56)
        print(" RatDesk v%s —— 内网/公网 高速传输 + 远程控制" % VERSION)
        print("=" * 56)
        print("  [1] 被控端：本机启动服务，等待其他电脑连入")
        print("  [2] 控制端：连接到其他电脑（IP 或 中继ID + 密码）")
        print("  [3] 图形界面（推荐）")
        print("  [4] 命令行用法说明")
        print("  [0] 退出")
        try:
            c = input("选择: ").strip()
        except (EOFError, KeyboardInterrupt):
            return 0
        if c == "0":
            return 0
        elif c == "1":
            try:
                _menu_serve(_menu_cfg())
            except KeyboardInterrupt:
                print("\n服务已停止")
            except Exception as e:
                print("出错: %s" % e)
            _pause()
        elif c == "2":
            try:
                _menu_connect(_menu_cfg())
            except Exception as e:
                print("出错: %s" % e)
            _pause()
        elif c == "3":
            try:
                return gui_main()
            except Exception as e:
                print("图形界面启动失败: %s" % e)
                _pause()
        elif c == "4":
            print(__doc__)
            _pause()


# ---------------------------------------------------------------------------
# 远程桌面（控制端）：DesktopSession 帧解码 + 输入转发
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# 输入法（IME）隔离
#
# 实测：中文输入法激活时，Tk 对物理按键只上报 keycode=229（VK_PROCESSKEY），
# keysym='??'、char=''，真实按键信息完全丢失 —— 远端表现为"怎么按都没反应"。
# 远程桌面窗口必须解除 IME 关联，让原始按键直接进 Tk 事件循环。
# ---------------------------------------------------------------------------
_IMM = None
if os.name == "nt":
    try:
        _IMM = _ct.WinDLL("imm32.dll") if hasattr(_ct, "WinDLL") else None
    except Exception:
        _IMM = None


def _disable_ime(hwnd):
    """把窗口的 IME 上下文摘掉（含子窗口），焦点落在该窗口上时按键不再被输入法吞掉。"""
    if os.name != "nt" or not hwnd:
        return
    try:
        import ctypes as _c
        from ctypes import wintypes as _w
        imm = _c.WinDLL("imm32.dll")
        imm.ImmAssociateContext.argtypes = [_w.HWND, _c.c_void_p]
        imm.ImmAssociateContext.restype = _c.c_void_p
        imm.ImmAssociateContextEx.argtypes = [_w.HWND, _c.c_void_p, _w.DWORD]
        imm.ImmAssociateContextEx.restype = _w.BOOL
        h = _w.HWND(int(hwnd))
        imm.ImmAssociateContext(h, None)
        imm.ImmAssociateContextEx(h, None, 0)      # 0 = 同时作用到子窗口
    except Exception:
        pass


# keysym → Windows VK（客户端非 Windows 时兜底）
_KS_VK = {
    "Return": 13, "KP_Enter": 13, "BackSpace": 8, "Tab": 9, "Escape": 27, "space": 32,
    "Home": 36, "End": 35, "Prior": 33, "Next": 34, "Delete": 46, "Insert": 45,
    "Left": 37, "Up": 38, "Right": 39, "Down": 40,
    "Shift_L": 160, "Shift_R": 161, "Control_L": 162, "Control_R": 163,
    "Alt_L": 164, "Alt_R": 165, "Win_L": 91, "Win_R": 92, "Menu": 93,
    "Caps_Lock": 20, "Num_Lock": 144, "Scroll_Lock": 145, "Print": 44,
    "period": 190, "comma": 188, "minus": 189, "equal": 187, "slash": 191,
    "backslash": 220, "semicolon": 186, "apostrophe": 222, "quoteright": 222,
    "bracketleft": 219, "bracketright": 221, "grave": 192,
}
for _i in range(1, 13):
    _KS_VK["F%d" % _i] = 111 + _i


# 远端光标形状 → Tk 光标名（两个平台通用；画面控件对鼠标透明后由 Tk 负责画光标）
_TK_CURSORS = {"arrow": "arrow", "ibeam": "xterm", "wait": "watch",
               "cross": "crosshair", "uparrow": "uparrow",
               "sizenwse": "sizing", "sizenesw": "sizing",
               "sizewe": "size_we", "sizens": "size_ns",
               "sizeall": "fleur", "no": "no", "hand": "hand2",
               "appstarting": "watch", "help": "center_ptr"}


def _vk_of_event(e):
    """tkinter 键事件 → Windows VK。Windows 客户端的 keycode 即 VK，优先采用。

    注意 VK_PROCESSKEY(229)：中文/日文输入法激活时，Tk 对**所有**物理按键都只上报
    keycode=229、keysym='??'、char=''，真实按键信息完全丢失（实测 A/F5 全变 229）。
    229 绝不能转发给远端（远端收到等于按键丢失，还可能卡住游戏输入），这里直接丢弃；
    真正的解法是远程桌面窗口禁用 IME（见 _disable_ime）。
    """
    if os.name == "nt" and e.keycode and 8 <= e.keycode <= 0xFF             and e.keycode not in (16, 17, 18, 229):
        return e.keycode
    ks = e.keysym
    if ks in _KS_VK:
        return _KS_VK[ks]
    ch = e.char
    if ch and len(ch) == 1:
        u = ch.upper()
        if "A" <= u <= "Z" or "0" <= ch <= "9":
            return ord(u)
    # 输入法未完全禁用时的兜底：keysym 有时仍是单个可打印字符
    if ks and len(ks) == 1:
        u = ks.upper()
        if "A" <= u <= "Z" or "0" <= ks <= "9":
            return ord(u)
    return None


class DesktopSession:
    """远程桌面会话（控制端）。

    两条数据连接：stream（下行：画面 + 光标/剪贴板通知）、input（上行：键鼠）。
    reader 线程收包、解压并写进全屏 BGRX 缓冲；GUI 线程按 generation 轮询，
    只把 dirty 矩形从缓冲搬到显示面（GDI DIB 或 Tk 图像）。
    """

    INPUT_OPS = ("mm", "mr", "md", "mu", "wh", "whh", "kd", "ku", "pad")

    def __init__(self, cli, quality="auto", clip_sync=True):
        r = cli.call("desktop_begin", quality=quality, ack=True, jpeg=_JPEG_OK)
        self.cli = cli
        self.token = r["token"]
        self.quality = r.get("quality") or quality
        self.monitors = r.get("monitors") or []      # [{x,y,w,h,primary}]
        self.mon = 0
        self._use_ack = bool(r.get("ack"))
        self._recv_seq = 0
        self.s_in = cli._data_conn()
        _tune_desktop_sock(self.s_in)
        send_msg(self.s_in, {"token": self.token, "mode": "desktop_input"})
        self.s_view = cli._data_conn()
        _tune_desktop_sock(self.s_view)
        send_msg(self.s_view, {"token": self.token, "mode": "desktop_stream"})
        self.s_view.settimeout(600)
        self.lock = threading.Lock()
        self.w = self.h = self.stride = 0
        self.scale = 1
        self.buf = None                 # bytearray，BGRX，行跨度 = w*4
        self.dirty = []                 # 自上次搬走以来变化过的矩形
        self.gen = 0                    # 每完成一帧 +1
        self.frames = 0
        self.bytes_in = 0
        self.cursor_shape = "arrow"
        self.remote_clip = None         # 远端剪贴板更新（GUI 取走后置 None）
        self.closed = False
        self.err = None
        self.view_only = False
        self.paused = None            # (reason, 说明)：被控端锁屏/会话断开时非空
        self._self_close = False      # True = 本端主动关的，别再报"对端关闭"
        self._pend_in = 0.0              # 最早一笔尚未得到画面确认的输入时刻
        self._lat = None                 # 最近一次测得的输入→画面延迟（ms）
        self.rtt_ms = None               # 实时网络 RTT（ms，ping 探测）
        self.jitter_ms = 0.0             # RTT 抖动（ms）
        self.rtt_fail = 0                # 连续探测失败次数
        self._stop_ev = threading.Event()
        self._q = queue.Queue()
        self._alive = True
        self.input({"op": "clipsync", "on": bool(clip_sync)})
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()
        self.sender = threading.Thread(target=self._sender, daemon=True)
        self.sender.start()
        self.pinger = threading.Thread(target=self._pinger, daemon=True)
        self.pinger.start()

    # ---- 后台：收包 + 解码 ----
    def _recv_packet(self):
        (n,) = struct.unpack(">I", recv_exact(self.s_view, 4))
        if n > 512 * 1024 * 1024:
            raise ValueError("画面帧过大: %d" % n)
        return recv_exact(self.s_view, n)

    def _reader(self):
        try:
            while True:
                pkt = self._recv_packet()
                if pkt[:1] == b"{":                     # JSON 消息（光标/剪贴板）
                    m = json.loads(pkt.decode("utf-8"))
                    op = m.get("op")
                    if op == "cursor":
                        self.cursor_shape = m.get("shape") or "arrow"
                    elif op == "clip":
                        self.remote_clip = m.get("text") or ""
                    elif op == "paused":            # 被控端锁屏/会话断开：暂停，等它恢复
                        self.paused = (m.get("reason") or "paused", m.get("msg") or "")
                    elif op == "resumed":
                        self.paused = None
                    elif op == "stream_end":        # 被控端说明它为什么停
                        self.err = m.get("msg") or "被控端已结束画面流"
                        return
                    continue
                if pkt[:1] != b"\x02":
                    raise ValueError("未知的画面消息类型 0x%02x" % pkt[0])
                self._apply_frame(pkt)
        except (ConnectionError, ssl.SSLError, socket.timeout, OSError, ValueError,
                zlib.error, struct.error, IndexError) as e:
            if not self._self_close:
                self.err = str(e) or type(e).__name__
        except Exception as e:
            if not self._self_close:
                self.err = "%s: %s" % (type(e).__name__, e)
        finally:
            self.closed = True

    def _apply_frame(self, head):
        """读入一帧：帧头 + nchunk 个数据块。每收到一块就丢给线程池解压，与后续块的接收重叠。"""
        (_t, sw, sh, flags, scale, nrect) = struct.unpack_from(">BHHBBH", head, 0)
        full = bool(flags & 1)
        is_jpeg = bool(flags & 2)
        rects = [struct.unpack_from(">HHHH", head, 9 + i * 8) for i in range(nrect)]
        nch, raw_total = struct.unpack_from(">II", head, 9 + nrect * 8)
        if nch > 65536 or raw_total > (512 << 20):
            raise ValueError("画面帧头异常")
        sync = raw_total <= _DESKTOP_SYNC_MAX     # 小帧就地解压，省掉线程池的调度延迟
        pool = None if sync else _zpool()
        parts = []                  # 未压缩块直接是 memoryview；其余是解压结果或解压任务的 Future
        got = 0                     # 解压后的总字节数，须与帧头里的 raw_total 吻合
        wire = len(head)            # 线上字节数（统计带宽用）
        first = True                # 大帧的首块也就地解压，后面的块才交给线程池
        for _ in range(nch):
            blk = self._recv_packet()
            if len(blk) < 8:
                raise ValueError("画面数据块过短")
            comp_len, raw_len = struct.unpack_from(">II", blk, 0)
            if comp_len + 8 != len(blk) or raw_len > (512 << 20):
                raise ValueError("画面数据块长度不符: 负载 %d, 声明 %d" % (len(blk), comp_len + 8))
            got += raw_len
            wire += len(blk) + 4
            mv = memoryview(blk)[8:]
            if comp_len == raw_len:
                parts.append(mv)
            elif sync or first:
                parts.append(zlib.decompress(mv))
            else:
                parts.append(pool.submit(zlib.decompress, mv))
            first = False
        if got != raw_total:
            raise ValueError("画面数据块总量不符: %d != %d (块数 %d)" % (got, raw_total, nch))
        if nch == 1:
            raw = parts[0].result() if isinstance(parts[0], Future) else parts[0]
        else:
            raw = b"".join([p.result() if isinstance(p, Future) else bytes(p) for p in parts])
        if is_jpeg:
            if not _GDIP_JPEG or not rects:
                raise ValueError("收到 JPEG 帧但本端解码器不可用")
            rx, ry, rw, rh = rects[0]
            raw = _GDIP_JPEG[2](bytes(raw), rw, rh)
            if raw is None:
                raise ValueError("JPEG 帧解码失败")
        with self.lock:
            if self.buf is None or (sw, sh) != (self.w, self.h):
                self.w, self.h = sw, sh
                self.stride = sw * 4
                self.scale = scale
                self.buf = bytearray(sw * sh * 4)
                self.dirty = []
            elif full:
                self.dirty = []
            pos = 0
            for (x, y, w, h) in rects:
                _blit_rect(self.buf, self.stride, x, y, w, h, raw, pos)
                pos += w * h * 4
            self.dirty.extend(rects)
            self.gen += 1
            self.frames += 1
            self.bytes_in += wire
        if self._use_ack:
            self._recv_seq += 1
            self._q.put({"op": "ack", "seq": self._recv_seq})
        p = self._pend_in                 # 这帧就是那笔输入带来的画面更新
        if p:
            self._pend_in = 0.0
            self._lat = (time.perf_counter() - p) * 1000

    def take_dirty(self):
        """GUI 线程取走待呈现的矩形（同时清空列表）。"""
        with self.lock:
            d = self.dirty
            self.dirty = []
            return d

    # ---- 输入（后台 sender 线程发送，鼠标移动只发最新位置）----
    def input(self, m):
        if self.closed:
            return
        if m.get("op") in self.INPUT_OPS:
            now = time.perf_counter()
            if not self._pend_in:
                self._pend_in = now
        self._q.put(m)

    def _sender(self):
        while self._alive:
            try:
                first = self._q.get(timeout=0.2)
            except queue.Empty:
                if self.closed:
                    return
                continue
            batch = [first]
            # 立即取空队列里已积压的事件（不再无条件睡 2ms，按键/点击/ACK 零等待发出）
            while True:
                try:
                    batch.append(self._q.get_nowait())
                except queue.Empty:
                    break
            out = []
            last_ack = None
            i = 0
            while i < len(batch):
                m = batch[i]
                op = m.get("op")
                if op == "ack":
                    last_ack = m             # 多条 ACK 只留最新序号
                    i += 1
                    continue
                if op == "mm":
                    # 连续绝对移动只留最新位置；中间的 ACK 跳过（最后统一补发最新序号）
                    last = m
                    j = i + 1
                    while j < len(batch):
                        nop = batch[j].get("op")
                        if nop == "mm":
                            last = batch[j]
                        elif nop != "ack":
                            break
                        j += 1
                    out.append(last)
                    i = j
                    continue
                if op == "mr":
                    dx = int(m.get("dx") or 0)
                    dy = int(m.get("dy") or 0)
                    j = i + 1
                    while j < len(batch) and batch[j].get("op") == "mr":
                        dx += int(batch[j].get("dx") or 0)
                        dy += int(batch[j].get("dy") or 0)
                        j += 1
                    if dx or dy:
                        out.append({"op": "mr", "dx": dx, "dy": dy})
                    i = j
                    continue
                out.append(m)
                i += 1
            if last_ack is not None:
                out.append(last_ack)
            try:
                # 合并成一次 sendall：减少 TLS 记录头与 TCP 分片开销
                blob = b"".join([_pack_msg(m) for m in out])
                self.s_in.sendall(blob)
            except (ConnectionError, ssl.SSLError, socket.timeout, OSError) as e:
                self.err = self.err or str(e)
                self.closed = True
                return

    def _pinger(self):
        """每秒测一次控制通道 RTT，供右上角延迟与网络质量 HUD 展示。"""
        prev = None
        while self._alive and not self.closed:
            ms = self.cli.ping_ms()
            if ms is not None:
                self.rtt_fail = 0
                if prev is not None:
                    self.jitter_ms = self.jitter_ms * 0.6 + abs(ms - prev) * 0.4
                prev = ms
                self.rtt_ms = ms
            else:
                self.rtt_fail += 1
            if self._stop_ev.wait(1.0):
                return

    def set_quality(self, q):
        if q in QUALITY_PRESETS:
            self.quality = q
            self.input({"op": "quality", "q": q})

    def set_view_only(self, ro):
        self.view_only = bool(ro)
        self.input({"op": "view", "ro": bool(ro)})
        if ro:
            self.release_all()

    def set_clip_sync(self, on):
        self.input({"op": "clipsync", "on": bool(on)})

    def send_clip(self, text):
        self.input({"op": "clip", "text": text})

    def release_all(self):
        self.input({"op": "release"})

    def set_monitor(self, i):
        """切换远端显示器（多显示器时）。"""
        if 0 <= i < len(self.monitors):
            self.mon = i
            self.input({"op": "mon", "i": i})

    def resync(self):
        self.input({"op": "resync"})

    def close(self):
        self._self_close = True
        self._alive = False
        self._stop_ev.set()
        try:
            send_msg(self.s_in, {"op": "bye"})
        except Exception:
            pass
        for s in (self.s_in, self.s_view):
            try:
                s.close()
            except Exception:
                pass
        self.closed = True

    def take_latency(self):
        """取走最近一次测得的"输入 → 画面更新"耗时（ms），没有新样本时返回 None。"""
        lat, self._lat = self._lat, None
        return lat


# ---------------------------------------------------------------------------
# 图形界面（tkinter，零依赖；双击 exe 默认打开）
# ---------------------------------------------------------------------------

HOSTS_PATH = os.path.join(DATA_DIR, "hosts.json")

# ---------------------------------------------------------------------------
# 吉祥物：一只卡通小老鼠（RatDesk 的 "Rat"）
#
# 两套同源画法：
#   _draw_mouse_canvas —— 侧栏用，Canvas 矢量绘制（任意尺寸都清晰，支持眨眼）
#   _mouse_rgb —— 图标用，软件光栅化 + 超采样抗锯齿（生成 PNG / ICO）
# 几何定义在归一化坐标里，改一处两边同步。
# ---------------------------------------------------------------------------

_MASCOT_SIZE = 74        # 侧栏吉祥物显示尺寸（px）

_MOUSE_PALETTE = {
    "fur": "#aeb9cd",       # 主毛色（冷灰蓝，配深色主题）
    "fur_lt": "#c6d0e0",    # 高光
    "ear_in": "#ffc0cf",    # 耳朵内侧
    "nose": "#ff7a95",      # 鼻头
    "blush": "#ff9fb4",     # 腮红
    "eye": "#141a27",       # 眼睛
    "white": "#ffffff",
    "whisker": "#8b96ae",
    "badge": "#1b2233",     # 图标底色（主题面板色）
}

# 归一化几何：(圆心x, 圆心y, 半径x, 半径y)
_M_EARS = ((0.262, 0.300, 0.190, 0.190), (0.738, 0.300, 0.190, 0.190))
_M_EAR_IN = ((0.268, 0.318, 0.116, 0.116), (0.732, 0.318, 0.116, 0.116))
_M_HEAD = (0.500, 0.590, 0.340, 0.318)
_M_BLUSH = ((0.238, 0.667, 0.049, 0.031), (0.762, 0.667, 0.049, 0.031))
_M_EYES = ((0.383, 0.552, 0.074, 0.086), (0.617, 0.552, 0.074, 0.086))
_M_GLINT = ((0.364, 0.528, 0.026, 0.028), (0.598, 0.528, 0.026, 0.028))
_M_NOSE = (0.500, 0.668, 0.046, 0.036)
_M_MOUTH = (0.500, 0.690, 0.046, 0.072, 212, 328)   # 中心/半径/起止角(度) —— 微笑弧
_M_TUFT = (0.505, 0.352, 0.072, 0.072, 60, 135)     # 头顶小卷毛
_M_WHISKERS = (
    (0.335, 0.626, 0.108, 0.594), (0.335, 0.716, 0.118, 0.748),
    (0.665, 0.626, 0.892, 0.594), (0.665, 0.716, 0.882, 0.748),
)


def _ensure_ico():
    """图标文件路径：优先用脚本/exe 旁的 ratdesk.ico，没有就生成到用户数据目录。"""
    here = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False)
                                          else __file__))
    local = os.path.join(here, "ratdesk.ico")
    if os.path.exists(local):
        return local
    path = os.path.join(DATA_DIR, "ratdesk.ico")
    if not os.path.exists(path):
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(path, "wb") as f:
                f.write(_ico_bytes())
        except Exception:
            return ""
    return path


def _shortcut_targets():
    """快捷方式要指向什么：(目标, 参数, 图标, 工作目录)。"""
    if getattr(sys, "frozen", False):
        exe = os.path.abspath(sys.executable)
        return exe, "", exe + ",0", os.path.dirname(exe)      # 图标就用 exe 内嵌的那只老鼠
    script = os.path.abspath(__file__)
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    target = pyw if os.path.exists(pyw) else sys.executable
    ico = _ensure_ico()
    icon = (ico + ",0") if ico else (target + ",0")
    return target, '"%s"' % script, icon, os.path.dirname(script)


def create_shortcuts(desktop=True, start_menu=True):
    """创建带小老鼠图标的快捷方式。返回创建的路径列表。

    Windows：.lnk（桌面 / 开始菜单）。Linux：.desktop + PNG 图标，
    放 ~/.local/share/applications（开始菜单）与桌面（若存在）。
    """
    if os.name != "nt":
        exe = os.path.abspath(sys.argv[0])
        if not os.access(exe, os.X_OK):
            exe = "%s %s" % (shlex.quote(sys.executable), shlex.quote(exe))
        icon_dir = os.path.join(DATA_DIR, "icons")
        os.makedirs(icon_dir, exist_ok=True)
        icon_png = os.path.join(icon_dir, "ratdesk.png")
        try:
            with open(icon_png, "wb") as f:
                f.write(_mouse_png(128, 3))
        except OSError:
            icon_png = ""
        body = ("[Desktop Entry]\n"
                "Type=Application\n"
                "Name=RatDesk\n"
                "Comment=内网/公网 高速传输 + 远程控制\n"
                "Exec=%s\n"
                "Icon=%s\n"
                "Terminal=false\n"
                "Categories=Network;RemoteAccess;\n"
                % (exe, icon_png))
        created = []
        apps_dir = os.path.expanduser("~/.local/share/applications")
        if start_menu:
            try:
                os.makedirs(apps_dir, exist_ok=True)
                p = os.path.join(apps_dir, "ratdesk.desktop")
                with open(p, "w", encoding="utf-8") as f:
                    f.write(body)
                os.chmod(p, 0o755)
                created.append(p)
            except OSError:
                pass
        if desktop:
            desk = os.path.expanduser("~/Desktop")
            if not os.path.isdir(desk):
                desk = os.path.expanduser("~/桌面")
            if os.path.isdir(desk):
                try:
                    p = os.path.join(desk, "ratdesk.desktop")
                    with open(p, "w", encoding="utf-8") as f:
                        f.write(body)
                    os.chmod(p, 0o755)
                    created.append(p)
                except OSError:
                    pass
        return created
    target, args, icon, workdir = _shortcut_targets()

    def esc(v):
        return str(v).replace("'", "''")

    dirs = []
    if desktop:
        dirs.append("[Environment]::GetFolderPath('Desktop')")
    if start_menu:
        dirs.append("[Environment]::GetFolderPath('Programs')")
    lines = ["$ErrorActionPreference = 'Stop'",
             "$ws = New-Object -ComObject WScript.Shell",
             "$created = @()"]
    for expr in dirs:
        lines += [
            "$dir = %s" % expr,
            "if ($dir -and (Test-Path $dir)) {",
            "  $p = Join-Path $dir 'RatDesk.lnk'",
            "  $sc = $ws.CreateShortcut($p)",
            "  $sc.TargetPath = '%s'" % esc(target),
            "  $sc.Arguments = '%s'" % esc(args),
            "  $sc.WorkingDirectory = '%s'" % esc(workdir),
            "  $sc.IconLocation = '%s'" % esc(icon),
            "  $sc.Description = 'RatDesk — 内网/公网 高速传输 + 远程控制'",
            "  $sc.Save()",
            "  $created += $p",
            "}",
        ]
    lines.append("$created | ForEach-Object { Write-Output $_ }")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                        "-EncodedCommand", _ps_encoded("\n".join(lines))],
                       capture_output=True, timeout=90)
    if r.returncode != 0:
        raise RuntimeError(_decode_out(r.stderr).strip() or "创建快捷方式失败")
    return [ln.strip() for ln in _decode_out(r.stdout).splitlines() if ln.strip()]


def _msgbox(title, text, icon=0x40):
    """不依赖 Tk 的简单消息框（0x40=信息, 0x30=警告, 0x10=错误）。"""
    if os.name != "nt":
        # Linux：走平台层的 zenity/xmessage/notify-send；都没有就打印
        if _X11_OK:
            _msgbox_backend(text)
        else:
            print("%s: %s" % (title, text), file=sys.stderr)
        return
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, title, icon)
    except Exception:
        print("%s: %s" % (title, text), file=sys.stderr)


def _acquire_single_instance():
    """同一登录会话只允许一个 RatDesk 实例。返回 (句柄, 是否首个实例)。"""
    if os.name != "nt":
        if not sys.platform.startswith("linux"):
            return None, True
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind("\0ratdesk-single")     # 抽象命名空间：进程退出自动消失，无残留文件
            return s, True
        except OSError:
            return None, False
    try:
        import ctypes
        # 必须 use_last_error=True，否则 get_last_error() 拿不到 CreateMutexW 的 ERROR_ALREADY_EXISTS
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        name = "Local" + chr(92) + "RatDesk_SingleInstance"
        ctypes.set_last_error(0)
        h = k32.CreateMutexW(None, False, name)
        already = ctypes.get_last_error() == 183      # ERROR_ALREADY_EXISTS
        if not h:
            return None, True
        return h, not already
    except Exception:
        return None, True


def _run_hidden(args, timeout=15):
    """跑一个系统命令并隐藏它自己的控制台窗口（GUI 进程里调用时不会闪黑框）。"""
    flags = 0x08000000 if os.name == "nt" else 0      # CREATE_NO_WINDOW
    return subprocess.run(args, capture_output=True, text=True, errors="replace",
                          timeout=timeout, creationflags=flags)


def _port_listening(port, host="127.0.0.1"):
    """本机该端口是否有人在听（用于脚本自检，不在产品逻辑里）。"""
    try:
        s = socket.create_connection((host, port), timeout=1)
        s.close()
        return True
    except OSError:
        return False


def _pid_alive(pid):
    """进程还在不在（用 SYNCHRONIZE 句柄等待，不依赖 tasklist 的本地化输出）。"""
    if os.name != "nt":
        return False
    try:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        h = k32.OpenProcess(0x00100000, False, pid)   # SYNCHRONIZE
        if not h:
            return False
        try:
            return k32.WaitForSingleObject(ctypes.c_void_p(h), 0) == 0x102  # WAIT_TIMEOUT
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))
    except Exception:
        return False


def _wait_pid_gone(pid, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.15)
    return not _pid_alive(pid)


def _linux_listener_pids(port):
    """从 /proc/net/tcp(+6) 找监听该端口的 PID（零依赖，等价 netstat -ltnp）。"""
    inodes = set()
    want = ":%04X" % port
    for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(fn, encoding="ascii", errors="replace") as f:
                next(f)
                for ln in f:
                    p = ln.split()
                    if len(p) > 9 and p[3] == "0A" and p[1].endswith(want):
                        inodes.add(p[9])
        except (OSError, StopIteration):
            pass
    if not inodes:
        return []
    socks = {"socket:[" + i + "]" for i in inodes}
    pids = set()
    for pid_dir in os.listdir("/proc"):
        if not pid_dir.isdigit():
            continue
        fd_dir = "/proc/" + pid_dir + "/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue                      # 不是自己的进程读不到 fd，正常
        for fd in fds:
            try:
                if os.readlink(fd_dir + "/" + fd) in socks:
                    pids.add(int(pid_dir))
                    break
            except OSError:
                pass
    return sorted(pids)


def _linux_proc_state(pid):
    """/proc/<pid>/stat 的状态字母；Z=僵尸（已退出待回收）视同已停止。"""
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            return f.read().split(b")")[-1].split()[0].decode("ascii")
    except Exception:
        return ""


def stop_local_service(port=DEFAULT_PORT):
    """停掉监听该端口的 RatDesk 被控端——只动 RatDesk 自己，绝不碰其他程序。

    流程：找到监听 PID（Linux 读 /proc，Windows 走 netstat）→ 核对进程身份 →
    确认是 RatDesk 才结束它。端口若是别的程序占着，只报告、不操作。
    返回 (是否停止了至少一个进程, 日志行列表)。
    """
    log = []
    if os.name != "nt":
        # ---- Linux：/proc 直读，不依赖 netstat/taskkill/ps ----
        def alive(pid):
            st = _linux_proc_state(pid)
            return bool(st) and st != "Z"

        def wait_gone(pid, timeout):
            deadline = time.time() + timeout
            while time.time() < deadline:
                if not alive(pid):
                    return True
                time.sleep(0.1)
            return not alive(pid)

        for pid in _linux_listener_pids(port):
            if pid == os.getpid():
                log.append("PID %d 是当前进程，跳过。" % pid)
                continue
            try:
                with open("/proc/%d/cmdline" % pid, "rb") as f:
                    cl = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            except OSError:
                cl = ""
            if "ratdesk" not in cl:
                log.append("端口 %d 被 PID %d (%s) 占用，但它不是 RatDesk —— 拒绝操作，"
                           "请自行确认是什么程序。" % (port, pid, cl or "未知"))
                continue
            try:
                os.kill(pid, signal.SIGTERM)         # 先礼
                if not wait_gone(pid, 1.5):
                    os.kill(pid, signal.SIGKILL)     # 后兵（只针对已核实身份的 PID）
                if wait_gone(pid, 3.0):
                    log.append("已停止 RatDesk：PID %d，端口 %d 已释放。" % (pid, port))
                else:
                    log.append("PID %d 仍在运行——可能需要更高权限，"
                               "请手动结束它。" % pid)
            except OSError as e:
                log.append("停止 PID %d 失败：%s" % (pid, e))
        if not log:
            log.append("端口 %d 上没有监听者——被控端本来就没在运行。" % port)
        return any("已停止" in ln for ln in log), log
    try:
        out = _run_hidden(["netstat", "-ano", "-p", "TCP"]).stdout
    except Exception as e:
        return False, ["执行 netstat 失败：%s" % e]
    pids = set()
    for ln in out.splitlines():
        parts = ln.split()
        # 形如：TCP  0.0.0.0:47777  0.0.0.0:0  LISTENING  12345
        if len(parts) >= 5 and parts[0].upper() == "TCP" \
                and parts[1].endswith(":" + str(port)) and parts[3].upper() == "LISTENING":
            try:
                pids.add(int(parts[4]))
            except ValueError:
                pass
    if not pids:
        return False, ["端口 %d 上没有监听者——被控端本来就没在运行。" % port]

    stopped = False
    for pid in sorted(pids):
        if pid == os.getpid():
            log.append("PID %d 是当前进程，跳过。" % pid)
            continue
        name = ""
        try:
            info = _run_hidden(["tasklist", "/FI", "PID eq %d" % pid, "/FO", "CSV", "/NH"],
                               timeout=10).stdout.strip()
            if info.startswith('"'):
                name = info.split('","')[0].strip('"')
        except Exception:
            pass
        low = name.lower()
        is_ours = low.startswith("ratdesk")
        if not is_ours and low in ("python.exe", "pythonw.exe", "py.exe"):
            # 源码方式运行时进程名是 python，得再确认它跑的是本脚本
            try:
                cmdline = _run_hidden(
                    ["powershell", "-NoProfile", "-Command",
                     "(Get-CimInstance Win32_Process -Filter \"ProcessId=%d\").CommandLine" % pid],
                    timeout=15).stdout.lower()
                is_ours = "ratdesk.py" in cmdline
            except Exception:
                is_ours = False
        if not is_ours:
            log.append("端口 %d 被 PID %d (%s) 占用，但它不是 RatDesk —— 拒绝操作，"
                       "请自行确认是什么程序。" % (port, pid, name or "未知"))
            continue
        # 先礼后兵：不带 /F 的 taskkill 只是发关闭请求，控制台服务常常不理它，
        # 所以必须核实进程真的退了；没退再用 /F。只针对这个已核实身份的 PID。
        try:
            _run_hidden(["taskkill", "/PID", str(pid)], timeout=10)
            if not _wait_pid_gone(pid, 1.5):
                _run_hidden(["taskkill", "/F", "/PID", str(pid)], timeout=10)
            if _wait_pid_gone(pid, 3.0):
                stopped = True
                log.append("已停止 RatDesk：PID %d (%s)，端口 %d 已释放。"
                           % (pid, name or "?", port))
            else:
                log.append("PID %d (%s) 仍在运行——可能被系统保护或以管理员权限启动，"
                           "请在任务管理器里手动结束它。" % (pid, name or "?"))
        except Exception as e:
            log.append("停止 PID %d 失败：%s" % (pid, e))
    return stopped, log


def _hide_console():
    """打包成 exe 双击启动时会附带一个黑色控制台窗口：GUI 模式下把它藏起来。

    命令行模式（serve/connect/relay）不调用这个函数，照常打印。
    """
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return None
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        u32 = ctypes.windll.user32
        k32.GetConsoleWindow.restype = ctypes.c_void_p
        u32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        hwnd = k32.GetConsoleWindow()
        if not hwnd:
            return None
        # 只在"这个控制台是它独占的"时候隐藏：从 cmd/PowerShell 里启动时控制台被
        # 多个进程共享，隐藏会把用户自己的终端窗口一起藏掉。
        buf = (ctypes.c_uint * 8)()
        n = k32.GetConsoleProcessList(buf, 8)
        if n != 1:
            return None
        ctypes.windll.user32.ShowWindow(hwnd, 0)              # SW_HIDE
        return hwnd
    except Exception:
        return None


def _show_console(hwnd):
    try:
        import ctypes
        u32 = ctypes.windll.user32
        u32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        if hwnd:
            u32.ShowWindow(hwnd, 5)                          # SW_SHOW
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 拖放上传：把窗口变成"文件投放区"（Windows 的 WM_DROPFILES）
#
# tkinter 没有内置拖放，tkinterdnd2/tkdnd 是第三方二进制（会破坏"单文件零依赖"）。
# 纯标准库做法：
#   1) DragAcceptFiles(hwnd) 让资源管理器把窗口当成拖放目标；
#   2) 子类化窗口过程（GWLP_WNDPROC）拦截 WM_DROPFILES 取出路径；
#   3) 真正干活（上传）不在窗口过程里做 —— 那里是系统消息回调，重入 Tcl 很危险，
#      只把路径塞进队列，由 after 轮询在正常的 Tk 事件里取走。
# 回调对象必须常驻（_proc 是类属性），否则窗口类还指着已释放的函数指针。
# ---------------------------------------------------------------------------
if os.name == "nt":
    import ctypes as _fdct
    from ctypes import wintypes as _fdwt

    _fd_shell32 = _fdct.windll.shell32
    _fd_shell32.DragQueryFileW.argtypes = [_fdct.c_void_p, _fdwt.UINT,
                                           _fdwt.LPWSTR, _fdwt.UINT]
    _fd_shell32.DragQueryFileW.restype = _fdwt.UINT
    _fd_shell32.DragFinish.argtypes = [_fdct.c_void_p]
    _fd_shell32.DragAcceptFiles.argtypes = [_fdwt.HWND, _fdwt.BOOL]
    _fd_user32 = _fdct.windll.user32
    _fd_user32.GetParent.restype = _fdwt.HWND
    _fd_user32.GetParent.argtypes = [_fdwt.HWND]
    _fd_user32.SetWindowLongPtrW.restype = _fdct.c_void_p
    _fd_user32.SetWindowLongPtrW.argtypes = [_fdwt.HWND, _fdct.c_int, _fdct.c_void_p]
    _fd_user32.CallWindowProcW.restype = _fdct.c_ssize_t
    _fd_user32.CallWindowProcW.argtypes = [_fdct.c_void_p, _fdwt.HWND, _fdwt.UINT,
                                           _fdwt.WPARAM, _fdwt.LPARAM]
    _fd_user32.DefWindowProcW.restype = _fdct.c_ssize_t
    _fd_user32.DefWindowProcW.argtypes = [_fdwt.HWND, _fdwt.UINT,
                                         _fdwt.WPARAM, _fdwt.LPARAM]
    _fd_proc_type = _fdct.WINFUNCTYPE(_fdct.c_ssize_t, _fdwt.HWND, _fdwt.UINT,
                                      _fdwt.WPARAM, _fdwt.LPARAM)
else:
    _fdct = None


class _FileDrop:
    """在 Tk 窗口上接收资源管理器拖入的文件/文件夹（Windows）。"""

    WM_DROPFILES = 0x0233
    GWLP_WNDPROC = -4
    _routes = {}                 # hwnd -> (实例, 原窗口过程)
    _proc = None                 # 常驻回调

    def __init__(self, window, on_files, widgets=()):
        self.on_files = on_files
        self._win = window
        self._widgets = tuple(widgets)
        self._q = []
        self._lock = threading.Lock()
        self._alive = True
        self._after = None
        self._saved = {}
        if os.name != "nt":
            return                       # 其它平台暂不支持（不影响其它功能）
        if _FileDrop._proc is None:
            _FileDrop._proc = _fd_proc_type(_FileDrop._dispatch)
        self._hook_round(1)
        try:
            self._after = window.after(120, self._poll)
        except Exception:
            self._alive = False

    def _hook_round(self, attempt):
        """挂一遍所有相关窗口；新挂到就再补一轮（最多 ~5 秒）。

        Toplevel 刚创建时 Tk 还没建立"内层 TkChild → 外框"的父子关系
        （要等窗口映射），此刻 GetParent 是 0 —— 外框正是资源管理器拖放
        真正命中的窗口，漏了它拖放就完全无反应。所以隔 150ms 再试，
        直到一轮下来没有新窗口可挂。
        """
        if not self._alive:
            return
        hwnds = []
        try:
            # winfo_id() 是内层 TkChild；沿 GetParent 爬到根（外框可能隔几层）
            h = int(self._win.winfo_id())
            seen = set()
            while h and h not in seen:
                seen.add(h)
                hwnds.append(h)
                h = int(_fd_user32.GetParent(_fdwt.HWND(h)) or 0)
        except Exception:
            pass
        for w in self._widgets:
            try:
                hwnds.append(int(w.winfo_id()))
            except Exception:
                pass
        added = 0
        for h in dict.fromkeys(hwnds):
            if h in self._saved:
                continue
            try:
                old = _fd_user32.SetWindowLongPtrW(
                    _fdwt.HWND(h), self.GWLP_WNDPROC,
                    _fdct.cast(_FileDrop._proc, _fdct.c_void_p))
                _FileDrop._routes[h] = (self, old)
                self._saved[h] = old
                _fd_shell32.DragAcceptFiles(_fdwt.HWND(h), True)
                added += 1
                _FileDrop._dbg("hook hwnd=%#x old=%r" % (h, old))
            except Exception as e:
                _FileDrop._dbg("hook 失败 hwnd=%#x: %s" % (h, e))
        if added and attempt < 32:
            try:
                self._win.after(150, lambda: self._hook_round(attempt + 1))
            except Exception:
                pass

    @staticmethod
    def _dbg(s):
        if os.environ.get("RATDESK_DEBUG"):
            try:
                print("[DROP] " + s, file=sys.stderr, flush=True)
            except Exception:
                pass

    @staticmethod
    def _dispatch(hwnd, msg, wp, lp):
        try:
            h = int(hwnd or 0)
        except Exception:
            h = 0
        ent = _FileDrop._routes.get(h)
        if ent is not None:
            owner, old = ent
            try:
                if msg == _FileDrop.WM_DROPFILES:
                    _FileDrop._dbg("dispatch WM_DROPFILES hwnd=%#x wp=%#x" % (h, int(wp)))
                    owner._take(int(wp))
                    return 0
                if old:
                    return _fd_user32.CallWindowProcW(old, hwnd, msg, wp, lp)
            except Exception:
                return 0
        try:
            return _fd_user32.DefWindowProcW(hwnd, msg, wp, lp)
        except Exception:
            return 0

    def _take(self, hdrop):
        """WM_DROPFILES 里取出所有路径（只做这个，不碰 Tk）。"""
        paths = []
        try:
            n = _fd_shell32.DragQueryFileW(_fdct.c_void_p(hdrop), 0xFFFFFFFF, None, 0)
            for i in range(min(int(n), 256)):
                ln = _fd_shell32.DragQueryFileW(_fdct.c_void_p(hdrop), i, None, 0)
                if not ln:
                    continue
                buf = _fdct.create_unicode_buffer(int(ln) + 1)
                if _fd_shell32.DragQueryFileW(_fdct.c_void_p(hdrop), i, buf, int(ln) + 1):
                    paths.append(buf.value)
        except Exception:
            pass
        finally:
            try:
                _fd_shell32.DragFinish(_fdct.c_void_p(hdrop))
            except Exception:
                pass
        if paths:
            _FileDrop._dbg("收到拖放 %d 项: %s" % (len(paths), paths[:5]))
            with self._lock:
                self._q.extend(paths)

    def _poll(self):
        if not self._alive:
            return
        with self._lock:
            items, self._q = self._q[:], []
        if items:
            try:
                self.on_files(items)
            except Exception as e:
                try:
                    _log("拖放处理失败: %s" % e)
                except Exception:
                    pass
        try:
            self._after = self._win.after(120, self._poll)
        except Exception:
            self._alive = False

    def close(self):
        """窗口销毁时摘掉钩子（回调本身是类属性，永久存活）。"""
        self._alive = False
        try:
            if self._after:
                self._win.after_cancel(self._after)
        except Exception:
            pass
        for h, old in list(self._saved.items()):
            try:
                if old:
                    _fd_user32.SetWindowLongPtrW(_fdwt.HWND(h), self.GWLP_WNDPROC, old)
            except Exception:
                pass
            _FileDrop._routes.pop(h, None)
        self._saved.clear()


def _draw_mouse_canvas(cv, S, bg):
    """在 Canvas 上画老鼠头。返回 (双眼 item id, 嘴 id)，供眨眼动画使用。"""
    P = _MOUSE_PALETTE

    def ov(cx, cy, rx, ry, **kw):
        return cv.create_oval((cx - rx) * S, (cy - ry) * S,
                              (cx + rx) * S, (cy + ry) * S, **kw)

    for (cx, cy, rx, ry) in _M_EARS:                 # 耳朵在头后面
        ov(cx, cy, rx, ry, fill=P["fur"], outline="")
    for (cx, cy, rx, ry) in _M_EAR_IN:
        ov(cx, cy, rx, ry, fill=P["ear_in"], outline="")
    ov(*_M_HEAD, fill=P["fur"], outline="")
    tx, ty, trx, try_, ta0, ta1 = _M_TUFT
    cv.create_arc((tx - trx) * S, (ty - try_) * S, (tx + trx) * S, (ty + try_) * S,
                  start=ta0, extent=ta1 - ta0, style="arc", outline=P["fur_lt"],
                  width=max(1.6, S / 34.0))
    for (cx, cy, rx, ry) in _M_BLUSH:
        ov(cx, cy, rx, ry, fill=P["blush"], outline="")
    eyes = [ov(cx, cy, rx, ry, fill=P["eye"], outline="") for (cx, cy, rx, ry) in _M_EYES]
    glints = [ov(cx, cy, rx, ry, fill=P["white"], outline="")
              for (cx, cy, rx, ry) in _M_GLINT]
    ov(*_M_NOSE, fill=P["nose"], outline="")
    lw = max(1.2, S / 48.0)
    mx, my, mrx, mry, ma0, ma1 = _M_MOUTH
    mouth = cv.create_arc((mx - mrx) * S, (my - mry) * S, (mx + mrx) * S, (my + mry) * S,
                          start=ma0, extent=ma1 - ma0, style="arc",
                          outline=P["whisker"], width=lw)
    ww = max(1.0, S / 80.0)
    for (x0, y0, x1, y1) in _M_WHISKERS:
        cv.create_line(x0 * S, y0 * S, x1 * S, y1 * S, fill=P["whisker"], width=ww,
                       capstyle="round")
    return {"eyes": eyes, "glints": glints, "mouth": mouth}


def _mouse_rgb(size, ss=3):
    """软件光栅化老鼠（深色圆角徽章底），返回 (rgb 字节, 边长)；顶部向下 RGB。"""
    P = _MOUSE_PALETTE
    W = size * ss
    buf = bytearray(W * W * 3)

    def rgb_of(h):
        return (int(h[1:3], 16), int(h[3:5], 16), int(h[5:7], 16))

    def fill_ellipse(cx, cy, rx, ry, col):
        r, g, b = col
        rx_w, ry_w = rx * W, ry * W
        if rx_w <= 0 or ry_w <= 0:
            return
        cxw, cyw = cx * W, cy * W
        x0, x1 = max(0, int(cxw - rx_w) - 1), min(W, int(cxw + rx_w) + 2)
        y0, y1 = max(0, int(cyw - ry_w) - 1), min(W, int(cyw + ry_w) + 2)
        inv_ry2 = 1.0 / (ry_w * ry_w)
        for py in range(y0, y1):
            dy = py + 0.5 - cyw
            t = 1.0 - dy * dy * inv_ry2
            if t <= 0:
                continue
            half = rx_w * (t ** 0.5)
            xa, xb = max(x0, int(cxw - half + 0.5)), min(x1, int(cxw + half + 0.5))
            row = py * W * 3
            for px in range(xa, xb):
                o = row + px * 3
                buf[o] = r
                buf[o + 1] = g
                buf[o + 2] = b

    def fill_round_rect(inset, radius, col):
        r, g, b = col
        x0 = y0 = inset * W
        x1 = y1 = W - inset * W
        rad = radius * W
        for py in range(int(y0), int(y1)):
            cy = py + 0.5
            for px in range(int(x0), int(x1)):
                cx = px + 0.5
                dx = max(x0 + rad - cx, 0) + max(cx - (x1 - rad), 0)
                dy = max(y0 + rad - cy, 0) + max(cy - (y1 - rad), 0)
                if dx * dx + dy * dy > rad * rad:
                    continue
                o = (py * W + px) * 3
                buf[o] = r
                buf[o + 1] = g
                buf[o + 2] = b

    def fill_line(x0, y0, x1, y1, width, col):
        r, g, b = col
        ax, ay, bx, by = x0 * W, y0 * W, x1 * W, y1 * W
        hw = max(0.5, width * W / 2.0)
        dx, dy = bx - ax, by - ay
        seg2 = (dx * dx + dy * dy) or 1.0
        for py in range(max(0, int(min(ay, by) - hw) - 1),
                        min(W, int(max(ay, by) + hw) + 2)):
            for px in range(max(0, int(min(ax, bx) - hw) - 1),
                            min(W, int(max(ax, bx) + hw) + 2)):
                vx, vy = px + 0.5 - ax, py + 0.5 - ay
                t = (vx * dx + vy * dy) / seg2
                t = 0.0 if t < 0 else (1.0 if t > 1 else t)
                ex, ey = vx - t * dx, vy - t * dy
                if ex * ex + ey * ey <= hw * hw:
                    o = (py * W + px) * 3
                    buf[o] = r
                    buf[o + 1] = g
                    buf[o + 2] = b

    def stroke_arc(cx, cy, rx, ry, a0, a1, width, col):
        """沿椭圆弧采样并填小圆 = 带圆头的细弧线。"""
        import math as _m
        steps = max(12, int(abs(a1 - a0) / 2.5))
        for i in range(steps + 1):
            th = _m.radians(a0 + (a1 - a0) * i / steps)
            fill_ellipse(cx + rx * _m.cos(th), cy - ry * _m.sin(th),
                         width / 2.0 * 1.6, width / 2.0 * 1.6, col)

    # 小尺寸（任务栏 16/24px）下细节会糊成噪点：只留耳朵/眼睛/鼻子/嘴，并把眼睛放大
    tiny = size <= 32
    eye_kx = 1.12 if tiny else 1.0
    eye_ky = 1.34 if tiny else 1.0
    eye_dx = 0.016 if tiny else 0.0        # 小尺寸把双眼往外挪一点，避免糊成一条黑带
    nose_k = 1.18 if tiny else 1.0
    fill_round_rect(0.03, 0.20, rgb_of(P["badge"]))
    for (cx, cy, rx, ry) in _M_EARS:
        fill_ellipse(cx, cy, rx, ry, rgb_of(P["fur"]))
    for (cx, cy, rx, ry) in _M_EAR_IN:
        fill_ellipse(cx, cy, rx * (1.1 if tiny else 1.0), ry * (1.1 if tiny else 1.0),
                     rgb_of(P["ear_in"]))
    fill_ellipse(*_M_HEAD, rgb_of(P["fur"]))
    if not tiny:
        stroke_arc(*_M_TUFT, 0.020, rgb_of(P["fur_lt"]))     # 头顶卷毛
        for (cx, cy, rx, ry) in _M_BLUSH:
            fill_ellipse(cx, cy, rx, ry, rgb_of(P["blush"]))
    for (cx, cy, rx, ry) in _M_EYES:
        cx2 = cx + (eye_dx if cx > 0.5 else -eye_dx)
        fill_ellipse(cx2, cy, rx * eye_kx, ry * eye_ky, rgb_of(P["eye"]))
    if not tiny:
        for (cx, cy, rx, ry) in _M_GLINT:
            fill_ellipse(cx, cy, rx, ry, rgb_of(P["white"]))
    ncx, ncy, nrx, nry = _M_NOSE
    fill_ellipse(ncx, ncy, nrx * nose_k, nry * nose_k, rgb_of(P["nose"]))
    stroke_arc(*_M_MOUTH, 0.034 if tiny else 0.016, rgb_of(P["whisker"]))   # 微笑
    if not tiny:
        for (x0, y0, x1, y1) in _M_WHISKERS:
            fill_line(x0, y0, x1, y1, 0.012, rgb_of(P["whisker"]))

    out = bytearray(size * size * 3)                 # 盒式平均降采样 = 抗锯齿
    area = ss * ss
    for y in range(size):
        for x in range(size):
            r = g = b = 0
            for dy in range(ss):
                row = ((y * ss + dy) * W + x * ss) * 3
                for dx in range(ss):
                    o = row + dx * 3
                    r += buf[o]
                    g += buf[o + 1]
                    b += buf[o + 2]
            o = (y * size + x) * 3
            out[o], out[o + 1], out[o + 2] = r // area, g // area, b // area
    return bytes(out), size


def _mouse_png(size=64, ss=3):
    rgb, n = _mouse_rgb(size, ss)
    return _png_image(rgb, n, n)


def _ico_bytes(sizes=(16, 24, 32, 48, 64, 128, 256)):
    """生成 Windows ICO（32bpp BMP 条目，兼容性最好），供 exe / 快捷方式使用。"""
    blobs = []
    for s_ in sizes:
        rgb, n = _mouse_rgb(s_, 6 if s_ <= 24 else (3 if s_ <= 64 else 2))
        xor = bytearray()
        for y in range(n - 1, -1, -1):                # BMP 位图自底向上
            o = y * n * 3
            for x in range(n):
                p = o + x * 3
                xor += bytes((rgb[p + 2], rgb[p + 1], rgb[p], 255))    # BGRA
        mask_row = ((n + 31) // 32) * 4
        and_mask = bytes(mask_row * n)                # 全 0 = 不透明
        hdr = struct.pack("<IiiHHIIiiII", 40, n, n * 2, 1, 32, 0,
                          len(xor) + len(and_mask), 0, 0, 0, 0)
        blobs.append((n, hdr + bytes(xor) + and_mask))
    out = bytearray(struct.pack("<HHH", 0, 1, len(blobs)))
    off = 6 + 16 * len(blobs)
    for n, data in blobs:
        b = 0 if n >= 256 else n
        out += struct.pack("<BBBBHHII", b, b, 0, 0, 1, 32, len(data), off)
        off += len(data)
    for _n, data in blobs:
        out += data
    return bytes(out)


def _dpapi_encrypt(text):
    """Windows DPAPI 加密保存密码（当前用户可解，换机/换用户不可解）。"""
    if not text:
        return ""
    if os.name != "nt":
        return "plain:" + text
    try:
        import ctypes
        from ctypes import wintypes

        class BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        def to_blob(b):
            return BLOB(len(b), ctypes.cast(ctypes.create_string_buffer(b),
                                            ctypes.POINTER(ctypes.c_char)))
        data = text.encode("utf-8")
        entropy = to_blob(b"LANLink-v1-salt")   # 更名前品牌；改了会解不开已存密码
        out = BLOB()
        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(to_blob(data)), None, ctypes.byref(entropy),
            None, None, 0, ctypes.byref(out))
        if not ok:
            return "plain:" + text
        raw = ctypes.string_at(out.pbData, out.cbData)
        ctypes.windll.kernel32.LocalFree(out.pbData)
        return "dpapi:" + base64.b64encode(raw).decode("ascii")
    except Exception:
        return "plain:" + text


def _dpapi_decrypt(s):
    if not s:
        return ""
    if not s.startswith("dpapi:"):
        return s[6:] if s.startswith("plain:") else s
    try:
        import ctypes
        from ctypes import wintypes

        class BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        def to_blob(b):
            return BLOB(len(b), ctypes.cast(ctypes.create_string_buffer(b),
                                            ctypes.POINTER(ctypes.c_char)))
        raw = base64.b64decode(s[6:])
        entropy = to_blob(b"LANLink-v1-salt")   # 更名前品牌；改了会解不开已存密码
        out = BLOB()
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(to_blob(raw)), None, ctypes.byref(entropy),
            None, None, 0, ctypes.byref(out))
        if not ok:
            return ""
        data = ctypes.string_at(out.pbData, out.cbData)
        ctypes.windll.kernel32.LocalFree(out.pbData)
        return data.decode("utf-8")
    except Exception:
        return ""


class HostBookError(Exception):
    """稳定的 UI 错误编号，不把原始文件、密码或内部堆栈返回给 WebView。"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _host_revision(stat):
    return "%s:%s:%s" % (stat.st_mtime_ns, stat.st_size, stat.st_ino)


def _hostbook_read(path):
    """严格读取：损坏文件不能被当成空主机簿并覆盖。"""
    try:
        with open(path, encoding="utf-8") as f:
            items = json.load(f)
            revision = _host_revision(os.fstat(f.fileno()))
    except FileNotFoundError:
        return [], "missing"
    except (OSError, ValueError, UnicodeError):
        raise HostBookError("storage")
    if not isinstance(items, list) or any(
            not isinstance(x, dict) or not isinstance(x.get("name"), str)
            or not x["name"] for x in items):
        raise HostBookError("storage")
    names = [item["name"] for item in items]
    if len(names) != len(set(names)):
        raise HostBookError("storage")
    return items, revision


def _hostbook_write(path, items):
    """与旧 Tkinter 主机簿共享的原子写入，目录内临时文件不会留下半个 JSON。"""
    directory = os.path.dirname(os.path.abspath(path))
    pending = None
    try:
        os.makedirs(directory, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory,
                                         prefix=".hosts-", suffix=".tmp", delete=False) as f:
            pending = f.name
            json.dump(items, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(pending, path)
        pending = None
    except (OSError, ValueError, UnicodeError):
        raise HostBookError("storage")
    finally:
        if pending:
            try:
                os.unlink(pending)
            except FileNotFoundError:
                pass


def _host_public_relay(value):
    # 旧版 relay 字段可附带明文中继密码；绝不将第三段传入 Vue。
    parts = str(value or "").split(":", 2)
    if not parts[0] or "@" in parts[0] or "/" in parts[0]:
        return ""
    return ":".join(parts[:2]) if len(parts) > 1 and parts[1].isdigit() else parts[0]


def _host_public(item):
    name = item["name"]
    host = str(item.get("host") or "")
    if "@" in host or "://" in host:
        host = ""
    port = item.get("port")
    platform_value = item.get("platform", "other")
    return {"id": name, "name": name,
            "platform": platform_value if platform_value in ("windows", "linux") else "other",
            "mode": "relay" if item.get("mode") == "relay" else "direct",
            "host": host, "port": port if type(port) is int and 1 <= port <= 65535 else DEFAULT_PORT,
            "relay": _host_public_relay(item.get("relay")), "ident": str(item.get("ident") or ""),
            "online": None}


def _host_draft(value):
    if not isinstance(value, dict):
        raise HostBookError("invalid")
    def field(key, limit, required=False):
        text = value.get(key, "")
        if not isinstance(text, str):
            raise HostBookError("invalid")
        text = text.strip()
        if len(text) > limit or (required and not text) or any(ord(c) < 32 for c in text):
            raise HostBookError("invalid")
        return text

    name = field("name", 64, True)
    mode = value.get("mode")
    platform_value = value.get("platform", "other")
    if mode not in ("direct", "relay") or platform_value not in ("windows", "linux", "other"):
        raise HostBookError("invalid")
    item = {"name": name, "mode": mode, "platform": platform_value,
            "host": "", "port": DEFAULT_PORT, "relay": "", "ident": ""}
    if mode == "direct":
        host = field("host", 200, True)
        port = value.get("port")
        if any(c.isspace() for c in host) or "@" in host or "/" in host or type(port) is not int or not (1 <= port <= 65535):
            raise HostBookError("invalid")
        item.update(host=host, port=port)
    else:
        relay = field("relay", 200, True)
        ident = field("ident", 80, True).upper()
        parts = relay.split(":")
        # 中继密码由原生界面处理；新 UI 只处理 host[:port] 元数据。
        if (len(parts) > 2 or not parts[0] or "/" in relay or "@" in relay
                or any(c.isspace() for c in relay)
                or (len(parts) == 2 and (not parts[1].isdigit() or not 1 <= int(parts[1]) <= 65535))):
            raise HostBookError("invalid")
        item.update(relay=relay, ident=ident)
    return item


def hostbook_request(path, request, native_busy=False):
    """本地 UI 适配层：只读写主机簿元数据；不解密、不探测、不建立远程连接。"""
    if not isinstance(request, dict) or request.get("op") not in ("list", "add", "update", "remove"):
        raise HostBookError("invalid")
    op = request["op"]
    items, revision = _hostbook_read(path)
    changed = None
    if op != "list":
        if native_busy:
            raise HostBookError("native_busy")
        if request.get("revision") != revision:
            raise HostBookError("stale")
        existing_id = request.get("id")
        index = next((i for i, item in enumerate(items) if item["name"] == existing_id), -1)
        if op in ("update", "remove") and index < 0:
            raise HostBookError("missing")
        if op == "remove":
            items.pop(index)
        else:
            draft = _host_draft(request.get("draft"))
            if any(item["name"] == draft["name"] and (op == "add" or i != index)
                   for i, item in enumerate(items)):
                raise HostBookError("duplicate")
            if op == "update":
                old = items[index]
                # 保留未知元数据；只有目标完全不变时才保留原密码/中继凭据。
                public = _host_public(old)
                same_target = (draft["mode"] == public["mode"] and
                    ((draft["mode"] == "direct" and draft["host"] == public["host"] and draft["port"] == public["port"]) or
                     (draft["mode"] == "relay" and draft["relay"] == public["relay"] and draft["ident"] == public["ident"])))
                merged = dict(old)
                merged.update(draft)
                merged["password"] = old.get("password", "") if same_target else ""
                if same_target and draft["mode"] == "relay":
                    merged["relay"] = old.get("relay", draft["relay"])
                items[index] = merged
            else:
                draft["password"] = ""
                items.append(draft)
            changed = draft["name"]
        _hostbook_write(path, items)
        items, revision = _hostbook_read(path)
    return {"devices": [_host_public(item) for item in items], "revision": revision,
            "nativeBusy": bool(native_busy), "changedId": changed, "version": VERSION}


def _release_ui_instance(handle):
    if handle is None:
        return
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
    else:
        handle.close()


def ui_share_main():
    """由桌面宿主持有的标准输入管道控制共享生命周期；无独立 GUI、无自动启动。
    首行是端口和临时密码；关闭管道即停止。标准输出先返回就绪/错误，随后只发送脱敏会话状态。
    """
    import contextlib
    wire = sys.stdout
    reported = False
    def report(value):
        nonlocal reported
        if not reported:
            reported = True
            print(json.dumps(value, ensure_ascii=True), file=wire, flush=True)

    try:
        raw = sys.stdin.buffer.readline(4097)
        if len(raw) > 4096:
            raise ValueError("oversize")
        req = json.loads(raw.decode("utf-8"))
        if not isinstance(req, dict) or not {"port", "password"} <= set(req) or set(req) - {"port", "password", "relay", "relayPassword"}:
            raise ValueError("fields")
        port, password = req["port"], req["password"]
        relay = req.get("relay", "")
        relay_pw = req.get("relayPassword", "")
        if not isinstance(relay, str) or not isinstance(relay_pw, str) or len(relay) > 200 or len(relay_pw) > 128:
            raise ValueError("relay")
        if relay:
            if any(c.isspace() for c in relay) or any(c in relay for c in "/@") or len(relay.split(":")) > 2 or ":" in relay_pw:
                raise ValueError("relay")
            host, relay_port, _ = _parse_relay(relay)
            if not host or not 1 <= relay_port <= 65535:
                raise ValueError("relay")
            if os.environ.get("RATDESK_SHARE_TEST_LOOPBACK") == "1" and host not in ("127.0.0.1", "localhost"):
                raise ValueError("relay")
            relay = "%s:%d:%s" % (host,relay_port,relay_pw)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("port")
        if not isinstance(password, str) or not 16 <= len(password) <= 128 or any(ord(c) < 32 for c in password):
            raise ValueError("password")
    except (ValueError, UnicodeError):
        report({"ok": False, "error": "invalid"})
        return 2

    stop = threading.Event()
    def watch_parent():
        try:
            # os.read avoids a buffered stdin lock at interpreter shutdown.
            os.read(sys.stdin.fileno(), 1)
        except OSError:
            pass
        finally:
            stop.set()
    thread = threading.Thread(target=watch_parent, daemon=True)
    thread.start()
    listen = os.environ.get("RATDESK_SERVE_LISTEN", "0.0.0.0")
    def ready(actual_port, ident, ips):
        if not stop.is_set():
            report({"ok": True, "port": actual_port, "ident": ident, "ips": ips, "relayEnabled": bool(relay)})
    activity_lock = threading.Lock()
    clients = 0
    def session_event(kind):
        nonlocal clients
        with activity_lock:
            if kind == "connected":
                clients += 1
            elif kind == "disconnected":
                clients = max(0, clients - 1)
            if stop.is_set():
                return
            try:
                # Local stdio only: no addresses, names, credentials or raw errors.
                print(json.dumps({"event": kind, "clients": clients}), file=wire, flush=True)
            except OSError:
                stop.set()

    def relay_event(state):
        with activity_lock:
            if not stop.is_set():
                try:
                    print(json.dumps({"relay": state}), file=wire, flush=True)
                except OSError:
                    stop.set()
    try:
        # Explicitly opted-in relay; no automatic UPnP or firewall changes.
        with contextlib.redirect_stdout(sys.stderr):
            serve(listen, port, password, None, relay=relay or None, stop_event=stop, on_ready=ready,
                  on_session_event=session_event, on_relay_state=relay_event)
        if not reported:
            report({"ok": False, "error": "share_start"})
        return 0
    except SystemExit as e:
        report({"ok": False, "error": "port_busy" if e.code == 1 else "share_start"})
        return 1
    except ssl.SSLError:
        report({"ok": False, "error": "share_cert"})
        return 1
    except (OSError, ValueError, RuntimeError):
        report({"ok": False, "error": "share_start"})
        return 1


def ui_hosts_main():
    """单次进程内 JSON RPC，仅标准输入输出；不提供网络服务。"""
    handle = None
    result = None
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise HostBookError("invalid")
        request = json.loads(raw.decode("utf-8"))
        handle, first = _acquire_single_instance()
        # Windows 上获取互斥句柄失败时只读，拒绝写入，防止与原生 GUI 并发覆盖。
        busy = not first or (os.name == "nt" and not handle)
        result = {"ok": True, "snapshot": hostbook_request(HOSTS_PATH, request, busy)}
    except HostBookError as e:
        result = {"ok": False, "error": e.code}
    except (ValueError, UnicodeError):
        result = {"ok": False, "error": "invalid"}
    except OSError:
        result = {"ok": False, "error": "storage"}
    finally:
        _release_ui_instance(handle)
    # ASCII JSON 兼容 Windows shell 的多种编码，不输出敏感日志。
    print(json.dumps(result, ensure_ascii=True), flush=True)
    return 0


class HostStore:
    """连接簿：hosts.json（密码 DPAPI 加密）。"""

    def __init__(self):
        self.items = []
        try:
            with open(HOSTS_PATH, encoding="utf-8") as f:
                self.items = json.load(f)
        except Exception as e:
            self.items = []
            if os.environ.get("RATDESK_AUTOTEST") or os.environ.get("RATDESK_DEBUG"):
                print("HOSTSTORE 读取失败 %s: %r" % (HOSTS_PATH, e),
                      file=sys.stderr, flush=True)

    def save(self):
        _hostbook_write(HOSTS_PATH, self.items)

    def upsert(self, rec):
        for i, it in enumerate(self.items):
            if it.get("name") == rec["name"]:
                self.items[i] = rec
                break
        else:
            self.items.append(rec)
        self.save()

    def remove(self, name):
        self.items = [it for it in self.items if it.get("name") != name]
        self.save()


# ---------------------------------------------------------------------------
# 远程画面显示控件：Win32 子窗口直接 blit 远端像素
#
# 为什么不用 Tk 的图像：1080p 一帧交给 Tk 解码要 240ms 以上，全屏变化时界面直接卡死。
# 这里在 Tk 窗口里嵌一个真正的 Win32 子窗口，把远端像素用 StretchDIBits 缩放画上去，
# 一帧只要 8ms 左右，而且键盘鼠标消息直接由子窗口的窗口过程收到（见 DesktopFrame）。
# ---------------------------------------------------------------------------

if os.name == "nt":
    _WNDPROC = _ct.WINFUNCTYPE(_ct.c_ssize_t, _wt.HWND, _wt.UINT, _wt.WPARAM, _wt.LPARAM)
    _HCURSOR = _wt.HICON

    class _PAINTSTRUCT(_ct.Structure):
        _fields_ = [("hdc", _wt.HDC), ("fErase", _wt.BOOL), ("rcPaint", _wt.RECT),
                    ("fRestore", _wt.BOOL), ("fIncUpdate", _wt.BOOL),
                    ("rgbReserved", _ct.c_ubyte * 32)]

    class _WNDCLASSEX(_ct.Structure):
        _fields_ = [("cbSize", _wt.UINT), ("style", _wt.UINT), ("lpfnWndProc", _WNDPROC),
                    ("cbClsExtra", _ct.c_int), ("cbWndExtra", _ct.c_int),
                    ("hInstance", _wt.HINSTANCE), ("hIcon", _wt.HICON), ("hCursor", _HCURSOR),
                    ("hbrBackground", _wt.HBRUSH), ("lpszMenuName", _wt.LPCWSTR),
                    ("lpszClassName", _wt.LPCWSTR), ("hIconSm", _wt.HICON)]

    _k32 = _ct.windll.kernel32
    # 句柄必须声明成 64 位：默认 restype 是 int，会被截断/符号扩展成无效指针，
    # 传给 CreateWindowExW 后系统读坏指针 → 访问违例（本机上每次建窗口都触发）
    _k32.GetModuleHandleW.restype = _ct.c_void_p
    _k32.GetModuleHandleW.argtypes = [_wt.LPCWSTR]
    _user32.DefWindowProcW.restype = _ct.c_ssize_t
    _user32.DefWindowProcW.argtypes = [_wt.HWND, _wt.UINT, _wt.WPARAM, _wt.LPARAM]
    _user32.CreateWindowExW.restype = _wt.HWND
    _user32.CreateWindowExW.argtypes = [_wt.DWORD, _wt.LPCWSTR, _wt.LPCWSTR, _wt.DWORD,
                                        _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int,
                                        _wt.HWND, _wt.HMENU, _wt.HINSTANCE, _wt.LPVOID]
    _user32.LoadCursorW.restype = _HCURSOR
    _user32.LoadCursorW.argtypes = [_wt.HINSTANCE, _ct.c_void_p]
    _user32.BeginPaint.restype = _wt.HDC
    _user32.BeginPaint.argtypes = [_wt.HWND, _ct.c_void_p]
    _user32.EndPaint.argtypes = [_wt.HWND, _ct.c_void_p]
    _user32.InvalidateRect.argtypes = [_wt.HWND, _ct.c_void_p, _wt.BOOL]
    _user32.SetWindowPos.argtypes = [_wt.HWND, _wt.HWND, _ct.c_int, _ct.c_int,
                                     _ct.c_int, _ct.c_int, _wt.UINT]
    _user32.MapWindowPoints.argtypes = [_wt.HWND, _wt.HWND, _ct.POINTER(_wt.POINT), _wt.UINT]
    _user32.GetClientRect.argtypes = [_wt.HWND, _ct.POINTER(_wt.RECT)]
    _user32.GetWindowRect.argtypes = [_wt.HWND, _ct.POINTER(_wt.RECT)]
    _user32.FillRect.argtypes = [_wt.HDC, _ct.POINTER(_wt.RECT), _ct.c_void_p]
    # 这些函数都收发 HWND/HDC 句柄，64 位下必须显式声明，否则参数被截断成 32 位
    # （本机已因 GetModuleHandleW 未声明而每次建窗口触发访问违例）
    for _fn, _args in (
            (_user32.DestroyWindow, [_wt.HWND]),
            (_user32.ShowWindow, [_wt.HWND, _ct.c_int]),
            (_user32.GetClientRect, [_wt.HWND, _ct.POINTER(_wt.RECT)]),
            (_user32.GetWindowRect, [_wt.HWND, _ct.POINTER(_wt.RECT)]),
            (_user32.BeginPaint, [_wt.HWND, _ct.c_void_p]),
            (_user32.EndPaint, [_wt.HWND, _ct.c_void_p]),
            (_user32.InvalidateRect, [_wt.HWND, _ct.c_void_p, _wt.BOOL]),
            (_user32.ReleaseDC, [_wt.HWND, _wt.HDC]),
            (_gdi32.DeleteObject, [_ct.c_void_p]),
            (_gdi32.DeleteDC, [_ct.c_void_p]),
            (_gdi32.SetStretchBltMode, [_wt.HDC, _ct.c_int])):
        try:
            _fn.argtypes = _args
        except Exception:
            pass
    _user32.GetDC.restype = _wt.HDC
    _user32.GetDesktopWindow.restype = _wt.HWND
    _user32.PrintWindow.restype = _wt.BOOL
    _user32.PrintWindow.argtypes = [_wt.HWND, _wt.HDC, _wt.UINT]
    _user32.SetClassLongPtrW.restype = _ct.c_void_p
    _user32.SetClassLongPtrW.argtypes = [_wt.HWND, _ct.c_int, _ct.c_void_p]
    _gdi32.CreateSolidBrush.restype = _ct.c_void_p
    _gdi32.CreateSolidBrush.argtypes = [_wt.DWORD]
    _gdi32.SetStretchBltMode.argtypes = [_wt.HDC, _ct.c_int]
    _gdi32.StretchDIBits.argtypes = [_wt.HDC, _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int,
                                     _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int,
                                     _ct.c_void_p, _ct.c_void_p, _wt.UINT, _wt.DWORD]
    _gdi32.DeleteObject.argtypes = [_ct.c_void_p]
    try:
        _msimg32 = _ct.windll.msimg32
        _msimg32.AlphaBlend.restype = _wt.BOOL
        _msimg32.AlphaBlend.argtypes = [
            _wt.HDC, _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int,
            _wt.HDC, _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int, _wt.DWORD]
    except Exception:
        _msimg32 = None
    _gdi32.CreateFontW.restype = _ct.c_void_p
    _gdi32.CreateFontW.argtypes = [
        _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int,
        _wt.DWORD, _wt.DWORD, _wt.DWORD, _wt.DWORD, _wt.DWORD,
        _wt.DWORD, _wt.DWORD, _wt.DWORD, _wt.LPCWSTR]
    _gdi32.SetBkMode.argtypes = [_wt.HDC, _ct.c_int]
    _gdi32.SetTextColor.argtypes = [_wt.HDC, _wt.DWORD]
    _gdi32.GetTextExtentPoint32W.argtypes = [_wt.HDC, _wt.LPCWSTR, _ct.c_int, _ct.POINTER(_wt.SIZE)]
    _user32.DrawTextW.argtypes = [_wt.HDC, _wt.LPCWSTR, _ct.c_int, _ct.POINTER(_wt.RECT), _wt.UINT]
    _GDI_CLASS = "RatDeskRemoteView"

    # 光标形状 → 系统光标 ID
    _CUR_RC = {"arrow": 32512, "ibeam": 32513, "wait": 32514, "cross": 32515,
               "uparrow": 32516, "sizenwse": 32643, "sizenesw": 32642, "sizewe": 32644,
               "sizens": 32645, "sizeall": 32646, "no": 32648, "hand": 32649,
               "appstarting": 32650, "help": 32651}

    # 窗口类与窗口过程必须是"全局唯一且永久存活"的：
    # 每次 RemoteView 都用 _WNDPROC(self._proc) 新建回调时，注册的窗口类会一直指向
    # 第一次那个回调；第一个 RemoteView 被回收后该回调内存释放，第二次建窗口就会
    # 调进已释放的函数指针 → access violation / 非法指令（真实踩过，表现为"点几次闪退"）。
    _GDI_VIEWS = {}                  # hwnd -> RemoteView 实例
    _VIEW_PROC = None                # 常驻回调，模块级引用，永不释放
    _VIEW_CLASS_READY = [False]

    def _ensure_view_class():
        global _VIEW_PROC
        if _VIEW_CLASS_READY[0]:
            return
        if _VIEW_PROC is None:
            def _dispatch(hwnd, msg, wp, lp):
                v = _GDI_VIEWS.get(hwnd)
                if v is not None:
                    try:
                        return v.on_message(hwnd, msg, wp, lp)
                    except Exception:
                        return 0
                return _user32.DefWindowProcW(hwnd, msg, wp, lp)
            _VIEW_PROC = _WNDPROC(_dispatch)
        wc = _WNDCLASSEX()
        wc.cbSize = _ct.sizeof(_WNDCLASSEX)
        wc.style = 0x0008 | 0x0020          # CS_DBLCLKS | CS_OWNDC
        wc.lpfnWndProc = _VIEW_PROC
        wc.hCursor = _user32.LoadCursorW(None, _ct.c_void_p(32512))
        wc.lpszClassName = _GDI_CLASS
        _user32.RegisterClassExW(_ct.byref(wc))
        _VIEW_CLASS_READY[0] = True

    class RemoteView:
        """把远端画面画进一个 Win32 子窗口。由 Tk 的 frame 承载，随 Tk 窗口缩放。

        窗口过程里不走用户代码，只置位标志；键盘鼠标消息由宿主（DesktopFrame）从
        Tk 绑定里取 —— Tk 的按键名到 Windows 虚拟键的映射比在窗口过程里做更可靠，
        尤其 Tab/Alt/方向键这些会被系统吞掉的键。
        """

        def __init__(self, hwnd_parent):
            self.hwnd = None
            self.hdc = None
            self.buf = None                 # bytes/bytearray 标志（像素直接拷入 DIB，不再多留一份 16MB 副本）
            self.has_frame = False
            self.src_w = self.src_h = 0
            self.view_w = self.view_h = 1
            self.dest = (0, 0, 1, 1)        # 画面在客户区里的位置（保持比例居中）
            self.needs_paint = False
            self.host = None                # DesktopFrame，用于回调尺寸变化
            self.dib = (None, None, None, 0)   # 承载当前帧的 DIB：(内存DC, 位图, 像素地址, 字节数)
            self.bmi = None
            self._hud = None                # (lat_txt, sub_txt, bars, rgb)
            self._hud_bg = (None, None, 0, 0)  # (md, hdib, w, h) 预渲染半透明圆角胶囊
            self._hud_font = (None, 0)      # (hfont, height)
            _ensure_view_class()
            # WS_EX_TRANSPARENT(0x20)：子窗口只负责"显示"，把鼠标命中测试交给父窗口，
            # 这样 Tk 的 <Motion>/<Button> 绑定才能收到事件并转发到远端。
            # （之前 exstyle=0，子窗口自己吃掉所有鼠标消息 —— 表现为"能动画面但鼠标控制不了对方"）
            # WS_CLIPSIBLINGS(0x04000000)：别让同级的 Tk 控件在重绘时盖到画面上
            self.hwnd = _user32.CreateWindowExW(
                0x00000020, _GDI_CLASS, "",
                0x40000000 | 0x10000000 | 0x04000000,
                0, 0, 320, 200, _wt.HWND(hwnd_parent), None, _k32.GetModuleHandleW(None), None)
            if not self.hwnd:
                raise OSError("CreateWindowExW 失败 %d" % _ct.get_last_error())
            _GDI_VIEWS[self.hwnd] = self        # 路由表：窗口过程据此找到本实例
            self.hdc = _user32.GetDC(self.hwnd)
            # Tk 的父容器默认没有 WS_CLIPCHILDREN：它自己重绘时会把子窗口区域一起盖成
            # 背景色（黑色），表现为"画面偶发黑一下再恢复"，快速操作时尤其明显。
            try:
                st = _user32.GetWindowLongW(_wt.HWND(hwnd_parent), -16)
                if not (st & 0x02000000):
                    _user32.SetWindowLongW(_wt.HWND(hwnd_parent), -16,
                                           st | 0x02000000)
            except Exception:
                pass  # ignore
            self._sync_view_size()

        # ---- 尺寸与绘制 ----
        def _sync_view_size(self):
            """把后代真实客户区尺寸记进 view_w/view_h（物理像素）。

            Tk 是 DPI 不感知的，它给出的尺寸是"逻辑像素"；而窗口 DC 的绘制坐标
            经 DWM 虚拟化后也是逻辑像素 —— 两边一致时能画满。真正的问题在于
            GetWindowRect/GetClientRect 在不同 DPI 上下文里给的值不一致，所以
            统一在"每显示器 DPI 感知"的线程上下文里取物理客户区尺寸，绘制也
            在同一个上下文里做（见 paint），保证 dest 与表面严格对齐。
            """
            old = _dpi_aware_begin()
            try:
                r = _wt.RECT()
                _user32.GetClientRect(self.hwnd, _ct.byref(r))
                self.view_w = max(1, int(r.right - r.left))
                self.view_h = max(1, int(r.bottom - r.top))
            except Exception:
                pass
            finally:
                _dpi_aware_end(old)

        def resize(self, w, h):
            # w/h 是 Tk 的逻辑尺寸：SetWindowPos 用逻辑值（不感知进程会被正确虚拟化）
            _user32.SetWindowPos(self.hwnd, None, 0, 0, max(1, int(w)), max(1, int(h)),
                                 0x0004 | 0x0010)      # NOZORDER | NOACTIVATE
            self._sync_view_size()                # 记录物理尺寸（绘制坐标空间）
            self._recalc_dest()
            self.paint(clear=True)                # 尺寸变了：把黑边/残留清一次

        def _recalc_dest(self):
            if not self.src_w or not self.src_h:
                self.dest = (0, 0, self.view_w, self.view_h)
                return
            s = min(self.view_w / float(self.src_w), self.view_h / float(self.src_h))
            dw, dh = max(1, int(self.src_w * s)), max(1, int(self.src_h * s))
            self.dest = ((self.view_w - dw) // 2, (self.view_h - dh) // 2, dw, dh)

        def upload_frame(self, buf, w, h):
            """零中间副本把帧像素直接拷进 DIB（在 ds.lock 内调用，释放锁后再 paint）。"""
            new_size = (w, h) != (self.src_w, self.src_h) or self.dib[2] is None
            if new_size:
                self._make_dib(w, h)
            self.src_w, self.src_h = w, h
            n = min(len(buf), self.dib[3])
            if isinstance(buf, bytearray):
                src = (_ct.c_char * n).from_buffer(buf)
                _ct.memmove(self.dib[2], src, n)
            else:
                _ct.memmove(self.dib[2], buf, n)
            self.has_frame = True
            self._recalc_dest()
            return new_size

        def set_frame(self, buf, w, h):
            """换上新的一帧（整帧 BGRX）。"""
            new_size = self.upload_frame(buf, w, h)
            self.paint(clear=new_size)            # 换分辨率才清屏，常规出帧不清

        def set_hud(self, lat_txt, sub_txt, bars, rgb):
            """更新右上角实时延迟与网络质量 HUD（仅变化时重绘）。"""
            cur = (lat_txt, sub_txt, bars, rgb)
            if cur == self._hud:
                return
            self._hud = cur
            if self.hwnd:
                self.paint(clear=False)

        def _ensure_hud_bg(self, w, h):
            """预渲染一张极小的 32 位预乘 Alpha 圆角胶囊背景（仅尺寸变化时重建）。"""
            if self._hud_bg[0] and self._hud_bg[2] == w and self._hud_bg[3] == h:
                return self._hud_bg[0]
            if self._hud_bg[1]:
                try:
                    _gdi32.DeleteObject(self._hud_bg[1])
                    _gdi32.DeleteDC(self._hud_bg[0])
                except Exception:
                    pass
                self._hud_bg = (None, None, 0, 0)
            hdc = _user32.GetDC(None)
            md = _gdi32.CreateCompatibleDC(hdc)
            bmi = _BMIH()
            bmi.biSize = _ct.sizeof(_BMIH)
            bmi.biWidth, bmi.biHeight = w, -h
            bmi.biPlanes, bmi.biBitCount = 1, 32
            bits = _ct.c_void_p()
            hdib = _gdi32.CreateDIBSection(hdc, _ct.byref(bmi), 0, _ct.byref(bits), None, 0)
            _user32.ReleaseDC(None, hdc)
            if not hdib or not bits.value:
                if hdib:
                    _gdi32.DeleteObject(hdib)
                _gdi32.DeleteDC(md)
                return None
            _gdi32.SelectObject(md, hdib)
            rad = min(h // 2, max(6, h // 3))
            # 预乘 BGRA：深蓝黑半透明底 (#0F1420 @ 72%) + 1px 淡边框 (#475569 @ 78%)
            buf = bytearray(w * h * 4)
            ba, bb, bg, br = 184, 32 * 184 // 255, 20 * 184 // 255, 15 * 184 // 255
            ea, eb, eg, er = 200, 105 * 200 // 255, 85 * 200 // 255, 71 * 200 // 255
            r_out = rad - 0.5
            r_in = max(0.0, r_out - 1.0)
            r_out2, r_in2 = r_out * r_out, r_in * r_in
            for yy in range(h):
                dy = 0.0
                if yy < rad:
                    dy = rad - 0.5 - yy
                elif yy >= h - rad:
                    dy = yy - (h - rad - 0.5)
                row = yy * w * 4
                for xx in range(w):
                    dx = 0.0
                    if xx < rad:
                        dx = rad - 0.5 - xx
                    elif xx >= w - rad:
                        dx = xx - (w - rad - 0.5)
                    if dx > 0.0 and dy > 0.0:
                        d2 = dx * dx + dy * dy
                        if d2 > r_out2:
                            continue
                        border = d2 >= r_in2
                    else:
                        border = (xx == 0 or xx == w - 1 or yy == 0 or yy == h - 1)
                    o = row + xx * 4
                    if border:
                        buf[o], buf[o + 1], buf[o + 2], buf[o + 3] = eb, eg, er, ea
                    else:
                        buf[o], buf[o + 1], buf[o + 2], buf[o + 3] = bb, bg, br, ba
            src = (_ct.c_char * len(buf)).from_buffer(buf)
            _ct.memmove(bits.value, src, len(buf))
            self._hud_bg = (md, hdib, w, h)
            return md

        def _ensure_hud_font(self, fh):
            if self._hud_font[0] and self._hud_font[1] == fh:
                return self._hud_font[0]
            if self._hud_font[0]:
                try:
                    _gdi32.DeleteObject(self._hud_font[0])
                except Exception:
                    pass
            hf = _gdi32.CreateFontW(-fh, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI")
            self._hud_font = (hf, fh)
            return hf

        def _draw_hud(self, hdc):
            """在右上角绘制紧凑半透明延迟与网络质量胶囊（按窗口大小自适应，鼠标穿透）。"""
            hud = self._hud
            if not hud or self.view_w < 160 or self.view_h < 90:
                return
            lat_txt, sub_txt, bars, rgb = hud
            sc = max(0.75, min(1.25, min(self.view_w, self.view_h) / 960.0))
            fh = max(11, int(round(13 * sc)))
            ph = max(20, int(round(24 * sc)))
            px = max(7, int(round(9 * sc)))
            gap = max(5, int(round(6 * sc)))
            margin = max(8, int(round(10 * sc)))
            bw = max(2, int(round(2.5 * sc)))
            bgap = max(2, int(round(2 * sc)))
            bars_w = 4 * bw + 3 * bgap
            hf = self._ensure_hud_font(fh)
            old_f = _gdi32.SelectObject(hdc, hf) if hf else None
            try:
                sz1, sz2 = _wt.SIZE(), _wt.SIZE()
                _gdi32.GetTextExtentPoint32W(hdc, lat_txt, len(lat_txt), _ct.byref(sz1))
                if sub_txt:
                    _gdi32.GetTextExtentPoint32W(hdc, sub_txt, len(sub_txt), _ct.byref(sz2))
                pw = px + bars_w + gap + sz1.cx + sz2.cx + px
                x0 = max(4, self.view_w - pw - margin)
                # 只在"黑边"里画 HUD：画面已经铺到右上角时（超宽屏/宽高比更宽的被控端），
                # 画在画面上会压住远端窗口的最小化/关闭按钮。此时不画 —— 工具栏里已有同样的
                # 分辨率/帧率/带宽/延迟信息，不丢信息。
                dx, dy, dw, dh = self.dest
                top_band = dy
                bottom_band = self.view_h - (dy + dh)
                if bottom_band >= ph:
                    y0 = self.view_h - ph - min(margin, max(0, bottom_band - ph))
                elif top_band >= ph:
                    y0 = min(margin, max(0, top_band - ph))
                else:
                    return
                bg_md = self._ensure_hud_bg(pw, ph)
                if bg_md and _msimg32 is not None:
                    # AC_SRC_OVER(0) | (0<<8) | (255<<16) | (AC_SRC_ALPHA(1)<<24)
                    _msimg32.AlphaBlend(hdc, x0, y0, pw, ph, bg_md, 0, 0, pw, ph, 0x01FF0000)
                else:
                    hbr = _gdi32.CreateSolidBrush(0x0020140F)
                    rc = _wt.RECT(x0, y0, x0 + pw, y0 + ph)
                    _user32.FillRect(hdc, _ct.byref(rc), hbr)
                    _gdi32.DeleteObject(hbr)
                # 4 格递增信号柱
                c_on = (rgb[2] << 16) | (rgb[1] << 8) | rgb[0]
                c_off = 0x00695547
                br_on = _gdi32.CreateSolidBrush(c_on)
                br_off = _gdi32.CreateSolidBrush(c_off)
                max_bh = max(8, int(round(11 * sc)))
                by_bot = y0 + (ph + max_bh) // 2
                bx = x0 + px
                try:
                    for i in range(4):
                        bh = max(3, int(round(max_bh * (0.36 + 0.213 * i))))
                        rc = _wt.RECT(bx, by_bot - bh, bx + bw, by_bot)
                        _user32.FillRect(hdc, _ct.byref(rc), br_on if i < bars else br_off)
                        bx += bw + bgap
                finally:
                    _gdi32.DeleteObject(br_on)
                    _gdi32.DeleteObject(br_off)
                # 延迟数字（分级着色）+ 帧率（浅灰）
                _gdi32.SetBkMode(hdc, 1)
                tx = x0 + px + bars_w + gap
                _gdi32.SetTextColor(hdc, c_on)
                rc1 = _wt.RECT(tx, y0, tx + sz1.cx + 2, y0 + ph)
                _user32.DrawTextW(hdc, lat_txt, len(lat_txt), _ct.byref(rc1), 0x24)   # SINGLELINE | VCENTER
                if sub_txt:
                    _gdi32.SetTextColor(hdc, 0x00E1D5CB)
                    rc2 = _wt.RECT(tx + sz1.cx, y0, x0 + pw - px + 2, y0 + ph)
                    _user32.DrawTextW(hdc, sub_txt, len(sub_txt), _ct.byref(rc2), 0x24)
            finally:
                if old_f:
                    _gdi32.SelectObject(hdc, old_f)

        def _make_dib(self, w, h):
            """预分配一块 DIB 用来承载当前帧：避免每帧新建 8MB 缓冲。"""
            if self.dib[1]:
                try:
                    _gdi32.DeleteObject(self.dib[1])
                    _gdi32.DeleteDC(self.dib[0])
                except Exception:
                    pass
            hdc = _user32.GetDC(None)
            md = _gdi32.CreateCompatibleDC(hdc)
            bmi = _BMIH()
            bmi.biSize = _ct.sizeof(_BMIH)
            bmi.biWidth, bmi.biHeight = w, -h
            bmi.biPlanes, bmi.biBitCount = 1, 32
            bits = _ct.c_void_p()
            hdib = _gdi32.CreateDIBSection(hdc, _ct.byref(bmi), 0, _ct.byref(bits), None, 0)
            _user32.ReleaseDC(None, hdc)
            if not hdib:
                raise OSError("CreateDIBSection 失败")
            _gdi32.SelectObject(md, hdib)
            self.dib = (md, hdib, bits.value, w * h * 4)
            self.bmi = bmi

        def paint(self, clear=False):
            """把当前帧贴到窗口。

            两个关键点（都是实测踩出来的）：
            1) DC 每次现取，不缓存 —— 缓存的窗口 DC 在 DWM 重建表面后指向旧表面，
               后续所有绘制都"画进了空气"，窗口表现为整块黑；
            2) 绘制在线程级"每显示器 DPI 感知"上下文里做 —— 否则 GDI 坐标会被
               按逻辑像素虚拟化，dest 与实际表面错位（黑边/黑带）。
            顺序：先贴帧，再清画面之外的黑边，任何路径都不会有中间黑帧。
            """
            x, y, w, h = self.dest
            old_ctx = _dpi_aware_begin()
            hdc = None
            try:
                hdc = _user32.GetDC(self.hwnd)
                if not hdc:
                    return
                if self.has_frame and self.dib[2]:
                    _gdi32.SetStretchBltMode(hdc, 4)      # HALFTONE：缩小显示时平滑，不糊
                    r = _gdi32.StretchDIBits(hdc, x, y, w, h, 0, 0, self.src_w, self.src_h,
                                             _ct.c_void_p(self.dib[2]), _ct.byref(self.bmi), 0,
                                             0x00CC0020)
                    if _VIEW_DBG:
                        print("[VIEW] %.3f paint dest=(%d,%d,%d,%d) src=%dx%d dib=%d ret=%r"
                              % (_qpc_sec(), x, y, w, h, self.src_w, self.src_h,
                                 self.dib[3], r), file=sys.stderr, flush=True)
                elif _VIEW_DBG:
                    print("[VIEW] %.3f paint NO-BUF clear=%s" % (_qpc_sec(), clear),
                          file=sys.stderr, flush=True)
                if clear:
                    self._clear_outside(hdc)
                self._draw_hud(hdc)
            finally:
                if hdc:
                    _user32.ReleaseDC(self.hwnd, hdc)
                _dpi_aware_end(old_ctx)

        def _clear_outside(self, hdc):
            """只清画面没覆盖到的黑边（没有帧时清整个客户区）。"""
            r = _wt.RECT()
            _user32.GetClientRect(self.hwnd, _ct.byref(r))
            x, y, w, h = self.dest
            if not (self.has_frame and self.dib[2]):
                x = y = w = h = 0
            parts = ((0, 0, r.right, y),
                     (0, y + h, r.right, r.bottom - (y + h)),
                     (0, y, x, h),
                     (x + w, y, r.right - (x + w), h))
            hbr = _gdi32.CreateSolidBrush(0x000000)
            for (rx, ry, rw, rh) in parts:
                if rw > 0 and rh > 0:
                    rc = _wt.RECT(rx, ry, rx + rw, ry + rh)
                    _user32.FillRect(hdc, _ct.byref(rc), hbr)
            _gdi32.DeleteObject(hbr)


        def apply_remote_cursor(self, shape):
            """把本地指针显示成远端的形状（ToDesk/RDP 的做法：远端不画光标，本地画）。"""
            name = shape if shape in _CUR_RC else "arrow"
            if getattr(self, "_cur_name", None) == name:
                return
            h = _user32.LoadCursorW(None, _ct.c_void_p(_CUR_RC[name]))
            if not h:
                return
            self._cur_name = name
            self._cur_handle = h                      # 防止句柄被回收
            try:
                _user32.SetClassLongPtrW(self.hwnd, -12, h)   # GCLP_HCURSOR
            except Exception:
                pass

        def window_rect(self):
            """子窗口在屏幕坐标里的位置与大小（算鼠标坐标用，物理像素）。

            必须在 DPI 感知上下文里取：Tk 不感知，而绘制/坐标换算统一用物理
            像素，否则高 DPI 下鼠标映射会整体偏。
            """
            old = _dpi_aware_begin()
            try:
                r = _wt.RECT()
                _user32.GetWindowRect(self.hwnd, _ct.byref(r))
                return r.left, r.top, r.right - r.left, r.bottom - r.top
            finally:
                _dpi_aware_end(old)

        def on_message(self, hwnd, msg, wp, lp):
            if msg == 0x0084:                       # WM_NCHITTEST
                return -1                           # HTTRANSPARENT：鼠标穿透给 Tk 父窗口
            if _VIEW_DBG and msg in (0x000F, 0x0014, 0x0005, 0x007E, 0x0114):
                print("[VIEW] %.3f msg=%#x wp=%#x lp=%#x" % (_qpc_sec(), msg, wp, lp),
                      file=sys.stderr, flush=True)
            if msg == 0x000F:                       # WM_PAINT
                ps = _PAINTSTRUCT()
                hdc = _user32.BeginPaint(hwnd, _ct.byref(ps))
                try:
                    self.paint(clear=True)          # 系统要求重绘：先清再整帧贴
                finally:
                    _user32.EndPaint(hwnd, _ct.byref(ps))
                return 0
            if msg == 0x0014:                       # WM_ERASEBKGND
                return 1
            if msg == 0x0005:                       # WM_SIZE
                self.view_w, self.view_h = lp & 0xFFFF, (lp >> 16) & 0xFFFF
                if _VIEW_DBG:
                    print("[VIEW] %.3f WM_SIZE %dx%d" % (_qpc_sec(), self.view_w, self.view_h),
                          file=sys.stderr, flush=True)
                self._recalc_dest()
                if self.host:
                    self.host.on_view_resize(self.view_w, self.view_h)
                return 0
            if msg == 0x0020:                       # WM_SETCURSOR：让远端光标形状生效
                if self.host:
                    self.host.apply_cursor()
                return 1
            return _user32.DefWindowProcW(hwnd, msg, wp, lp)

        def close(self):
            if self._hud_bg[1]:
                try:
                    _gdi32.DeleteObject(self._hud_bg[1])
                    _gdi32.DeleteDC(self._hud_bg[0])
                except Exception:
                    pass
                self._hud_bg = (None, None, 0, 0)
            if self._hud_font[0]:
                try:
                    _gdi32.DeleteObject(self._hud_font[0])
                except Exception:
                    pass
                self._hud_font = (None, 0)
            if self.dib[1]:
                try:
                    _gdi32.DeleteObject(self.dib[1])
                    _gdi32.DeleteDC(self.dib[0])
                except Exception:
                    pass
                self.dib = (None, None, None, 0)
            if self.hwnd:
                _GDI_VIEWS.pop(self.hwnd, None)      # 先摘路由，再销毁窗口
                try:
                    _user32.ReleaseDC(self.hwnd, self.hdc)
                except Exception:
                    pass
                try:
                    _user32.DestroyWindow(self.hwnd)
                except Exception:
                    pass
                self.hwnd = None
                self.hdc = None


elif _X11_OK:
    # ---------------- 远程画面显示（Linux/X11 控制端） ----------------
    # Windows 版嵌 Win32 子窗口用 StretchDIBits；X11 的对应做法是 XRender：
    #   BGRX 缓冲 → XImage → Pixmap → Picture(bilinear 缩放) → 合成进 Tk 的 X 窗口。
    # winfo_id() 在 X11 上就是 X 窗口号，直接拿来当绘制目标；
    # 背景与键鼠事件仍由 Tk 管理（和 Windows 版一样从 Tk 绑定转发）。
    _x11v = _x11
    _x11v.XDefaultVisual.restype = _ct.c_void_p
    _x11v.XDefaultVisual.argtypes = [_ct.c_void_p, _ct.c_int]
    _x11v.XCreatePixmap.restype = _ct.c_ulong
    _x11v.XCreatePixmap.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_uint,
                                    _ct.c_uint, _ct.c_uint]
    _x11v.XFreePixmap.argtypes = [_ct.c_void_p, _ct.c_ulong]
    _x11v.XCreateGC.restype = _ct.c_void_p
    _x11v.XCreateGC.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_ulong, _ct.c_void_p]
    _x11v.XFreeGC.argtypes = [_ct.c_void_p, _ct.c_void_p]
    _x11v.XPutImage.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_void_p,
                                _ct.POINTER(_XImage), _ct.c_int, _ct.c_int,
                                _ct.c_int, _ct.c_int, _ct.c_uint, _ct.c_uint]
    _x11v.XCreateImage.restype = _ct.POINTER(_XImage)
    _x11v.XCreateImage.argtypes = [_ct.c_void_p, _ct.c_void_p, _ct.c_int, _ct.c_int,
                                   _ct.c_int, _ct.c_void_p, _ct.c_uint, _ct.c_uint,
                                   _ct.c_int, _ct.c_int]
    _x11v.XTranslateCoordinates.restype = _ct.c_bool
    _x11v.XTranslateCoordinates.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_ulong,
                                            _ct.c_int, _ct.c_int,
                                            _ct.POINTER(_ct.c_int), _ct.POINTER(_ct.c_int),
                                            _ct.POINTER(_ct.c_ulong)]
    _x11v.XCreateFontCursor.restype = _ct.c_ulong
    _x11v.XCreateFontCursor.argtypes = [_ct.c_void_p, _ct.c_uint]
    _x11v.XDefineCursor.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_ulong]

    class _XTransform(_ct.Structure):
        _fields_ = [("matrix", (_ct.c_int32 * 3) * 3)]      # XFixed 16.16

    try:
        _xr = _ct.CDLL("libXrender.so.1")
        _xr.XRenderFindStandardFormat.restype = _ct.c_void_p
        _xr.XRenderFindStandardFormat.argtypes = [_ct.c_void_p, _ct.c_int]
        _xr.XRenderFindVisualFormat.restype = _ct.c_void_p
        _xr.XRenderFindVisualFormat.argtypes = [_ct.c_void_p, _ct.c_void_p]
        _xr.XRenderCreatePicture.restype = _ct.c_ulong
        _xr.XRenderCreatePicture.argtypes = [_ct.c_void_p, _ct.c_ulong,
                                             _ct.c_void_p, _ct.c_ulong]
        _xr.XRenderFreePicture.argtypes = [_ct.c_void_p, _ct.c_ulong]
        _xr.XRenderSetPictureFilter.argtypes = [_ct.c_void_p, _ct.c_ulong, _ct.c_char_p,
                                                _ct.c_void_p, _ct.c_int]
        _xr.XRenderSetPictureTransform.argtypes = [_ct.c_void_p, _ct.c_ulong,
                                                   _ct.POINTER(_XTransform)]
        _xr.XRenderComposite.argtypes = [_ct.c_void_p, _ct.c_int, _ct.c_ulong,
                                         _ct.c_ulong, _ct.c_ulong, _ct.c_int, _ct.c_int,
                                         _ct.c_int, _ct.c_int, _ct.c_int, _ct.c_int,
                                         _ct.c_uint, _ct.c_uint]
        _PICT_STD_RGB24 = 1
    except OSError:
        _xr = None                                      # 老 X 环境：退回 1:1 贴图

    class RemoteView:
        """把远端像素画进宿主 Tk Frame 的 X 窗口（与 Win32 版同接口）。"""

        # 光标形状名 → X 光标字体序号（arrow=2, xterm=152, watch=150, …）
        _CUR_X11 = {"arrow": 2, "ibeam": 152, "wait": 150, "cross": 34,
                    "uparrow": 114, "size_nwse": 134, "size_nesw": 136,
                    "size_we": 108, "size_ns": 116, "size_all": 52,
                    "no": 88, "hand": 60, "appstarting": 150}

        def __init__(self, xid):
            self.win = int(xid)             # X11 上 winfo_id() 就是 X 窗口号
            self.dpy = _x11v.XOpenDisplay(None)
            if not self.dpy:
                raise OSError("无法打开 X 显示（DISPLAY=%s）" % os.environ.get("DISPLAY"))
            self.buf = None
            self.src_w = self.src_h = 0
            self.view_w = self.view_h = 1
            self.dest = (0, 0, 1, 1)
            self._img = None                # POINTER(_XImage)
            self._data = None               # 自管像素缓冲（XImage 的 data 指向它）
            self._pixmap = 0
            self._gc = None
            self._pic_src = self._pic_dst = 0
            self._cur_idx = None

        def _free_frame(self):
            if self._img:
                try:
                    self._img.contents.data = None   # data 是我们的缓冲，别让 Xlib 释放
                    _x11v.XDestroyImage(self._img)
                except Exception:
                    pass
                self._img = None
                self._data = None
            if self._pic_src and _xr is not None:
                try:
                    _xr.XRenderFreePicture(self.dpy, self._pic_src)
                except Exception:
                    pass
                self._pic_src = 0
            if self._pixmap:
                try:
                    _x11v.XFreePixmap(self.dpy, self._pixmap)
                except Exception:
                    pass
                self._pixmap = 0
            if self._gc:
                try:
                    _x11v.XFreeGC(self.dpy, self._gc)
                except Exception:
                    pass
                self._gc = None

        def _make_frame(self, w, h):
            self._free_frame()
            self._data = (_ct.c_char * (w * h * 4))()
            scr = _x11v.XDefaultScreen(self.dpy)
            vis = _x11v.XDefaultVisual(self.dpy, scr)
            self._img = _x11v.XCreateImage(self.dpy, vis, 24, 2, 0,
                                           _ct.addressof(self._data), w, h, 32, w * 4)
            if not self._img:
                raise OSError("XCreateImage 失败")
            self._pixmap = _x11v.XCreatePixmap(self.dpy, self.win, w, h, 24)
            self._gc = _x11v.XCreateGC(self.dpy, self._pixmap, 0, None)
            if _xr is not None:
                fmt = _xr.XRenderFindStandardFormat(self.dpy, _PICT_STD_RGB24)
                vfmt = _xr.XRenderFindVisualFormat(self.dpy, vis)
                if fmt:
                    self._pic_src = _xr.XRenderCreatePicture(self.dpy, self._pixmap, fmt, 0)
                if vfmt:
                    self._pic_dst = _xr.XRenderCreatePicture(self.dpy, self.win, vfmt, 0)

        def resize(self, w, h):
            self.view_w, self.view_h = max(1, int(w)), max(1, int(h))
            self._recalc_dest()
            self.paint()

        def _recalc_dest(self):
            if not self.src_w or not self.src_h:
                self.dest = (0, 0, self.view_w, self.view_h)
                return
            s = min(self.view_w / float(self.src_w), self.view_h / float(self.src_h))
            dw, dh = max(1, int(self.src_w * s)), max(1, int(self.src_h * s))
            self.dest = ((self.view_w - dw) // 2, (self.view_h - dh) // 2, dw, dh)

        def upload_frame(self, buf, w, h):
            new_size = (w, h) != (self.src_w, self.src_h) or self._img is None
            if new_size:
                self._make_frame(w, h)
                self.src_w, self.src_h = w, h
            self.buf = True
            n = min(len(buf), w * h * 4)
            if isinstance(buf, bytearray):
                src = (_ct.c_char * n).from_buffer(buf)
                _ct.memmove(self._img.contents.data, src, n)
            else:
                _ct.memmove(self._img.contents.data, buf, n)
            self._recalc_dest()
            return new_size

        def set_frame(self, buf, w, h):
            """换上新的一帧（整帧 BGRX）。"""
            self.upload_frame(buf, w, h)
            self.paint()

        def set_hud(self, lat_txt, sub_txt, bars, rgb):
            pass

        def paint(self):
            if not self._img or self.buf is None:
                return
            # 先把整帧贴进服务端 Pixmap，缩放交给 XRender（显卡/合成器完成）
            _x11v.XPutImage(self.dpy, self._pixmap, self._gc, self._img,
                            0, 0, 0, 0, self.src_w, self.src_h)
            x, y, w, h = self.dest
            if self._pic_src and self._pic_dst:
                t = _XTransform()
                t.matrix[0][0] = self.src_w * 65536 // max(1, w)
                t.matrix[1][1] = self.src_h * 65536 // max(1, h)
                t.matrix[2][2] = 65536
                _xr.XRenderSetPictureFilter(self.dpy, self._pic_src, b"bilinear", None, 0)
                _xr.XRenderSetPictureTransform(self.dpy, self._pic_src, _ct.byref(t))
                _xr.XRenderComposite(self.dpy, 1, self._pic_src, 0, self._pic_dst,
                                     0, 0, 0, 0, x, y, w, h)
            else:                                # 无 XRender：1:1 直接贴（可能裁剪）
                _x11v.XPutImage(self.dpy, self.win, self._gc, self._img,
                                0, 0, x, y, self.src_w, self.src_h)
            _x11v.XFlush(self.dpy)

        def apply_remote_cursor(self, shape):
            """本地指针显示成远端形状（X 光标字体）。"""
            idx = self._CUR_X11.get(shape, 2)
            if self._cur_idx == idx:
                return
            try:
                cur = _x11v.XCreateFontCursor(self.dpy, idx)
                if cur:
                    _x11v.XDefineCursor(self.dpy, self.win, cur)
                    self._cur_idx = idx
                    self._cur_handle = cur          # 防回收
            except Exception:
                pass

        def window_rect(self):
            """画面窗口在屏幕坐标里的位置与大小（算鼠标坐标用）。"""
            rx, ry = _ct.c_int(), _ct.c_int()
            child = _ct.c_ulong()
            if not _x11v.XTranslateCoordinates(
                    self.dpy, self.win, _x11v.XDefaultRootWindow(self.dpy),
                    0, 0, _ct.byref(rx), _ct.byref(ry), _ct.byref(child)):
                return 0, 0, self.view_w, self.view_h
            return rx.value, ry.value, self.view_w, self.view_h

        def close(self):
            self._free_frame()
            if self._pic_dst and _xr is not None:
                try:
                    _xr.XRenderFreePicture(self.dpy, self._pic_dst)
                except Exception:
                    pass
                self._pic_dst = 0
            if self.dpy:
                _x11v.XCloseDisplay(self.dpy)       # 宿主 Tk 窗口归 Tk 管，不动它
            self.dpy = None


else:
    class RemoteView:
        """无图形后端（无 X11 的 Linux 等）：远程画面窗口在控制端不可用。"""

        def __init__(self, *a, **k):
            raise OSError("远程画面显示需要 Windows 或 Linux/X11 图形环境")


def gui_main():
    # 单实例锁放在这里而不是 main()：`ratdesk gui` 子命令也必须走这道门，
    # 否则命令行启动的第二个 GUI 会和双击启动的实例抢被控端端口
    # （表现为"能连上但时灵时不灵"，v1.9 实测踩过）。
    _h, first = _acquire_single_instance()
    if not first:
        _msgbox("RatDesk 已在运行",
                ("已经有一个 RatDesk 窗口在运行。\n\n"
                 "同一时间只允许一个实例 —— 两个窗口各启动一次被控端会抢同一个端口，"
                 "表现为能连上但时灵时不灵。\n\n"
                 "请切换到已有窗口。"), 0x30)
        return 0
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog
    except Exception as e:
        raise ImportError("tkinter 不可用: %s" % e)

    # 字体族按平台选：Windows 的 Segoe UI / Linux 桌面基本都有的 DejaVu
    UI = "Segoe UI" if os.name == "nt" else "DejaVu Sans"
    MONO = "Consolas" if os.name == "nt" else "DejaVu Sans Mono"

    class App:
        def __init__(self):
            self.tk = tk
            self.ttk = ttk
            self.msg = messagebox_proxy
            self.filedlg = filedialog
            self.store = HostStore()
            self.cli = None
            self.cur = None
            self.dsess = None       # 远程桌面会话
            self.dwin = None        # 远程桌面窗口
            self.dvw = None         # 远程画面控件（Win32 子窗口）
            self.root = tk.Tk()
            self.desk_quality = tk.StringVar(master=self.root,
                                             value=_menu_cfg().get("desk_quality") or "auto")
            try:                                    # 窗口/任务栏图标：同一只小老鼠
                self._icon_img = tk.PhotoImage(
                    data=base64.b64encode(_mouse_png(64, 3)).decode("ascii"))
                self.root.iconphoto(True, self._icon_img)
            except Exception:
                pass
            self.root.title("RatDesk v%s — 内网/公网 高速传输 + 远程控制" % VERSION)
            # 上次保存的窗口尺寸可能比当前屏幕大（换显示器/改缩放）→ 夹回屏幕内，
            # 否则右侧动作列和底部被控端卡片会被切在屏幕外
            geo = _menu_cfg().get("gui_geo") or "940x620"
            try:
                mm = re.match(r"(\d+)x(\d+)", str(geo))
                sw_ = self.root.winfo_screenwidth()
                sh_ = self.root.winfo_screenheight()
                if mm:
                    gw_ = max(820, min(int(mm.group(1)), sw_ - 60))
                    gh_ = max(540, min(int(mm.group(2)), sh_ - 90))
                    geo = "%dx%d+40+30" % (gw_, gh_)
            except Exception:
                geo = "940x620"
            self.root.geometry(geo)
            self.root.minsize(820, 540)
            if os.environ.get("RATDESK_GEO_DEBUG"):
                def _geo_dbg():
                    print("GEO screen=%dx%d win=%dx%d geo=%s scale=%.2f"
                          % (self.root.winfo_screenwidth(),
                             self.root.winfo_screenheight(),
                             self.root.winfo_width(), self.root.winfo_height(),
                             self.root.geometry(),
                             self.root.winfo_fpixels("1i") / 96.0), flush=True)
                self.root.after(800, _geo_dbg)
            self._build()
            self._refresh_hosts()
            self._probe_hosts()
            self._log("提示：双击主机名或填连接卡直接连接；远程桌面为实时画面+键鼠控制。")

        # ---------- 界面（ToDesk 风格深色） ----------
        def _apply_theme(self):
            """深色主题：clam 打底 + 统一配色。"""
            self.COLORS = dict(BG="#141824", PANEL="#1a2130", CARD="#222a3e",
                               ACCENT="#2f6bff", ACCENT_D="#2452c7", TEXT="#e9edf5",
                               DIM="#8ea1c4", FIELD="#101627", LOGBG="#0d1220",
                               OK="#37d67a", WARN="#e8b34b", EDGE="#2c3650",
                               HOVER="#33405f", PRESS="#3a4a72", STATUSBG="#10151f")
            BG, PANEL, CARD, ACCENT, ACCENT_D, TEXT, DIM, FIELD, LOGBG, EDGE = (
                self.COLORS[k] for k in ("BG", "PANEL", "CARD", "ACCENT",
                                         "ACCENT_D", "TEXT", "DIM", "FIELD", "LOGBG",
                                         "EDGE"))
            st = ttk.Style(self.root)
            try:
                st.theme_use("clam")
            except Exception:
                pass
            st.configure(".", background=BG, foreground=TEXT, borderwidth=0,
                         font=(UI, 9))
            st.configure("TFrame", background=BG)
            st.configure("TLabel", background=BG, foreground=TEXT)
            st.configure("Side.TFrame", background=PANEL)
            st.configure("Card.TFrame", background=CARD)
            st.configure("Card.TLabel", background=CARD, foreground=TEXT)
            st.configure("CardDim.TLabel", background=CARD, foreground=DIM)
            st.configure("Side.TLabel", background=PANEL, foreground=DIM)
            st.configure("H1.TLabel", background=BG, foreground=TEXT,
                         font=(UI, 15, "bold"))
            st.configure("H2.TLabel", background=CARD, foreground=TEXT,
                         font=(UI, 12, "bold"))
            st.configure("TButton", background="#2b3550", foreground=TEXT,
                         padding=(12, 6), borderwidth=0, focusthickness=1,
                         focuscolor=CARD, font=(UI, 9))
            st.map("TButton",
                   background=[("pressed", self.COLORS["PRESS"]),
                               ("active", self.COLORS["HOVER"]),
                               ("disabled", CARD)],
                   foreground=[("disabled", "#5d6b8c")])
            st.configure("Accent.TButton", background=ACCENT, foreground="white",
                         padding=(20, 8), font=(UI, 10, "bold"))
            st.map("Accent.TButton",
                   background=[("pressed", ACCENT_D), ("active", ACCENT_D),
                               ("disabled", "#31537f")],
                   foreground=[("disabled", "#c7d2e8")])
            st.configure("Act.TButton", background="#26304a", foreground=TEXT,
                         padding=(10, 13), borderwidth=0, font=(UI, 10))
            st.map("Act.TButton",
                   background=[("pressed", self.COLORS["PRESS"]),
                               ("active", self.COLORS["HOVER"]),
                               ("disabled", "#1d2537")],
                   foreground=[("disabled", "#525f7d")])
            st.configure("Danger.TButton", background="#5a2b35", foreground="#f2c7cd",
                         padding=(12, 6), borderwidth=0, font=(UI, 9))
            st.map("Danger.TButton",
                   background=[("pressed", "#74313d"), ("active", "#6b2f3a")])
            st.configure("TEntry", fieldbackground=FIELD, foreground=TEXT,
                         insertcolor=TEXT, bordercolor=EDGE,
                         lightcolor=EDGE, darkcolor=EDGE, padding=5)
            st.map("TEntry", bordercolor=[("focus", ACCENT)],
                   lightcolor=[("focus", ACCENT)], darkcolor=[("focus", ACCENT)])
            st.configure("Treeview", background=PANEL, foreground=TEXT,
                         fieldbackground=PANEL, rowheight=30, borderwidth=0,
                         font=(UI, 10))
            st.configure("Treeview.Heading", background="#242f47", foreground=DIM,
                         relief="flat", borderwidth=0, font=(UI, 9))
            st.map("Treeview", background=[("selected", ACCENT)],
                   foreground=[("selected", "white")])
            st.configure("TRadiobutton", background=CARD, foreground=TEXT,
                         focuscolor=CARD, font=(UI, 9))
            st.map("TRadiobutton", background=[("active", CARD)])
            st.configure("Status.TLabel", background=self.COLORS["STATUSBG"],
                         foreground=DIM, font=(UI, 9))
            st.configure("Tool.TFrame", background=PANEL)
            st.configure("Tool.TLabel", background=PANEL, foreground=TEXT)
            st.configure("TCombobox", fieldbackground=FIELD, background="#2b3550",
                         foreground=TEXT, arrowcolor=DIM, bordercolor=EDGE,
                         lightcolor=EDGE, darkcolor=EDGE, padding=3)
            self.root.option_add("*TCombobox*Listbox.background", "#1d2537")
            self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
            self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
            self.root.option_add("*TCombobox*Listbox.selectForeground", "white")

        def _build(self):
            self._apply_theme()
            BG, PANEL, CARD, ACCENT, TEXT, DIM = (self.COLORS[k] for k in
                                                  ("BG", "PANEL", "CARD", "ACCENT", "TEXT", "DIM"))
            self.root.configure(bg=BG)
            main = tk.Frame(self.root, bg=BG)
            main.pack(fill="both", expand=True)

            # ---- 左侧栏：主机簿 ----
            side = tk.Frame(main, bg=PANEL, width=230)
            side.pack(side="left", fill="y")
            side.pack_propagate(False)
            brand = tk.Frame(side, bg=PANEL)
            brand.pack(pady=(12, 1))
            cv_logo = tk.Canvas(brand, width=_MASCOT_SIZE, height=_MASCOT_SIZE,
                               bg=PANEL, highlightthickness=0, bd=0)
            cv_logo.pack()
            self._mascot = _draw_mouse_canvas(cv_logo, _MASCOT_SIZE, PANEL)
            self._mascot_cv = cv_logo
            tk.Label(brand, text="RatDesk", bg=PANEL, fg=ACCENT,
                     font=(UI, 15, "bold")).pack()
            tk.Label(brand, text="内网 / 公网 远程控制", bg=PANEL, fg=DIM,
                     font=(UI, 8)).pack(pady=(0, 9))
            self.root.after(1200, self._blink)
            ttk.Button(side, text="＋ 新建主机", command=self._edit_host).pack(
                fill="x", padx=12, pady=(0, 6))
            srow = tk.Frame(side, bg=PANEL)
            srow.pack(fill="x", padx=12)
            ttk.Button(srow, text="编辑", command=lambda: self._edit_host(True)).pack(
                side="left", expand=True, fill="x")
            ttk.Button(srow, text="删除", command=self._del_host).pack(
                side="left", expand=True, fill="x", padx=(4, 0))
            self.tree = ttk.Treeview(side, columns=("addr",), show="tree", height=18)
            self.tree.tag_configure("on", foreground="#37d67a")     # 在线
            self.tree.tag_configure("off", foreground=self.COLORS["DIM"])   # 离线/未知
            self.tree.heading("#0", text="我的主机")
            self.tree.column("#0", width=215)
            self.tree.column("addr", width=0, stretch=False)
            self.tree.pack(fill="both", expand=True, padx=8, pady=(8, 10))
            self.tree.bind("<Double-1>", lambda e: self._connect_selected())
            self.tree.bind("<<TreeviewSelect>>", lambda e: self._on_tree_select())
            ttk.Button(side, text="创建桌面快捷方式",
                       command=self._make_shortcut).pack(fill="x", padx=12, pady=(0, 10))

            # ---- 右侧：连接卡 ----
            right = tk.Frame(main, bg=BG)
            right.pack(side="left", fill="both", expand=True)

            def card_title(parent, title, sub=None):
                """卡片标题行：左侧 3px 强调条 + 标题 + 淡色副标题。返回该行容器。"""
                row = tk.Frame(parent, bg=CARD)
                row.pack(fill="x", padx=16, pady=(14, 2))
                tk.Frame(row, bg=ACCENT, width=3).pack(
                    side="left", fill="y", padx=(0, 10), pady=2)
                col = tk.Frame(row, bg=CARD)
                col.pack(side="left")
                tk.Label(col, text=title, bg=CARD, fg=TEXT,
                         font=(UI, 12, "bold")).pack(anchor="w")
                if sub:
                    tk.Label(col, text=sub, bg=CARD, fg=DIM,
                             font=(UI, 8)).pack(anchor="w")
                return row

            card = tk.Frame(right, bg=CARD)
            card.pack(fill="x", padx=18, pady=(16, 8))
            card_title(card, "远程控制", "输入对方 IP 与密码，或从左侧主机簿双击连接")
            crow = tk.Frame(card, bg=CARD)
            crow.pack(fill="x", padx=16, pady=(0, 8))
            self.v_ip = tk.StringVar()
            self.v_pw = tk.StringVar()
            ttk.Entry(crow, textvariable=self.v_ip).pack(
                side="left", fill="x", expand=True, ipady=3)
            ttk.Entry(crow, textvariable=self.v_pw, show="•", width=16).pack(
                side="left", padx=(6, 0), ipady=3)
            ttk.Button(crow, text="连  接", style="Accent.TButton",
                       command=self._connect_card).pack(side="left", padx=(8, 0))
            mrow = tk.Frame(card, bg=CARD)
            mrow.pack(anchor="w", padx=16, pady=(0, 12))
            self.v_mode = tk.StringVar(value="direct")
            self.v_relay = tk.StringVar()
            ttk.Radiobutton(mrow, text="直连 IP", variable=self.v_mode, value="direct",
                            command=self._mode_ui).pack(side="left")
            ttk.Radiobutton(mrow, text="中继 ID（公网）", variable=self.v_mode, value="relay",
                            command=self._mode_ui).pack(side="left", padx=(8, 0))
            self.e_relay = ttk.Entry(mrow, textvariable=self.v_relay, width=24)
            self.e_relay.pack(side="left", padx=(8, 0))
            self._mode_ui()

            # ---- 动作区（连接后启用）----
            grid_hdr = tk.Frame(right, bg=BG)
            grid_hdr.pack(fill="x", padx=18, pady=(10, 0))
            tk.Label(grid_hdr, text="远程操作", bg=BG, fg=DIM,
                     font=(UI, 9, "bold")).pack(side="left")
            tk.Label(grid_hdr, text="连接后可用 · 不支持的会自动置灰",
                     bg=BG, fg="#5d6b8c", font=(UI, 8)).pack(side="right")
            grid = tk.Frame(right, bg=BG)
            grid.pack(fill="x", padx=18, pady=(6, 2))
            self.actions = {}
            acts = [("desktop", "⌖  远程桌面", self._act_desktop),
                    ("files", "▤  文件管理", self._act_files),
                    ("terminal", "⌨  命令行", self._act_terminal),
                    ("speed", "⚡  速度测试", self._act_speed),
                    ("clipget", "⤓  远端剪贴板→本机", self._act_clip_get),
                    ("clipset", "⤒  本机剪贴板→远端", self._act_clip_set),
                    ("screen", "⛶  保存截图", self._act_screen),
                    ("info", "ⓘ  系统信息", self._act_info),
                    ("wake", "⌁  唤醒 WoL", self._act_wake),
                    ("disconnect", "⏏  断开连接", self._disconnect)]
            for i, (key, text, fn) in enumerate(acts):
                style = "Danger.TButton" if key == "disconnect" else "Act.TButton"
                b = ttk.Button(grid, text=text, command=fn, state="disabled",
                               style=style)
                b.grid(row=i // 3, column=i % 3, sticky="nsew", padx=5, pady=5)
                self.actions[key] = b
            for c in range(3):
                grid.columnconfigure(c, weight=1)
            self.actions["disconnect"].grid_configure(columnspan=3)   # 断开横跨整行

            # ---- 日志 ----
            self.log = tk.Text(right, height=7, state="disabled", wrap="word",
                               bg=self.COLORS["LOGBG"], fg="#aebcd4",
                               insertbackground=TEXT, relief="flat",
                               font=(MONO, 9))
            self.log.pack(fill="both", expand=True, padx=18, pady=(6, 4))

            # ---- 本机被控端卡片（让别的电脑连进来）----
            card2 = tk.Frame(right, bg=CARD)
            card2.pack(fill="x", padx=18, pady=(0, 10))
            head = card_title(card2, "本机作为被控端", "让别人用本机 IP + 连接密码连入")
            self.v_srv_state = tk.StringVar(value="未启动")
            self.lbl_srv_state = tk.Label(head, textvariable=self.v_srv_state, bg=CARD,
                                          fg=DIM, font=(UI, 9, "bold"))
            self.lbl_srv_state.pack(side="right")
            info = tk.Frame(card2, bg=CARD)
            info.pack(fill="x", padx=14, pady=(0, 8))
            self.v_lan_ip = tk.StringVar(value="")
            self.v_srv_pw = tk.StringVar(value=_menu_cfg().get("serve_pw") or "")
            if not self.v_srv_pw.get():
                self.v_srv_pw.set(secrets.token_hex(4))     # 首次运行：给个能看见的随机密码
                cfg0 = _menu_cfg()
                cfg0["serve_pw"] = self.v_srv_pw.get()
                _save_menu_cfg(cfg0)
            self.v_srv_id = tk.StringVar(value=ident_from_fp(ensure_server_fp()))
            tk.Label(info, text="本机IP", bg=CARD, fg=DIM, font=(UI, 8)).grid(row=0, column=0, sticky="w")
            tk.Label(info, text="连接密码", bg=CARD, fg=DIM, font=(UI, 8)).grid(row=0, column=1, sticky="w", padx=(18, 0))
            tk.Label(info, text="本机ID(中继用)", bg=CARD, fg=DIM, font=(UI, 8)).grid(row=0, column=2, sticky="w", padx=(18, 0))
            e_ip = tk.Entry(info, textvariable=self.v_lan_ip, bg=self.COLORS["FIELD"],
                            fg=TEXT, relief="flat", insertbackground=TEXT, width=18,
                            font=(MONO, 10))
            e_ip.grid(row=1, column=0, sticky="w")
            # 明文显示：这个密码就是要念给/发给对方的人看的，藏起来等于没法用
            e_pw = tk.Entry(info, textvariable=self.v_srv_pw, bg=self.COLORS["FIELD"],
                            fg=TEXT, relief="flat", insertbackground=TEXT, width=16,
                            font=(MONO, 11))
            e_pw.grid(row=1, column=1, sticky="w", padx=(18, 0))
            self.e_srv_pw = e_pw
            e_pw.bind("<FocusOut>", lambda e: self._save_srv_pw())
            e_pw.bind("<Return>", lambda e: self._save_srv_pw())
            e_id = tk.Entry(info, textvariable=self.v_srv_id, bg=self.COLORS["FIELD"],
                            fg=ACCENT, relief="flat", insertbackground=TEXT, width=10,
                            font=(MONO, 11, "bold"), state="readonly",
                            readonlybackground=self.COLORS["FIELD"])
            e_id.grid(row=1, column=2, sticky="w", padx=(18, 0))
            srow2 = tk.Frame(card2, bg=CARD)
            srow2.pack(fill="x", padx=14, pady=(0, 10))
            self.b_srv_toggle = ttk.Button(srow2, text="启动被控端", style="Accent.TButton",
                                           command=self._toggle_server)
            self.b_srv_toggle.pack(side="left")
            ttk.Button(srow2, text="退出 RatDesk", command=self._quit_app).pack(side="right")
            ttk.Button(srow2, text="改密码", command=lambda: self._gen_pw(True)).pack(
                side="left", padx=6)
            ttk.Button(srow2, text="复制密码",
                       command=lambda: self._copy(self.v_srv_pw.get())).pack(side="left", padx=2)
            ttk.Button(srow2, text="复制IP", command=lambda: self._copy(self.v_lan_ip.get())).pack(
                side="left", padx=2)
            ttk.Button(srow2, text="防火墙放行", command=self._fix_firewall).pack(
                side="left", padx=2)
            if _is_remote_session():
                ttk.Button(srow2, text="切到本机屏幕(断RDP)",
                           command=self._to_console).pack(side="left", padx=2)
            self._refresh_server_card()
            self.root.after(2000, self._srv_tick)

            # ---- 底部状态栏：连接状态（左）+ 对端平台徽标 + 版本（右） ----
            self.v_status = tk.StringVar(value="未连接")
            self.v_peer_plat = tk.StringVar(value="")
            sbar = tk.Frame(self.root, bg=self.COLORS["STATUSBG"])
            sbar.pack(fill="x", side="bottom")
            ttk.Label(sbar, textvariable=self.v_status, style="Status.TLabel",
                      anchor="w", padding=(10, 4)).pack(side="left", fill="x",
                                                        expand=True)
            tk.Label(sbar, textvariable=self.v_peer_plat,
                     bg=self.COLORS["STATUSBG"], fg=DIM,
                     font=(UI, 8)).pack(side="right", padx=(0, 14))
            tk.Label(sbar, text="RatDesk v%s" % VERSION,
                     bg=self.COLORS["STATUSBG"], fg="#5d6b8c",
                     font=(UI, 8)).pack(side="right", padx=(0, 4))

        # ---------- 本机被控端卡片 ----------
        def _gen_pw(self, save=False):
            pw = secrets.token_hex(4)
            self.v_srv_pw.set(pw)
            if save:
                cfg = _menu_cfg()
                cfg["serve_pw"] = pw
                _save_menu_cfg(cfg)
                self._log("已生成新连接密码并存到本机配置")

        def _copy(self, text):
            if not text:
                return
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self._log("已复制: %s" % text)

        def _save_srv_pw(self):
            """把密码框里的内容写进本机配置（手动改成自己的密码也能记住）。"""
            pw = self.v_srv_pw.get().strip()
            cfg = _menu_cfg()
            if pw == (cfg.get("serve_pw") or ""):
                return
            cfg["serve_pw"] = pw
            _save_menu_cfg(cfg)
            self._log("连接密码已保存到本机配置（%s）" % ("已设置" if pw else "空"))

        def _srv_tick(self):
            """每 2 秒刷新被控端卡片状态，避免"进程已退出但界面显示运行中"。"""
            if not self.root.winfo_exists():
                return
            self._refresh_server_card()
            self.root.after(2000, self._srv_tick)

        def _refresh_server_card(self):
            try:
                ips = [ip for ip in lan_ips() if not ip.startswith("127.")]
            except Exception:
                ips = []
            self.v_lan_ip.set((ips[0] if ips else "127.0.0.1"))
            running = getattr(self, "_srv_thread", None) is not None and self._srv_thread.is_alive()
            self.v_srv_state.set("运行中 · 等待连接" if running else "未启动")
            self.lbl_srv_state.configure(fg=("#37d67a" if running else self.COLORS["DIM"]))
            self.b_srv_toggle.configure(text="停止被控端" if running else "启动被控端")

        def _toggle_server(self):
            th = getattr(self, "_srv_thread", None)
            if th is not None and th.is_alive():
                ev = getattr(self, "_srv_stop", None)
                if ev is not None:
                    ev.set()                     # serve() 的 accept 循环 0.5s 内看到并退出
                self._srv_stop_requested = True
                self._log("已请求停止被控端…（只停止 RatDesk 自身的监听和远程会话，"
                          "不会关闭本机其他程序）")
                self.root.after(600, self._refresh_server_card)
                return
            # 端口已被别的实例占用时，别再起一个（两个监听会互相抢连接）
            try:
                _probe = socket.create_connection(("127.0.0.1", DEFAULT_PORT), timeout=1)
                _probe.close()
                busy = True
            except OSError:
                busy = False
            if busy:
                self._log("端口 %d 已被占用：可能另一个 RatDesk 窗口已经启动了被控端"
                          % DEFAULT_PORT)
                self.msg.showwarning(
                    "RatDesk",
                    ("端口 %d 已被占用。\n\n"
                     "可能另一个 RatDesk 窗口已经启动了被控端 —— 请关掉多余的窗口，只留一个。\n\n"
                     "（同时监听同一端口的两个实例会互相抢连接，"
                     "表现为能连上但时灵时不灵。）") % DEFAULT_PORT)
                return
            self._save_srv_pw()                  # 启动前先记住当前密码
            self._srv_stop_requested = False
            pw = self.v_srv_pw.get().strip()
            if not pw:
                self._gen_pw(save=True)
                pw = self.v_srv_pw.get()
                self._log("未设置密码，已自动生成：%s" % pw)
            port = DEFAULT_PORT
            listen = os.environ.get("RATDESK_SERVE_LISTEN", "0.0.0.0")
            self._srv_stop = threading.Event()
            self._srv_thread = threading.Thread(
                target=self._serve_thread, args=(listen, port, pw, self._srv_stop), daemon=True)
            self._srv_thread.start()
            self._refresh_server_card()
            self._log("被控端已启动，端口 %d；对方在连接卡填 %s 与本密码「%s」即可连入"
                      % (port, self.v_lan_ip.get(), pw))

        def _serve_thread(self, listen, port, pw, stop_event):
            try:
                # 同时落盘到文件，出问题时可以直接把日志发出来排查
                os.makedirs(DATA_DIR, exist_ok=True)
                serve(listen, port, pw, None, stop_event=stop_event,
                      log_file=os.path.join(DATA_DIR, "server.log"))
            except SystemExit:
                self.root.after(0, lambda: self._log("被控端启动失败（端口 %d 可能被占用）" % port))
            except Exception as e:
                self.root.after(0, lambda: self._log("被控端异常退出: %s" % e))
            finally:
                try:
                    self.root.after(0, self._refresh_server_card)
                    if getattr(self, "_srv_stop_requested", False):
                        self.root.after(0, lambda: self._log(
                            "被控端已停止，端口已释放；现在关闭窗口即可完全退出。"))
                except Exception:
                    pass                          # 窗口已销毁（正常退出路径）

        def _fix_firewall(self):
            """不动系统：只给出放行指引，由用户自己在管理员终端执行。

            曾考虑做成一键提权添加，但改防火墙这种系统级操作不该由 GUI 按钮静默触发，
            而且放开哪个端口应该由用户知情决定。
            """
            cmd = ('netsh advfirewall firewall add rule name="RatDesk" dir=in action=allow '
                   'protocol=TCP localport=%d' % DEFAULT_PORT)
            self._log("防火墙放行需手动执行（管理员 PowerShell/cmd）：")
            self._log("  " + cmd)
            self._log("已复制到剪贴板。注意：这一步只在你要让别人主动连入本机时才需要；"
                      "仅连接别人的机器不需要放行。")
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(cmd)
            except Exception:
                pass

        def _make_shortcut(self):
            """在桌面（和开始菜单）创建带小老鼠图标的快捷方式。"""
            try:
                paths = create_shortcuts(desktop=True, start_menu=True)
            except Exception as e:
                self._log("创建快捷方式失败: %s" % e)
                self.msg.showerror("RatDesk",
                                  "创建快捷方式失败：" + "\n" + str(e))
                return
            if not paths:
                self._log("没有创建任何快捷方式（桌面/开始菜单路径不可用）")
                return
            for p in paths:
                self._log("已创建快捷方式: %s" % p)
            self.msg.showinfo("RatDesk",
                              "已创建快捷方式：" + "\n\n"
                              + "\n\n".join(paths)
                              + "\n\n"
                              + "桌面上的图标就是这只小老鼠。")

        def _blink(self):
            """小老鼠眨眼：眼睛压扁，高光暂隐，130ms 后恢复。"""
            try:
                cv, m = self._mascot_cv, self._mascot
                for it in m["eyes"]:
                    x0, y0, x1, y1 = cv.coords(it)
                    mid = (y0 + y1) / 2.0
                    cv.coords(it, x0, mid - 0.8, x1, mid + 0.8)
                for it in m["glints"]:
                    cv.itemconfigure(it, state="hidden")
                self.root.after(130, self._unblink)
            except Exception:
                pass

        def _unblink(self):
            try:
                cv, m = self._mascot_cv, self._mascot
                for i, it in enumerate(m["eyes"]):
                    cx, cy, rx, ry = _M_EYES[i]
                    cv.coords(it, (cx - rx) * _MASCOT_SIZE, (cy - ry) * _MASCOT_SIZE,
                              (cx + rx) * _MASCOT_SIZE, (cy + ry) * _MASCOT_SIZE)
                for it in m["glints"]:
                    cv.itemconfigure(it, state="normal")
            except Exception:
                pass
            # 3.5~7.5 秒后再眨一次
            self.root.after(3500 + secrets.randbelow(4000), self._blink)

        def _to_console(self):
            """把本会话切到物理控制台：RDP 断开但不锁屏，画面随时可截。"""
            text = ("本机当前是用【远程桌面(RDP)】登录的会话。\n\n"
                    "RDP 会话只有被显示时才能截屏——想在 RatDesk 里看本机画面，"
                    "就必须一直把 RDP 窗口摆在旁边，非常别扭。\n\n"
                    "点「是」把当前会话切回本机的物理显示器"
                    "（tscon /dest:console，需要管理员确认）：\n"
                    "  · RDP 连接会断开（预期行为，不是故障）\n"
                    "  · 会话不会锁屏，本机显示器会亮着显示这个桌面\n"
                    "  · 之后在 RatDesk 里随时能看本机画面，不再需要 RDP\n\n"
                    "想换回 RDP：重新连一次远程桌面即可（会话会被移回 RDP）。")
            if not self.msg.askyesno("切换到本机屏幕", text):
                return
            try:
                cmd = switch_session_to_console()
                self._log("已请求切换到本机屏幕：%s（UAC 确认后生效）" % cmd)
                self._log("RDP 即将断开（预期）；本机显示器将显示本会话，RatDesk 画面随后恢复")
            except Exception as e:
                self._log("切换失败：%s" % e)
                self.msg.showerror("RatDesk", "切换失败：\n%s" % e)
        def _mode_ui(self):
            if self.v_mode.get() == "relay":
                self.e_relay.configure(width=24)
                self.e_relay.configure(state="normal")
            else:
                self.v_relay.set("")
                self.e_relay.configure(state="disabled")

        def _on_tree_select(self):
            it = self._selected_host(quiet=True)
            if not it:
                return
            if it.get("mode", "direct") == "relay":
                self.v_mode.set("relay")
                self.v_relay.set(it.get("relay", ""))
                self.v_ip.set(it.get("ident", ""))
            else:
                self.v_mode.set("direct")
                self.v_ip.set(it.get("host", ""))
            pw = _dpapi_decrypt(it.get("password", ""))
            self.v_pw.set(pw if pw else "")

        def _refresh_hosts(self, states=None):
            """刷新主机簿。states: {name: True在线/False离线}，None=未知(灰)。"""
            self.tree.delete(*self.tree.get_children())
            for it in self.store.items:
                mode = "直连" if it.get("mode", "direct") == "direct" else "中继"
                if it.get("mode", "direct") == "direct":
                    addr = "%s:%s" % (it.get("host"), it.get("port"))
                else:
                    addr = "%s @ %s" % (it.get("ident"), it.get("relay"))
                on = (states or {}).get(it["name"])
                dot = "● "                       # ●
                if on is True:
                    text, tags = dot + it["name"] + " (%s)" % mode, ("on",)
                else:
                    text, tags = dot + it["name"] + " (%s)" % mode, ("off",)
                self.tree.insert("", "end", iid=it["name"], text=text, tags=tags,
                                 values=(addr,))

        def _probe_hosts(self):
            """后台轮询主机簿在线状态（直连=TCP 握手；中继=ping 角色），结果回主线程着色。"""
            def work():
                while True:
                    items = list(self.store.items)
                    if not self.root.winfo_exists():
                        return
                    states = {}
                    for it in items:
                        if not self.root.winfo_exists():
                            return
                        states[it["name"]] = host_probe(it)
                    if self.root.winfo_exists():
                        self.root.after(0, lambda: self._refresh_hosts(states))
                    time.sleep(15)          # 轮询间隔：探测只是 TCP 握手，开销可忽略
            threading.Thread(target=work, daemon=True).start()

        def _selected_host(self, quiet=False):
            sel = self.tree.selection()
            if not sel:
                if not quiet:
                    self.msg.showinfo("RatDesk", "请先选择一台主机")
                return None
            name = sel[0]
            for it in self.store.items:
                if it["name"] == name:
                    return it
            return None

        def _edit_host(self, edit_mode=False):
            if edit_mode:
                it = self._selected_host()
                if not it:
                    return
            else:
                it = {"name": "", "mode": "direct", "host": "", "port": DEFAULT_PORT,
                      "relay": "", "ident": "", "password": ""}
            win = self.tk.Toplevel(self.root)
            win.title("编辑主机" if edit_mode else "新建主机")
            win.geometry("400x320")
            win.transient(self.root)
            v_name = self.tk.StringVar(value=it.get("name", ""))
            v_mode = self.tk.StringVar(value="direct" if it.get("mode", "direct") == "direct" else "relay")
            v_host = self.tk.StringVar(value=it.get("host", ""))
            v_port = self.tk.StringVar(value=str(it.get("port") or DEFAULT_PORT))
            v_relay = self.tk.StringVar(value=it.get("relay", ""))
            v_ident = self.tk.StringVar(value=it.get("ident", ""))
            v_pw = self.tk.StringVar(value=it.get("password", ""))
            r = 0
            for label, var, show in (("名称", v_name, None),
                                     ("IP(直连)", v_host, None),
                                     ("端口", v_port, None),
                                     ("中继服务器", v_relay, None),
                                     ("目标机ID", v_ident, None),
                                     ("密码", v_pw, "•")):
                ttk.Label(win, text=label + ":").grid(row=r, column=0, sticky="e", padx=6, pady=2)
                ttk.Entry(win, textvariable=var, show=show, width=30).grid(row=r, column=1, sticky="w")
                r += 1
            ttk.Label(win, text="连接模式:").grid(row=r, column=0, sticky="e", padx=6, pady=2)
            fr = ttk.Frame(win)
            fr.grid(row=r, column=1, sticky="w")
            ttk.Radiobutton(fr, text="直连IP", variable=v_mode, value="direct").pack(side="left")
            ttk.Radiobutton(fr, text="中继ID(公网)", variable=v_mode, value="relay").pack(side="left")
            r += 1
            ttk.Label(win, text="中继模式需先部署中继服务器 host:port[:中继密码]（见 README 公网章节）",
                      foreground="#777").grid(row=r, column=0, columnspan=2, sticky="w", padx=6)

            def save():
                rec = {"name": v_name.get().strip(),
                       "mode": v_mode.get(),
                       "host": v_host.get().strip(),
                       "port": int(v_port.get()) if str(v_port.get()).strip().isdigit() else DEFAULT_PORT,
                       "relay": v_relay.get().strip(),
                       "ident": v_ident.get().strip().upper(),
                       "password": _dpapi_encrypt(v_pw.get())}
                if not rec["name"]:
                    self.msg.showwarning("RatDesk", "名称不能为空")
                    return
                if rec["mode"] == "direct" and not rec["host"]:
                    self.msg.showwarning("RatDesk", "直连模式需要 IP")
                    return
                if rec["mode"] == "relay" and (not rec["relay"] or not rec["ident"]):
                    self.msg.showwarning("RatDesk", "中继模式需要中继服务器和目标机ID")
                    return
                self.store.upsert(rec)
                self._refresh_hosts()
                win.destroy()

            ttk.Button(win, text="保存", command=save).grid(row=r + 1, column=0, columnspan=2, pady=10)

        def _del_host(self):
            it = self._selected_host()
            if it and self.msg.askyesno("RatDesk", "删除主机「%s」?" % it["name"]):
                self.store.remove(it["name"])
                self._refresh_hosts()

        # ---------- 连接 ----------
        def _transport_of(self, it):
            if it.get("mode", "direct") == "relay":
                return RelayTransport(it["relay"], it["ident"])
            return DirectTransport(it["host"], int(it.get("port") or DEFAULT_PORT))

        def _connect_card(self):
            """连接卡：按卡面输入连接；成功后把主机记入主机簿。"""
            if self.cli:
                self.msg.showinfo("RatDesk", "已有连接，请先断开")
                return
            if self.v_mode.get() == "relay":
                relay, ident = self.v_relay.get().strip(), self.v_ip.get().strip().upper()
                if not relay or not ident:
                    self.msg.showwarning("RatDesk", "中继模式需要：中继服务器 + 目标机ID")
                    return
                it = {"name": ident, "mode": "relay", "host": "", "port": DEFAULT_PORT,
                      "relay": relay, "ident": ident, "password": ""}
            else:
                host = self.v_ip.get().strip()
                if not host:
                    self.msg.showwarning("RatDesk", "请输入对方 IP")
                    return
                port = DEFAULT_PORT
                if ":" in host and host.rsplit(":", 1)[1].isdigit():
                    host, p = host.rsplit(":", 1)
                    port = int(p)
                it = {"name": host, "mode": "direct", "host": host, "port": port,
                      "relay": "", "ident": "", "password": ""}
            label = self._transport_of(it).label
            known_fp = None
            try:
                with open(KNOWN_HOSTS, encoding="utf-8") as f:
                    known_fp = json.load(f).get(label)
            except Exception:
                pass
            if not known_fp and not self.msg.askyesno(
                    "RatDesk", "首次连接 %s。\n将记录对方证书指纹（TOFU），之后指纹变化会拦截。\n继续吗？" % label):
                return
            pw = self.v_pw.get()
            if pw and self.msg.askyesno("RatDesk", "把该主机和密码保存到主机簿（DPAPI 加密）？"):
                it["password"] = _dpapi_encrypt(pw)
                self.store.upsert(it)
                self._refresh_hosts()
            self._do_connect(it, pw)

        def _connect_selected(self):
            it = self._selected_host()
            if not it:
                return
            if self.cli:
                self.msg.showinfo("RatDesk", "已有连接，请先断开")
                return
            self._on_tree_select()   # 填充连接卡
            label = self._transport_of(it).label
            known_fp = None
            try:
                with open(KNOWN_HOSTS, encoding="utf-8") as f:
                    known_fp = json.load(f).get(label)
            except Exception:
                pass
            if not known_fp and not self.msg.askyesno(
                    "RatDesk", "首次连接 %s。\n将记录对方证书指纹（TOFU），之后指纹变化会拦截。\n继续吗？" % label):
                return
            pw = _dpapi_decrypt(it.get("password", ""))
            if not pw:
                def ask():
                    from tkinter import simpledialog
                    p = simpledialog.askstring("RatDesk", "输入 %s 的密码:" % it["name"],
                                               parent=self.root, show="•")
                    if p:
                        if self.msg.askyesno("RatDesk", "记住密码（DPAPI 加密，仅本机本用户可解）？"):
                            it["password"] = _dpapi_encrypt(p)
                            self.store.upsert(it)
                        self._do_connect(it, p)
                self.root.after(50, ask)
            else:
                self._do_connect(it, pw)

        def _do_connect(self, it, pw):
            self._set_status("正在连接 %s …" % it["name"])
            self._log("连接 %s …" % it["name"])

            def work():
                try:
                    cli = Cli(self._transport_of(it), pw, True)
                    self.root.after(0, lambda: self._on_connected(it, cli))
                except Exception as e:
                    self.root.after(0, lambda: self._on_fail(e))
            threading.Thread(target=work, daemon=True).start()

        # 按钮能力映射：动作 → 需要的对端 caps 字段（None = 连上即可用）
        _ACT_CAP = {"desktop": "desktop", "files": None, "terminal": None,
                    "speed": None, "clipget": "clip", "clipset": "clip",
                    "screen": "screen", "info": None, "wake": None,
                    "disconnect": None}
        _PLAT_NAME = {"win": "Windows", "x11": "Linux·X11", "cli": "Linux·命令行"}

        def _refresh_actions(self):
            """按连接状态与对端能力刷新动作按钮。"""
            connected = self.cli is not None
            caps = getattr(self, "remote_caps", None) or {}
            for key, b in self.actions.items():
                cap = self._ACT_CAP.get(key)
                ok = connected and (cap is None or not caps or bool(caps.get(cap, True)))
                b["state"] = "normal" if ok else "disabled"

        def _on_connected(self, it, cli):
            self.cli = cli
            self.cur = it
            self.remote_caps = {}
            try:                        # 顺手取一次 info：能力 + 平台徽标（LAN 上 ~几ms）
                r = cli.call("info")
                if isinstance(r, dict):
                    self.remote_caps = r.get("caps") or {}
            except Exception:
                pass
            self._log("已连接 %s@%s [%s]" % (cli.user, cli.host, cli.label))
            plat = self.remote_caps.get("platform")
            if plat:
                self.v_peer_plat.set("对端 %s" % self._PLAT_NAME.get(plat, plat))
                miss = [n for k, n in (("desktop", "远程桌面"), ("screen", "截图"),
                                       ("clip", "剪贴板"), ("msg", "消息"))
                        if self.remote_caps.get(k) is False]
                if miss:
                    self._log("对端能力受限（%s）：%s 不可用"
                              % (self._PLAT_NAME.get(plat, plat), "、".join(miss)))
            self._set_status("已连接 %s@%s [%s]  指纹 %s"
                             % (cli.user, cli.host, cli.label,
                                fp_display(cli.fp)[:12] + "…"))
            self._refresh_actions()

        def _on_fail(self, e):
            self._set_status("未连接")
            self._log("连接失败: %s" % e)
            self.msg.showerror("RatDesk", "连接失败:\n%s" % e)

        def _disconnect(self):
            self._close_desktop()
            if self.cli:
                try:
                    self.cli.close()
                except Exception:
                    pass
                self.cli = None
            self.cur = None
            self.remote_caps = {}
            self.v_peer_plat.set("")
            self._set_status("未连接")
            self._refresh_actions()
            self._log("已断开")

        # ---------- 动作 ----------
        def _need_cli(self):
            if not self.cli:
                self.msg.showinfo("RatDesk", "请先连接主机")
                return False
            return True

        def _run_bg(self, fn, done=None):
            def work():
                try:
                    r = fn()
                    if done:
                        self.root.after(0, lambda: done(r))
                except Exception as e:
                    self.root.after(0, lambda: self._log("出错: %s" % e))
            threading.Thread(target=work, daemon=True).start()

        def _act_terminal(self):
            if not self._need_cli():
                return
            try:
                _console_command(self._transport_of(self.cur),
                                 _dpapi_decrypt(self.cur.get("password", "")))
                self._log("已在新的控制台窗口打开终端")
            except Exception as e:
                self._log("打开终端失败: %s" % e)

        def _act_files(self):
            if not self._need_cli():
                return
            win = self.tk.Toplevel(self.root)
            win.title("远程文件管理 — %s" % self.cli.label)
            win.geometry("780x500")
            state = {"cwd": self.cli.cwd_srv or "/"}
            top = ttk.Frame(win)
            top.pack(fill="x", padx=6, pady=4)
            v_path = self.tk.StringVar(value=state["cwd"])
            ttk.Label(top, text="路径:").pack(side="left")
            ttk.Entry(top, textvariable=v_path).pack(side="left", fill="x", expand=True, padx=4)

            tree = ttk.Treeview(win, columns=("size", "mtime"),
                                show="tree headings", selectmode="extended")
            tree.heading("#0", text="名称")
            tree.heading("size", text="大小")
            tree.heading("mtime", text="修改时间")
            tree.column("#0", width=330)
            tree.column("size", width=90, anchor="e")
            tree.column("mtime", width=120)
            tree.pack(fill="both", expand=True, padx=6)
            st = ttk.Label(win, text="", anchor="w")
            st.pack(fill="x")

            def rj(base, name):
                """远程路径拼接（/ 分隔）"""
                if name == "..":
                    p = base.rstrip("/").rsplit("/", 1)[0]
                    return p or "/"
                return (base.rstrip("/") + "/" + name) if base != "/" else "/" + name

            def refresh(path=None):
                path = path if path is not None else state["cwd"]

                def work():
                    return self.cli.call("ls", path=path)

                def done(resp):
                    state["cwd"] = self.cli.cwd_srv or path
                    v_path.set(state["cwd"])
                    tree.delete(*tree.get_children())
                    for e in resp["entries"]:
                        m = time.strftime("%Y-%m-%d %H:%M", time.localtime(e["m"]))
                        tree.insert("", "end",
                                    text=("/" + e["n"]) if e["d"] else e["n"],
                                    values=("<DIR>" if e["d"] else human_size(e["s"]), m))
                    st.config(text="%d 项   %s" % (len(resp["entries"]), state["cwd"]))

                self._run_bg(work, done)

            def on_open(e):
                for iid in tree.selection():
                    t = tree.item(iid, "text")
                    if t.startswith("/"):   # 目录
                        refresh(rj(state["cwd"], t[1:]))
                    break

            tree.bind("<Double-1>", on_open)
            ttk.Button(top, text="上级", command=lambda: refresh(rj(state["cwd"], ".."))).pack(side="left", padx=2)
            ttk.Button(top, text="刷新", command=lambda: refresh()).pack(side="left", padx=2)
            ttk.Button(top, text="转到", command=lambda: refresh(v_path.get().strip())).pack(side="left", padx=2)

            btns = ttk.Frame(win)
            btns.pack(fill="x", padx=6, pady=4)
            self.fwin = win

            def selected():
                out = []
                for iid in tree.selection():
                    t = tree.item(iid, "text")
                    out.append((t[1:], True) if t.startswith("/") else (t, False))
                return out

            def download():
                items = selected()
                if not items:
                    self.msg.showinfo("RatDesk", "请先选择文件或目录（可多选）")
                    return
                dst = self.filedlg.askdirectory(title="下载到哪个本地目录")
                if not dst:
                    return
                def work():
                    n = 0
                    for name, _isdir in items:
                        self.cli.get(rj(state["cwd"], name), os.path.join(dst, name), streams=0)
                        n += 1
                    return n
                def done(n):
                    self._log("文件管理：已下载 %d 项 → %s" % (n, dst))
                    self._log("（若中途断开，重新执行同一操作可断点续传）")
                self._run_bg(work, done)

            def start_upload(paths):
                """把一批本地路径（文件或整目录）上传到当前远端目录。"""
                if not paths:
                    return
                dst = state["cwd"]
                self._log("开始上传 %d 项 → 远端 %s" % (len(paths), dst))

                def work():
                    n = 0
                    for f in paths:
                        name = os.path.basename(f.rstrip("\\/")) or "upload"
                        self.cli.put(f, rj(dst, name), streams=0)
                        n += 1
                    return n

                def done(n):
                    self._log("文件管理：已上传 %d 项 → %s" % (n, dst))
                    refresh()
                self._run_bg(work, done)

            def upload():
                files = self.filedlg.askopenfilenames(title="选择要上传的文件")
                start_upload(list(files))


            def delete():
                items = selected()
                if not items:
                    self.msg.showinfo("RatDesk", "请先选择要删除的项")
                    return
                if not self.msg.askyesno("RatDesk", "确认删除远端 %d 项（目录含全部内容）？" % len(items)):
                    return
                def work():
                    n = 0
                    for name, _isdir in items:
                        self.cli.call("del", path=rj(state["cwd"], name))
                        n += 1
                    return n
                def done(n):
                    self._log("文件管理：已删除 %d 项" % n)
                    refresh()
                self._run_bg(work, done)

            def mkdir():
                def ask():
                    from tkinter import simpledialog
                    name = simpledialog.askstring("RatDesk", "新文件夹名称:", parent=win)
                    if name:
                        def work():
                            return self.cli.call("mkdir", path=rj(state["cwd"], name))
                        def done(_):
                            refresh()
                        self._run_bg(work, done)
                win.after(50, ask)

            for text, fn in (("下载选中…", download), ("上传到此处…", upload),
                             ("删除", delete), ("新建文件夹", mkdir)):
                ttk.Button(btns, text=text, command=fn).pack(side="left", padx=3)
            if os.name == "nt":
                ttk.Label(btns, text="（也可直接把文件/文件夹拖进此窗口上传）",
                          foreground="#7f8aa3").pack(side="left", padx=6)
            drop = _FileDrop(win, start_upload, widgets=(top, tree, btns))
            win.bind("<Destroy>",
                     lambda e: drop.close() if e.widget is win else None)
            refresh()


        def _act_screen(self):
            if not self._need_cli():
                return
            self._log("正在截取远端屏幕…")

            def done(r):
                data = base64.b64decode(r)
                path = os.path.join(tempfile.gettempdir(), "ratdesk_gui_shot.png")
                with open(path, "wb") as f:
                    f.write(data)
                img = self.tk.PhotoImage(file=path)
                win = self.tk.Toplevel(self.root)
                win.title("远端屏幕 (%dx%d)" % (img.width(), img.height()))
                sx = max(1, img.width() // 800)
                sy = max(1, img.height() // 560)
                if sx > 1 or sy > 1:
                    img = img.subsample(sx, sy)
                lbl = self.tk.Label(win, image=img)
                img.image = img
                lbl.pack()
                def save_as():
                    p = self.filedlg.asksaveasfilename(defaultextension=".png",
                                                       filetypes=[("PNG", "*.png")])
                    if p:
                        with open(p, "wb") as f:
                            f.write(data)
                        self._log("截图已保存: %s" % p)
                ttk.Button(win, text="保存…", command=save_as).pack(pady=4)
                self._log("截图完成 %s" % human_size(len(data)))

            def work():
                return self.cli.call("screen")["png"]
            self._run_bg(work, done)

        def _act_speed(self):
            if not self._need_cli():
                return
            self._log("测速中（512MB）…")

            def work():
                return self.cli.speedtest(512)
            def done(r):
                down, up = r
                self._log("测速完成: 服务端→本机 %.1f MB/s | 本机→服务端 %.1f MB/s" % (down, up))
            self._run_bg(work, done)

        def _act_info(self):
            if not self._need_cli():
                return
            self._run_bg(lambda: self.cli.call("info"),
                         done=lambda r: self._log("信息: %s核CPU, 内存可用%s, 磁盘可用%s"
                                                  % (r["cpu"], human_size(r.get("mem_free")),
                                                     human_size(r.get("disk_free")))))

        def _act_clip_get(self):
            if not self._need_cli():
                return
            def work():
                return self.cli.call("clip_get")["text"]
            def done(text):
                if text:
                    self.root.clipboard_clear()
                    self.root.clipboard_append(text)
                    self._log("远端剪贴板已取回并放入本机剪贴板: %s" % text[:60].replace("\n", " "))
                else:
                    self._log("远端剪贴板为空")
            self._run_bg(work, done)

        def _act_clip_set(self):
            if not self._need_cli():
                return
            try:
                text = self.root.clipboard_get()
            except Exception:
                self._log("本机剪贴板为空")
                return
            self._run_bg(lambda: self.cli.call("clip_set", text=text))
            self._log("本机剪贴板已发送到远端（%d 字符）" % len(text))

        def _act_wake(self):
            def ask():
                from tkinter import simpledialog
                mac = simpledialog.askstring("RatDesk", "目标机 MAC 地址:", parent=self.root)
                if mac:
                    try:
                        wake_wol(mac)
                        self._log("已广播唤醒包 → %s" % mac)
                    except Exception as e:
                        self._log("唤醒失败: %s" % e)
            self.root.after(50, ask)

        # ---------- 远程桌面窗口 ----------
        _DS_BTN = {1: 1, 2: 3, 3: 2}     # tk 按键号 → Windows 鼠标按钮（2/3 互换）

        def _act_desktop(self):
            if not self._need_cli():
                return
            if self.dwin and self.dwin.winfo_exists():
                self.dwin.deiconify()
                self.dwin.lift()
                return
            try:
                self.dsess = DesktopSession(self.cli, self.desk_quality.get() or "auto")
            except RemoteError as e:
                self._log("远程桌面不可用: %s" % e)
                self.msg.showerror("RatDesk", "远程桌面不可用:\n%s" % e)
                return
            BG, PANEL, TEXT, DIM, ACCENT = (self.COLORS[k] for k in
                                            ("BG", "PANEL", "TEXT", "DIM", "ACCENT"))
            ds = self.dsess
            # 每次打开分配代号：上一轮残留的呈现循环据此自行退出，不能去关当前会话
            self._desk_gen = getattr(self, "_desk_gen", 0) + 1
            gen = self._desk_gen
            win = self.tk.Toplevel(self.root)
            self.dwin = win
            win.title("远程桌面 — %s" % self.cli.label)
            win.configure(bg="#000000")

            # 画面区：一个承载 Win32 子窗口的 Frame（不带高亮边框，避免影响坐标换算）
            holder = self.tk.Frame(win, bg="#000000", highlightthickness=0, bd=0)
            holder.pack(fill="both", expand=True)
            win.geometry("1280x800")            # 先给个合理尺寸，避免子窗口按 1x1 创建
            win.update_idletasks()
            try:
                view = RemoteView(holder.winfo_id())
            except Exception as e:
                self._log("无法创建画面控件: %s" % e)
                self.msg.showerror("RatDesk", "无法创建画面控件:\n%s" % e)
                self._close_desktop()
                return
            view.resize(holder.winfo_width(), holder.winfo_height())
            holder.bind("<Configure>", lambda e: view.resize(e.width, e.height))
            # 关键：解除 IME 关联，否则中文输入法激活时所有按键都变成 229（VK_PROCESSKEY），
            # 远端收不到任何真实按键（实测 A/F5 全部丢失）。
            try:
                _disable_ime(win.winfo_id())
                _disable_ime(holder.winfo_id())
            except Exception:
                pass

            # ---- 拖放上传：文件/文件夹拖进画面 → 传到远端当前目录 ----
            def upload_dropped(paths):
                if not paths:
                    return
                if not self.cli:
                    self._log("未连接，无法上传拖入的文件")
                    return
                dst = self.cli.cwd_srv or "."
                self._log("拖入 %d 项，上传到远端 %s …" % (len(paths), dst))

                def work():
                    n = 0
                    for f in paths:
                        name = os.path.basename(f.rstrip("\\/")) or "upload"
                        base = dst.rstrip("\\/")
                        rp = (base + "/" + name) if base not in ("", "/") else "/" + name
                        self.cli.put(f, rp, streams=0)
                        n += 1
                    return n

                def done(n):
                    self._log("拖入上传完成：%d 项 → %s" % (n, dst))
                self._run_bg(work, done)

            drop = _FileDrop(win, upload_dropped, widgets=(holder,))
            win.bind("<Destroy>",
                     lambda e: drop.close() if e.widget is win else None)


            # 工具栏：正常窗口时停靠在顶部，全屏时浮到画面上方
            bar = self.tk.Frame(win, bg=PANEL)
            bar.pack(side="top", fill="x")
            bar.pack_forget()
            bar.pack(side="top", fill="x", before=holder)
            v_stat = self.tk.StringVar(value="连接中…")
            st_lbl = self.tk.Label(bar, textvariable=v_stat, bg=PANEL, fg=DIM,
                                   font=(MONO, 9))
            st_lbl.pack(side="right", padx=8)
            full = {"on": False}
            saved = {}

            def set_quality():
                ds.set_quality(self.desk_quality.get())
                self._log("画质切换 → %s" % self.desk_quality.get())

            qbox = ttk.Combobox(bar, textvariable=self.desk_quality, state="readonly", width=7,
                                values=("auto", "fluent", "hd", "eco"))
            qbox.pack(side="left", padx=(6, 2), pady=3)
            qbox.bind("<<ComboboxSelected>>", lambda e: set_quality())
            if len(ds.monitors) > 1:                 # 多显示器：选择看哪一块屏
                names = []
                for i, mo in enumerate(ds.monitors):
                    tag = " (主)" if mo.get("primary") else ""
                    names.append("显示器%d %dx%d%s" % (i + 1, mo["w"], mo["h"], tag))
                v_mon = self.tk.StringVar(value=names[0])

                def pick_mon(e):
                    ds.set_monitor(names.index(v_mon.get()))
                    self._log("切换到远端 %s" % v_mon.get())
                mbox = ttk.Combobox(bar, textvariable=v_mon, state="readonly",
                                    width=max(10, max(len(x) for x in names) // 2),
                                    values=names)
                mbox.pack(side="left", padx=(6, 2), pady=3)
                mbox.bind("<<ComboboxSelected>>", pick_mon)
            ttk.Button(bar, text="全屏", width=5,
                       command=lambda: toggle_full()).pack(side="left", padx=2, pady=3)
            # 低频操作收进「更多」：窄窗口（实测 900px）下若全部平铺，
            # 末尾的「断开」会被挤出可视区，用户找不到断开入口。
            more = ttk.Menubutton(bar, text="更多 ▾")
            more_menu = self.tk.Menu(more, tearoff=False)
            more_menu.add_command(label="重同步", command=ds.resync)
            more_menu.add_command(label="剪贴板→远端", command=self._act_clip_set)
            more_menu.add_command(label="远端→剪贴板", command=self._act_clip_get)
            more_menu.add_separator()
            more_menu.add_command(label="文件管理", command=self._act_files)
            more["menu"] = more_menu
            more.pack(side="left", padx=2, pady=3)
            ttk.Button(bar, text="断开", command=self._close_desktop).pack(side="left", padx=2, pady=3)

            autohide = {"after": None}             # 全屏时工具栏自动隐藏的定时器句柄

            def bar_show():
                if not full["on"]:
                    return
                bar.place(x=0, y=0, relwidth=1)
                bar.lift()
                if autohide["after"] is not None:
                    try:
                        win.after_cancel(autohide["after"])
                    except Exception:
                        pass
                autohide["after"] = win.after(3000, bar_hide)   # 3 秒无操作自动隐藏

            def bar_hide():
                if not full["on"]:
                    return
                bar.place_forget()

            def toggle_full(resize_only=False):
                if _VIEW_DBG:
                    print("[FULL] enter on=%s state=%s geo=%s"
                          % (full["on"], win.state(), win.geometry()), file=sys.stderr, flush=True)
                if not full["on"] and not resize_only:
                    saved["geo"] = win.geometry()
                    win.attributes("-fullscreen", True)
                    full["on"] = True
                    bar.place_forget()               # 全屏即隐藏；鼠标移到顶部唤出
                    bar.pack_forget()
                    self._log("已进入全屏：工具栏隐藏，鼠标移到屏幕顶部唤出，F11 退出")
                elif full["on"] and not resize_only:
                    if autohide["after"] is not None:
                        try:
                            win.after_cancel(autohide["after"])
                        except Exception:
                            pass
                        autohide["after"] = None
                    win.attributes("-fullscreen", False)
                    # 退出全屏时窗口往往仍处于 zoomed（最大化）状态，此时 Tk 的 geometry()
                    # 会被忽略 —— 表现为"退出全屏后窗口卡在满屏大小、工具栏挤在顶部"（实测）。
                    try:
                        win.state("normal")
                    except Exception:
                        pass
                    win.update_idletasks()
                    bar.place_forget()
                    bar.pack(side="top", fill="x", before=holder)
                    if saved.get("geo"):
                        win.geometry(saved["geo"])
                        try:
                            win.update_idletasks()
                            win.geometry(saved["geo"])
                        except Exception:
                            pass
                    full["on"] = False
                    if _VIEW_DBG:
                        print("[FULL] exit -> on=%s state=%s geo=%s"
                              % (full["on"], win.state(), win.geometry()), file=sys.stderr, flush=True)
                    try:
                        holder.focus_set()
                    except Exception:
                        pass

            # ---- 输入转发 ----
            state = {"last_mm": 0.0, "pressed": set(), "mods": 0, "holder": holder,
                     "cursor": None}
            need = {"x": 0, "y": 0, "k": None, "b": None}

            def to_remote(ev):
                """光标位置 → 远端屏幕坐标（去掉画面外的黑边）。

                坐标空间统一用物理像素：view.window_rect() 与 cursor_pos_phys()
                都是 DPI 感知上下文里取的物理值，Tk 的 ev.x_root 是逻辑值 ——
                高 DPI 下混用会整体偏移（实测 120% 缩放 + 双屏时纵向偏 1/1.2）。
                """
                wx, wy, ww, wh = view.window_rect()
                px, py = cursor_pos_phys()
                vx, vy = px - wx, py - wy
                dx, dy, dw, dh = view.dest
                if not (dx <= vx < dx + dw and dy <= vy < dy + dh):
                    return None
                # 发"帧空间"坐标（0..sw-1）：服务端会乘 cur_scale 还原成物理坐标。
                # 这里之前多乘了一次 ds.scale —— scale=1 时无症状，auto/fluent/eco
                # 降到半分辨率后鼠标位置会整体翻倍并被钳到屏幕右下（double-scale）。
                rx = int((vx - dx) * ds.w / float(dw))
                ry = int((vy - dy) * ds.h / float(dh))
                return min(rx, ds.w - 1), min(ry, ds.h - 1)

            def on_motion(ev):
                if full["on"] and ev.y <= 3:             # 全屏：鼠标贴到顶部 → 唤出工具栏
                    bar_show()
                pos = to_remote(ev)
                if pos is None:
                    return
                need["x"], need["y"] = pos
                now = time.perf_counter()
                if now - state["last_mm"] >= 0.008:      # 8ms 合并：够跟手又不刷爆上行
                    state["last_mm"] = now
                    ds.input({"op": "mm", "x": pos[0], "y": pos[1]})

            def on_button(ev, down):
                holder.focus_set()
                pos = to_remote(ev)
                if pos is None:
                    # 点在画面外的黑边上（比如只是想把窗口点成前台）：绝不能把这一下
                    # 发到远端的光标老位置，否则等于盲点远端窗口的关闭按钮（实测踩过）。
                    return
                ds.input({"op": "mm", "x": pos[0], "y": pos[1]})
                ds.input({"op": "md" if down else "mu", "btn": self._DS_BTN.get(ev.num, 1)})

            def on_wheel(ev):
                if to_remote(ev) is None:
                    return                       # 黑边上滚轮同样忽略
                ds.input({"op": "wh", "d": int(ev.delta / 120) or (1 if ev.delta > 0 else -1)})

            def on_key(ev, down):
                vk = _vk_of_event(ev)
                if not vk:
                    return
                if down:
                    state["pressed"].add(vk)
                    ds.input({"op": "kd", "vk": vk})
                else:
                    state["pressed"].discard(vk)
                    ds.input({"op": "ku", "vk": vk})

            def release_keys(_ev=None):
                """窗口失焦：把还按着的键松开，否则远端会一直按着。"""
                if state["pressed"]:
                    for vk in list(state["pressed"]):
                        ds.input({"op": "ku", "vk": vk})
                    state["pressed"].clear()
                ds.release_all()

            # Tk 侧绑定：鼠标事件由 Tk 容器转发（子窗口不处理鼠标，交回给 Tk）
            self.dvw = view
            bar.bind("<Motion>", lambda e: bar_show())     # 工具栏上活动=续命
            holder.bind("<Motion>", on_motion)
            holder.bind("<ButtonPress-1>", lambda e: on_button(e, True))
            holder.bind("<ButtonRelease-1>", lambda e: on_button(e, False))
            holder.bind("<ButtonPress-2>", lambda e: on_button(e, True))
            holder.bind("<ButtonRelease-2>", lambda e: on_button(e, False))
            holder.bind("<ButtonPress-3>", lambda e: on_button(e, True))
            holder.bind("<ButtonRelease-3>", lambda e: on_button(e, False))
            holder.bind("<MouseWheel>", on_wheel)
            holder.bind("<Enter>", lambda e: holder.focus_set())
            win.bind("<KeyPress>", lambda e: on_key(e, True))
            win.bind("<KeyRelease>", lambda e: on_key(e, False))
            win.bind("<FocusOut>", release_keys)
            win.bind("<F11>", lambda e: toggle_full())
            holder.bind("<F11>", lambda e: toggle_full())
            win.protocol("WM_DELETE_WINDOW", self._close_desktop)

            # ---- 呈现循环：只搬"有变化"的矩形 ----
            def is_current():
                """这个循环是否仍属于当前会话（否则必须静默退出）。"""
                return getattr(self, "_desk_gen", -1) == gen

            def on_close_check():
                if ds.closed:
                    show_pause_overlay(None)
                    v_stat.set("连接已断开%s" % (("（%s）" % ds.err) if ds.err else ""))
                    self._log("远程桌面已断开%s" % (("（%s）" % ds.err) if ds.err else ""))
                    _vlog("流断开 [%s] err=%r 帧数=%d" % (self.cli.label, ds.err, ds.frames))
                    self._close_desktop(gen)          # 只关自己这一轮
                    return False
                return True

            def show_pause_overlay(p):
                """暂停时在画面中央盖提示，恢复即撤——避免看起来像"卡死"。"""
                cur = state.get("pause_w")
                if p:
                    if cur is None:
                        _vlog("暂停 [%s] %s" % (self.cli.label, p[1] or p[0]))
                    txt = ("已暂停" + chr(10) + chr(10) + (p[1] or p[0]) +
                           chr(10) + chr(10) + "（连接未断开，原因消除后自动恢复）")
                    if cur is None:
                        lbl = tk.Label(holder, text=txt, bg="#10151f", fg="#e9edf5",
                                       font=(UI, 12, "bold"), justify="center",
                                       padx=28, pady=18, relief="solid", bd=1)
                        lbl.place(relx=0.5, rely=0.45, anchor="center")
                        state["pause_w"] = lbl
                    else:
                        cur["text"] = txt
                elif cur is not None:
                    _vlog("恢复 [%s]" % self.cli.label)
                    state.pop("pause_w", None)
                    try:
                        cur.destroy()
                    except Exception:
                        pass

            def present():
                if not is_current():
                    return                            # 已被新会话取代：静默退出
                if not on_close_check():
                    return
                show_pause_overlay(ds.paused)
                try:
                    self._ds_present(view, state)
                except Exception as e:
                    self._log("画面呈现出错: %s" % e)
                if is_current():
                    self.root.after(5, present)

            # 状态栏与右上角 HUD 每 1 秒刷新一次：分辨率/帧率/带宽/延迟/网络质量
            stat = {"t": time.perf_counter(), "f": 0, "b": 0, "fps": 0}

            def net_quality(rtt, jitter, fail):
                if fail >= 2:
                    return 1, (239, 68, 68), "超时"
                if rtt is None:
                    return 0, (148, 163, 184), "--"
                if rtt < 25 and jitter < 15:
                    return 4, (34, 197, 94), "极佳"
                if rtt < 60:
                    return 3, (132, 204, 22), "良好"
                if rtt < 120:
                    return 2, (245, 158, 11), "一般"
                return 1, (239, 68, 68), "较差"

            # Linux/X11 没有 Win32 GDI HUD 时用轻量 Tk 胶囊显示在右上角
            tk_hud = None
            if not _DESKTOP_OK:
                tk_hud = tk.Label(holder, text="连接中…", bg="#0f1420", fg="#94a3b8",
                                  font=(MONO, 9, "bold"), padx=8, pady=2, bd=1, relief="solid")
                tk_hud.place(relx=1.0, x=-10, y=10, anchor="ne")

            def status_loop():
                if not is_current():
                    return
                if ds.closed or not (self.dwin and self.dwin.winfo_exists()):
                    return
                now = time.perf_counter()
                if now - stat["t"] >= 0.8:
                    dt = now - stat["t"]
                    fps = int(round((ds.frames - stat["f"]) / dt))
                    stat["fps"] = fps
                    hist = sorted(state.get("lat_hist") or [])
                    rtt = ds.rtt_ms
                    bars, rgb, qname = net_quality(rtt, ds.jitter_ms, ds.rtt_fail)
                    if ds.rtt_fail >= 2:
                        lat_txt = "超时"
                    elif rtt is not None:
                        lat_txt = "%dms" % max(1, int(round(rtt)))
                    elif hist:
                        lat_txt = "%.0fms" % hist[len(hist) // 2]
                    else:
                        lat_txt = "--"
                    sub_txt = " · %s" % qname if ds.paused else (" · %s · %dfps" % (qname, fps))
                    try:
                        view.set_hud(lat_txt, sub_txt, bars, rgb)
                    except Exception:
                        pass
                    if tk_hud is not None:
                        try:
                            hx = "#%02x%02x%02x" % rgb
                            tk_hud.configure(text="%s%s" % (lat_txt, sub_txt), fg=hx)
                        except Exception:
                            pass
                    if ds.paused:
                        v_stat.set("已暂停：%s（解锁后自动恢复）" % (ds.paused[1] or ds.paused[0]))
                    else:
                        v_stat.set("%dx%d  %d帧/s  %s/s  RTT %s(%s)"
                                   % (ds.w * ds.scale, ds.h * ds.scale,
                                      fps,
                                      human_size((ds.bytes_in - stat["b"]) / dt),
                                      lat_txt, qname))
                    stat["t"], stat["f"], stat["b"] = now, ds.frames, ds.bytes_in
                    holder.focus_set()
                self.root.after(200, status_loop)

            win.after(60, status_loop)
            self.root.after(10, present)
            holder.focus_set()
            self._log("远程桌面已开启 [%s]（画质 %s，F11 全屏）" % (self.cli.label, ds.quality))
            _vlog("会话开启 [%s] 画质=%s 对端=%s 显示器=%s"
                  % (self.cli.label, ds.quality, getattr(self.cli, "app_ver", "?"),
                     len(ds.monitors)))

        def _ds_present(self, view, state):
            """把 DesktopSession 里积攒的变化画到 Win32 视图上。"""
            ds = self.dsess
            if ds is None or ds.buf is None:
                return
            lat = ds.take_latency()          # 输入 → 画面更新 的实测样本
            if lat is not None:
                state["lat"] = lat
                state.setdefault("lat_hist", []).append(lat)
                if len(state["lat_hist"]) > 60:
                    del state["lat_hist"][:-60]
            new_size = False
            with ds.lock:
                if not ds.gen:
                    return
                gen = ds.gen
                ds.dirty = []
                w, h = ds.w, ds.h
                if state.get("gen") == gen and state.get("size") == (w, h):
                    return                              # 没有新帧
                if state.get("size") is not None and state.get("size") != (w, h):
                    # 尺寸/缩放变了（auto 升降档）：记录下来，画质突变的排查全靠它
                    _vlog("画面尺寸 %dx%d → %dx%d (scale=%d)"
                          % (state["size"][0], state["size"][1], w, h, ds.scale))
                # 零中间副本直拷进 DIB 后即放锁，让后台解码线程与 GDI 贴图并行
                new_size = view.upload_frame(ds.buf, w, h)
                state["gen"], state["size"] = gen, (w, h)
            view.paint(clear=new_size) if _DESKTOP_OK else view.paint()
            # 光标形状：跟随远端（在 Tk 宿主上设置；画面控件对鼠标透明，自己收不到 WM_SETCURSOR）
            if state.get("cursor") != ds.cursor_shape:
                state["cursor"] = ds.cursor_shape
                holder = state.get("holder")
                if holder is not None:
                    try:
                        holder.configure(cursor=_TK_CURSORS.get(ds.cursor_shape, "arrow"))
                    except Exception:
                        pass

        def _close_desktop(self, gen=None):
            if gen is not None and gen != getattr(self, "_desk_gen", -1):
                return                      # 上一轮的残留循环：不要关掉当前会话
            self._desk_gen = getattr(self, "_desk_gen", 0) + 1   # 让所有残留循环失效
            if self.dsess:
                try:
                    self.dsess.close()
                except Exception:
                    pass
                self.dsess = None
            if self.dvw is not None:
                try:
                    self.dvw.close()
                except Exception:
                    pass
                self.dvw = None
            if self.dwin:
                try:
                    if self.dwin.winfo_exists():
                        self.dwin.destroy()
                except Exception:
                    pass
                self.dwin = None

        def _log(self, s):
            self.log["state"] = "normal"
            self.log.insert("end", "[%s] %s\n" % (time.strftime("%H:%M:%S"), s))
            self.log.see("end")
            self.log["state"] = "disabled"

        def _set_status(self, s):
            self.v_status.set(s)

        def run(self):
            self.root.protocol("WM_DELETE_WINDOW", self._on_close)
            if os.environ.get("RATDESK_AUTOTEST_LOCAL"):
                self.root.after(1500, lambda: self._autotest_local(
                    os.environ["RATDESK_AUTOTEST_LOCAL"]))
            elif os.environ.get("RATDESK_AUTOTEST_CLOSE"):
                self.root.after(800, self._autotest_close)
            elif os.environ.get("RATDESK_AUTOTEST"):
                self.root.after(1200, self._autotest)
            self.root.mainloop()

        def _autotest_local(self, spec):
            """RATDESK_AUTOTEST_LOCAL=host:port:pw —— 本机自连，回归测试用（不写主机簿）。"""
            try:
                host, port, pw = spec.split(":")
                it = {"name": "本地自测", "mode": "direct", "host": host,
                      "port": int(port), "password": pw}
                self._do_connect(it, pw)
                if os.environ.get("RATDESK_AUTOTEST_LOCAL_DESK"):
                    def open_desk(tries=0):
                        if not self.cli:
                            if tries < 20:
                                self.root.after(300, lambda: open_desk(tries + 1))
                            return
                        self._act_desktop()
                        print("AUTOTEST_LOCAL desktop opened", file=sys.stderr,
                              flush=True)
                    self.root.after(2500, open_desk)
                if os.environ.get("RATDESK_AUTOTEST_LOCAL_FILES"):
                    def open_files(tries=0):
                        if not self.cli:
                            if tries < 20:
                                self.root.after(300, lambda: open_files(tries + 1))
                            return
                        self._act_files()
                        print("AUTOTEST_LOCAL files opened", file=sys.stderr,
                              flush=True)
                    self.root.after(3000, open_files)
                drop_spec = os.environ.get("RATDESK_AUTOTEST_DROP")
                if drop_spec:
                    self.root.after(4500, lambda: self._autotest_drop(drop_spec))
            except Exception as e:
                print("AUTOTEST_LOCAL error: %r" % (e,), file=sys.stderr, flush=True)

        def _autotest_drop(self, spec):
            """RATDESK_AUTOTEST_DROP=desk|files:路径;路径 —— 同进程合成 WM_DROPFILES。

            （HDROP 是进程私有的，跨进程 SendMessage 传不过去；真实场景由 shell
            在接收进程内生成。这个钩子只为回归测试拖放管线。）
            """
            def say(s):
                print("AUTOTEST_DROP " + s, file=sys.stderr, flush=True)
            try:
                which, files = spec.split(":", 1)
                paths = [p for p in files.split(";") if p]
                win = self.dwin if which == "desk" else getattr(self, "fwin", None)
                if not (win and win.winfo_exists()):
                    say("no window (%s)" % which)
                    return
                hwnd = int(win.winfo_id())

                class _DF(_fdct.Structure):
                    _fields_ = [("pFiles", _fdwt.DWORD), ("pt", _fdwt.POINT),
                                ("fNC", _fdwt.BOOL), ("fWide", _fdwt.BOOL)]
                data = ("\0".join(paths) + "\0\0").encode("utf-16-le")
                size = _fdct.sizeof(_DF) + len(data)
                _k32 = _fdct.windll.kernel32
                _k32.GlobalAlloc.restype = _fdct.c_void_p
                _k32.GlobalAlloc.argtypes = [_fdwt.UINT, _fdct.c_size_t]
                _k32.GlobalLock.restype = _fdct.c_void_p
                _k32.GlobalLock.argtypes = [_fdct.c_void_p]
                _k32.GlobalUnlock.argtypes = [_fdct.c_void_p]
                h = _k32.GlobalAlloc(0x0042, size)
                p = _k32.GlobalLock(_fdct.c_void_p(h))
                d = _DF()
                d.pFiles = _fdct.sizeof(_DF)
                d.fWide = 1
                _fdct.memmove(p, _fdct.byref(d), _fdct.sizeof(_DF))
                _fdct.memmove(p + _fdct.sizeof(_DF), data, len(data))
                _k32.GlobalUnlock(_fdct.c_void_p(h))
                _fd_user32.SendMessageW.restype = _fdct.c_ssize_t
                _fd_user32.SendMessageW.argtypes = [_fdwt.HWND, _fdwt.UINT,
                                                    _fdwt.WPARAM, _fdwt.LPARAM]
                r = _fd_user32.SendMessageW(_fdwt.HWND(hwnd), 0x0233, _fdwt.WPARAM(h), 0)
                say("sent hwnd=%#x ret=%r paths=%d" % (hwnd, r, len(paths)))
            except Exception as e:
                say("error %r" % (e,))

        def _autotest_close(self):
            """回归自检：关窗口→后台继续被控（会话不断）；停止被控端后再关→真正退出。"""
            def say(k, v):
                print("AUTOTEST_CLOSE %s=%r" % (k, v), file=sys.stderr, flush=True)
            saved_pw = _menu_cfg().get("serve_pw")       # 自检结束要还原，别改用户配置
            try:
                self.v_srv_pw.set("CloseTest99")
                self._toggle_server()
            except Exception as e:
                say("start_error", repr(e))
                self.root.after(300, self.root.destroy)
                return

            def stage_bg():
                th = getattr(self, "_srv_thread", None)
                say("serving_before_close", bool(th and th.is_alive()))
                try:
                    self._on_close()                 # 预期：只最小化，不退出
                except Exception as e:
                    say("close_error", repr(e))
                say("thread_alive_after_close", bool(th and th.is_alive()))
                try:
                    say("win_state", self.root.state())
                except Exception as e:
                    say("win_state", repr(e))
                say("port_listening_after_close", _port_listening(DEFAULT_PORT))
                self._toggle_server()                # 明确停止
                self.root.after(1800, stage_quit)

            def stage_quit():
                th = getattr(self, "_srv_thread", None)
                say("serving_after_stop", bool(th and th.is_alive()))
                say("port_after_stop", _port_listening(DEFAULT_PORT))
                try:
                    cfg = _menu_cfg()
                    cfg["serve_pw"] = saved_pw or ""
                    _save_menu_cfg(cfg)              # 还原用户原来的密码
                    say("pw_restored", _menu_cfg().get("serve_pw") == (saved_pw or ""))
                except Exception as e:
                    say("pw_restore_error", repr(e))
                self._on_close()                     # 预期：destroy，进程退出
                say("destroyed", True)

            self.root.after(1500, stage_bg)

        def _autotest(self):
            """RATDESK_AUTOTEST=1 时自动连接第一台主机并自检（用于回归测试）。"""
            try:
                kids = self.tree.get_children()
                if kids:
                    self.tree.selection_set(kids[0])
                    self.tree.focus(kids[0])
                    self._connect_selected()
                self.root.after(4500, self._autotest_check)
            except Exception as e:
                self._log("autotest 出错: %s" % e)
                self.root.after(400, self.root.destroy)

        def _autotest_check(self):
            # 在线状态断言：探测线程至少跑完一轮后，在线主机 tags 含 "on"、离线含 "off"
            def check_tags(attempt=0):
                rows = {self.tree.item(k, "text"): self.tree.item(k, "tags")
                        for k in self.tree.get_children()}
                for text, tags in rows.items():
                    if "本机测试" in text:
                        if "on" in tags or attempt < 30:
                            print("AUTOTEST online_tags=%r" % (tags,),
                                  file=sys.stderr, flush=True)
                            if "on" in tags:
                                break
                        self.root.after(500, lambda: check_tags(attempt + 1))
                        return
                print("AUTOTEST rows=%r" % (rows,), file=sys.stderr, flush=True)
            self.root.after(4000, check_tags)
            print("AUTOTEST env: home=%s hosts=%s items=%d frozen=%s"
                  % (os.path.expanduser("~"), self.store and HOSTS_PATH,
                     len(self.store.items), getattr(sys, "frozen", False)),
                  file=sys.stderr, flush=True)
            self._log("AUTOTEST status=%s" % self.v_status.get())
            self._log("AUTOTEST connected=%s" % bool(self.cli))
            print("AUTOTEST connected=%s" % bool(self.cli), file=sys.stderr, flush=True)
            if os.environ.get("RATDESK_AUTOTEST_CYCLE"):
                self._autotest_cycle()
                return
            if os.environ.get("RATDESK_AUTOTEST_SRV"):
                self._autotest_server_card()
                return
            if self.cli:
                if os.environ.get("RATDESK_AUTOTEST_DESK"):
                    # 只自检远程桌面（截图核对用，不受文件管理器窗口干扰）
                    try:
                        self._act_desktop()
                    except Exception as e:
                        import traceback
                        print("AUTOTEST act_desktop 失败: %r" % e, file=sys.stderr, flush=True)
                        traceback.print_exc()
                    self.root.after(5000, self._autotest_desktop)
                    return
                try:
                    self._act_files()       # 自检文件管理器
                except Exception as e:
                    print("AUTOTEST act_files 失败: %r" % e, file=sys.stderr, flush=True)
                try:
                    self._act_desktop()     # 自检远程桌面
                except Exception as e:
                    import traceback
                    print("AUTOTEST act_desktop 失败: %r" % e, file=sys.stderr, flush=True)
                    traceback.print_exc()
                self.root.after(4000, self._autotest_desktop)
            else:
                self.root.after(400, self.root.destroy)

        def _autotest_cycle(self):
            """连续开/关远程桌面 5 次：验证不会崩、不会把上一轮的状态带进下一轮。"""
            total = int(os.environ.get("RATDESK_AUTOTEST_CYCLE") or 5)

            def step(n):
                if n <= 0:
                    print("AUTOTEST_CYCLE done rounds=%d gen=%s dwin=%r dsess=%r"
                          % (total, getattr(self, "_desk_gen", -1),
                             self.dwin, self.dsess), file=sys.stderr, flush=True)
                    self.root.after(300, self.root.destroy)
                    return
                try:
                    self._act_desktop()
                    ok = True
                except Exception as e:
                    print("AUTOTEST_CYCLE round%d 打开异常: %r" % (n, e), file=sys.stderr, flush=True)
                    ok = False
                def closing():
                    frames = self.dsess.frames if self.dsess else -1
                    err = self.dsess.err if self.dsess else None
                    try:
                        self._close_desktop()
                    except Exception as e:
                        print("AUTOTEST_CYCLE round%d 关闭异常: %r" % (n, e),
                              file=sys.stderr, flush=True)
                    print("AUTOTEST_CYCLE round%d ok=%s frames=%d err=%r"
                          % (n, ok, frames, err), file=sys.stderr, flush=True)
                    self.root.after(150, lambda: step(n - 1))
                self.root.after(700, closing)

            self.root.after(300, lambda: step(total))

        def _autotest_server_card(self):
            """自测被控端卡片：密码可见/落盘/启动/用该密码连上/停止/端口释放。"""
            import json as _json
            res = {}
            saved_pw = [None]                 # 自检结束还原用户原密码，别改配置

            def say(k, v):
                res[k] = v
                print("AUTOTEST_SRV %s=%r" % (k, v), file=sys.stderr, flush=True)

            def step1():
                saved_pw[0] = _menu_cfg().get("serve_pw")
                say("pw_visible", self.e_srv_pw.cget("show") in ("", None))
                say("pw_nonempty", bool(self.v_srv_pw.get().strip()))
                cfg = _menu_cfg()
                say("pw_in_config", cfg.get("serve_pw") == self.v_srv_pw.get())
                say("pw_shown", self.v_srv_pw.get())
                # 手动改密码 → 应落盘
                self.v_srv_pw.set("MyOwnPass99")
                self._save_srv_pw()
                say("typed_saved", _menu_cfg().get("serve_pw") == "MyOwnPass99")
                self._toggle_server()                 # 启动
                self.root.after(1500, step2)

            def step2():
                th = getattr(self, "_srv_thread", None)
                say("running", bool(th and th.is_alive()))
                say("state_label", self.v_srv_state.get())
                # 用卡片上的密码真实连一次
                try:
                    c = Cli(DirectTransport("127.0.0.1", DEFAULT_PORT), "MyOwnPass99", True)
                    r = c.call("info")
                    say("auth_with_card_pw", bool(r.get("ok")))
                    c.close()
                except Exception as e:
                    say("auth_with_card_pw", "ERR %s" % e)
                self._toggle_server()                 # 停止
                self.root.after(1200, step3)

            def step3():
                th = getattr(self, "_srv_thread", None)
                say("stopped", not (th and th.is_alive()))
                self._refresh_server_card()
                say("state_after_stop", self.v_srv_state.get())
                say("port_closed", host_probe({"mode": "direct", "host": "127.0.0.1",
                                               "port": DEFAULT_PORT}) is False)
                try:
                    cfg = _menu_cfg()
                    cfg["serve_pw"] = saved_pw[0] or ""
                    _save_menu_cfg(cfg)
                    self.v_srv_pw.set(saved_pw[0] or "")
                    say("pw_restored", _menu_cfg().get("serve_pw") == (saved_pw[0] or ""))
                except Exception as e:
                    say("pw_restore_error", repr(e))
                print("AUTOTEST_SRV done", file=sys.stderr, flush=True)
                self.root.after(300, self.root.destroy)

            self.root.after(300, step1)

        def _autotest_desktop(self):
            n = self.dsess.frames if self.dsess else 0
            lat = getattr(self.dsess, "_lat", None) if self.dsess else None
            msg = "AUTOTEST desktop_frames=%d lat=%s" % (n, ("%.1fms" % lat) if lat else "-")
            self._log(msg)
            print(msg, file=sys.stderr, flush=True)
            if os.environ.get("RATDESK_AUTOTEST_KEEP"):
                self._log("AUTOTEST 保持桌面窗口打开，供查看/截图")
                return                      # 留给人看，不自动退出
            self._close_desktop()
            self.root.after(400, self._autotest_finish)

        def _autotest_finish(self):
            for w in self.root.winfo_children():
                try:
                    w.destroy()
                except Exception:
                    pass
            self.root.after(300, self.root.destroy)

        def _quit_app(self):
            """彻底退出：先停被控端，再关窗口。会断开所有远程会话，所以要确认。"""
            th = getattr(self, "_srv_thread", None)
            if th is not None and th.is_alive():
                if not self.msg.askyesno(
                        "退出 RatDesk",
                        "彻底退出会停止被控端，并断开所有正在进行的远程会话。\n\n"
                        "如果只是想腾开窗口：直接点右上角 × 即可，"
                        "窗口会收进后台，被控端和远程会话都不受影响。\n\n"
                        "确定要彻底退出吗？"):
                    return
                ev = getattr(self, "_srv_stop", None)
                if ev is not None:
                    ev.set()
                deadline = time.time() + 3.0
                while th.is_alive() and time.time() < deadline:
                    time.sleep(0.1)
                if th.is_alive():
                    self._log("被控端线程 3 秒内未退出，直接退出进程（守护线程随进程结束）。")
            self._force_quit = True
            self._on_close()

        def _on_close(self):
            """关窗口 = 收进后台继续跑，远程桌面不断线。

            这是刻意设计的默认行为：被控端一旦开着，窗口只是个控制面板；
            关掉它不能把正在被远程控制的会话一起杀掉。
            真要彻底退出：先点「停止被控端」，再关窗口；或命令行 ratdesk stop。
            """
            th = getattr(self, "_srv_thread", None)
            serving = th is not None and th.is_alive() \
                and not getattr(self, "_force_quit", False)
            if serving:
                try:
                    cfg = _menu_cfg()
                    cfg["gui_geo"] = self.root.geometry()
                    _save_menu_cfg(cfg)
                except Exception:
                    pass
                self._log("窗口已收进后台，被控端继续运行（端口 %d），远程会话不会断开。"
                          "要彻底退出：先点「停止被控端」，再关窗口。" % DEFAULT_PORT)
                try:
                    self.root.iconify()          # 最小化到任务栏：进程活着，随时点回来
                except Exception:
                    pass
                return

            # 被控端没在运行：没有会话可保，正常退出
            self._close_desktop()
            if self.cli:
                try:
                    self.cli.close()
                except Exception:
                    pass
            try:
                cfg = _menu_cfg()
                cfg["gui_geo"] = self.root.geometry()
                _save_menu_cfg(cfg)
            except Exception:
                pass
            self.root.destroy()

    messagebox_proxy = _MessageBoxProxy(tk)
    app = App()
    app.run()
    return 0


class _MessageBoxProxy:
    """tk.messagebox 的薄代理（gui_main 闭包内引用方便）。"""

    def __init__(self, tk):
        from tkinter import messagebox
        self._m = messagebox

    def showinfo(self, *a, **k):
        return self._m.showinfo(*a, **k)

    def showerror(self, *a, **k):
        return self._m.showerror(*a, **k)

    def showwarning(self, *a, **k):
        return self._m.showwarning(*a, **k)

    def askyesno(self, *a, **k):
        return self._m.askyesno(*a, **k)


def _env_password():
    """连接/服务端密码：RATDESK_PASSWORD 优先，旧名 LANLINK_PASSWORD 兼容。"""
    return (os.environ.get("RATDESK_PASSWORD")
            or os.environ.get("LANLINK_PASSWORD"))


def main():
    argv = list(sys.argv[1:])
    # 双击 exe / 开始菜单直接运行：无参数，或仅拖进来一个文件 → 图形界面（失败则文本菜单）
    if not argv or (len(argv) == 1 and os.path.isfile(argv[0])):
        if argv:
            print("提示：RatDesk 不支持直接拖放文件，请在界面中用「浏览」选择文件。")
        hwnd = _hide_console()          # 双击启动时不要那个黑框；CLI 模式不受影响
        # 单实例检查在 gui_main() 里做（`gui` 子命令同样要走那道门）
        try:
            return gui_main()
        except Exception as e:
            _show_console(hwnd)
            print("图形界面启动失败(%s)，进入文本菜单。" % e)
            return _menu()
    if argv[0] not in ("serve", "connect", "relay", "gui", "menu", "shortcut", "stop", "ui-hosts", "ui-share",
                       "-h", "--help"):
        argv.insert(0, "connect")

    ap = argparse.ArgumentParser(prog="ratdesk",
                                 description="RatDesk 内网/公网 高速文件传输 + 远程控制")
    sub = ap.add_subparsers(dest="mode")

    ps = sub.add_parser("serve", help="被控端：监听并等待控制端连接")
    ps.add_argument("--listen", default="0.0.0.0", help="监听地址（默认 0.0.0.0）")
    ps.add_argument("--port", type=int, default=DEFAULT_PORT)
    pwg = ps.add_mutually_exclusive_group()
    pwg.add_argument("--password", help="连接密码（也可用环境变量 RATDESK_PASSWORD）")
    pwg.add_argument("--password-file", help="从文件第一行读取密码")
    ps.add_argument("--root", help="把所有文件操作限制在该目录内（强烈建议）")
    ps.add_argument("--relay", help="注册到中继服务器 host:port[:中继密码]（公网可达，无需公网IP）")
    ps.add_argument("--upnp", action="store_true", help="尝试 UPnP 自动映射端口并显示公网IP")
    ps.add_argument("--allow", help="IP 白名单，逗号分隔（如 192.168.1.0/24,10.0.0.5）")
    ps.add_argument("--no-exec", action="store_true",
                    help="纯文件模式：禁用 exec/screen/msg/clip（公网暴露建议）")
    ps.add_argument("--read-only", action="store_true", help="只读模式：禁用 put/mkdir/del")
    ps.add_argument("--log-file", help="同时把服务端日志写入该文件")

    pc = sub.add_parser("connect", help="控制端：连接被控端")
    pc.add_argument("host", nargs="?", help="被控端 IP（直连模式）")
    pc.add_argument("--port", type=int, default=DEFAULT_PORT)
    pc.add_argument("-p", "--password", help="密码（缺省则提示输入；也可用环境变量 RATDESK_PASSWORD）")
    pc.add_argument("--trust", action="store_true", help="自动信任并记录首次证书指纹（脚本模式用）")
    pc.add_argument("-c", "--command", help="执行单条/分号分隔的多条命令后退出")
    pc.add_argument("--streams", type=int, default=0, help="每文件并发流数（0=自动）")
    pc.add_argument("--relay", help="中继服务器 host:port[:中继密码]（公网模式）")
    pc.add_argument("--id", help="目标机ID（中继模式必填，见被控端启动横幅）")

    pr = sub.add_parser("relay", help="中继服务器：部署在有公网IP的机器上（如 VPS）")
    pr.add_argument("--listen", default="0.0.0.0")
    pr.add_argument("--port", type=int, default=DEFAULT_RELAY_PORT)
    pr.add_argument("--password",
                    help="中继接入密码（必填；也可用环境变量 RATDESK_RELAY_PASSWORD）")
    pr.add_argument("--insecure-relay", action="store_true",
                    help="显式确认无密码运行（仅限隔离内网测试；公网必被白嫖）")

    psc = sub.add_parser("shortcut", help="创建桌面/开始菜单快捷方式（带小老鼠图标）")
    psc.add_argument("--only-desktop", action="store_true", help="只创建桌面快捷方式")

    sub.add_parser("gui", help="图形界面")
    sub.add_parser("ui-hosts", help="本地 Vue 主机簿 IPC（JSON 标准输入输出）")
    sub.add_parser("ui-share", help="桌面宿主管理的本机共享（标准输入管道生命周期）")
    sub.add_parser("menu", help="文本菜单")

    pst = sub.add_parser("stop", help="停止本机的 RatDesk 被控端（只动 RatDesk 自己）")
    pst.add_argument("--port", type=int, default=DEFAULT_PORT)

    a = ap.parse_args(argv)

    if a.mode == "serve":
        pw = a.password or _env_password()
        if a.password_file:
            with open(a.password_file, encoding="utf-8", errors="replace") as f:
                pw = f.readline().strip()
        if not pw:
            pw = getpass.getpass("设置连接密码: ")
        if not pw:
            print("密码不能为空", file=sys.stderr)
            return 2
        serve(a.listen, a.port, pw, a.root, relay=a.relay, upnp=a.upnp,
              allow=[s.strip() for s in a.allow.split(",")] if a.allow else None,
              no_exec=a.no_exec, read_only=a.read_only, log_file=a.log_file)
        return 0

    if a.mode == "relay":
        rpw = a.password or os.environ.get("RATDESK_RELAY_PASSWORD")
        if not rpw and not a.insecure_relay:
            print("拒绝启动：中继是公网入口，必须设置密码。", file=sys.stderr)
            print("  用法：--password 中继密码   （或环境变量 RATDESK_RELAY_PASSWORD）", file=sys.stderr)
            print("  确实只想在内网临时测试、明白风险？加 --insecure-relay 显式确认。", file=sys.stderr)
            return 2
        relay_server(a.listen, a.port, rpw)
        return 0

    if a.mode == "shortcut":
        try:
            paths = create_shortcuts(desktop=True, start_menu=not a.only_desktop)
        except Exception as e:
            print("创建快捷方式失败: %s" % e, file=sys.stderr)
            return 1
        for p in paths:
            print("已创建: %s" % p)
        if not paths:
            print("没有创建任何快捷方式", file=sys.stderr)
            return 1
        return 0

    if a.mode == "gui":
        return gui_main()

    if a.mode == "ui-hosts":
        return ui_hosts_main()

    if a.mode == "ui-share":
        return ui_share_main()

    if a.mode == "stop":
        print("只停止 RatDesk 自己的被控端进程；不会关闭其他任何程序。")
        ok, log = stop_local_service(a.port)
        for ln in log:
            print("  " + ln)
        return 0 if ok or not log else 1

    if a.mode == "menu":
        return _menu()

    # connect
    if a.relay:
        if not a.id:
            print("中继模式需要 --id 目标机ID（见被控端启动横幅）", file=sys.stderr)
            return 2
        transport = RelayTransport(a.relay, a.id)
    elif a.host:
        transport = DirectTransport(a.host, a.port)
    else:
        print("缺少目标机 IP，或使用 --relay + --id 中继模式", file=sys.stderr)
        return 2

    pw = a.password or _env_password()
    if not pw:
        pw = getpass.getpass("密码 (%s): " % transport.label)
    try:
        return run_client(transport, pw, a.trust, a.command, a.streams)
    except ConnectionRefusedError:
        print("无法连接 %s —— 被控端可能没有运行 serve，或防火墙未放行" % transport.label,
              file=sys.stderr)
        return 1
    except socket.timeout:
        print("连接超时 %s" % transport.label, file=sys.stderr)
        return 1
    except RemoteError as e:
        print("错误: %s" % e, file=sys.stderr)
        return 2
    except ssl.SSLError as e:
        print("TLS 错误: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main() or 0)
