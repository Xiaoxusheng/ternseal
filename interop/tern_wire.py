"""仅供互通测试使用的独立 Tern/1 Draft 01 编解码。"""

import hashlib
import json
import re
import secrets
import struct
import time
from dataclasses import dataclass

ALPN = "tern/1-d01"
HEADER = struct.Struct("!2sBBHHI")
TLV = struct.Struct("!BH")
MAX_MESSAGE = HEADER.size + 4096 + 1048576
ZERO = bytes(16)
TARGET, OP, MATCH, FORMAT, VERSION, REF = range(1, 7)
READ, PUT, DELETE, CALL, CHECK, SEAL = range(1, 7)
VALUE, STORED, REMOVED, RESULT, SEALED, UNSEEN = range(0x100, 0x106)
MISSING, STALE, REJECTED = range(0x200, 0x203)
MALFORMED, UNSUPPORTED, TOO_LARGE, DENIED, CONFLICT, BUSY, UNAVAILABLE, EARLY, EXPIRED = range(0x300, 0x309)
NAMES = dict(zip(
    [*range(1, 7), *range(VALUE, UNSEEN + 1), *range(MISSING, REJECTED + 1),
     *range(MALFORMED, EXPIRED + 1)],
    "READ PUT DELETE CALL CHECK SEAL VALUE STORED REMOVED RESULT SEALED UNSEEN "
    "MISSING STALE REJECTED MALFORMED UNSUPPORTED TOO_LARGE DENIED CONFLICT BUSY "
    "UNAVAILABLE EARLY EXPIRED".split(), strict=True,
))
REQUIRED = {
    READ: {TARGET}, PUT: {TARGET, OP, FORMAT}, DELETE: {TARGET, OP},
    CALL: {TARGET, OP, FORMAT}, CHECK: {TARGET, OP, REF}, SEAL: {TARGET, OP, REF},
    VALUE: {FORMAT, VERSION}, STORED: {VERSION}, RESULT: {FORMAT},
}


class Invalid(ValueError):
    def __init__(self, code=MALFORMED):
        self.code = code
        super().__init__(NAMES[code])


def require(condition, code=MALFORMED):
    if not condition:
        raise Invalid(code)


def validate_json(body):
    def integer(token):
        require(token != "-0" and len(token) <= 17)
        require(abs(int(token)) < 2**53)
        return int(token)

    def reject(_):
        raise Invalid()

    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs))
        return result

    def walk(value, depth):
        if isinstance(value, str):
            for char in value:
                u = ord(char)
                require(not (0xD800 <= u <= 0xDFFF or 0xFDD0 <= u <= 0xFDEF or u & 0xFFFF >= 0xFFFE))
        elif isinstance(value, (dict, list)):
            require(depth < 64)
            if isinstance(value, dict):
                for key in value:
                    walk(key, depth + 1)
                value = value.values()
            for item in value:
                walk(item, depth + 1)

    try:
        walk(json.loads(body.decode("utf-8"), parse_int=integer, parse_float=reject,
                        parse_constant=reject, object_pairs_hook=unique), 0)
    except (ValueError, RecursionError) as exc:
        raise Invalid() from exc


@dataclass
class Message:
    code: int
    fields: dict[int, bytes]
    body: bytes = b""

    def encode(self):
        meta = b"".join(TLV.pack(k, len(v)) + v for k, v in sorted(self.fields.items()))
        return HEADER.pack(b"TN", 1, self.code >= VALUE, self.code, len(meta), len(self.body)) + meta + self.body

    def binding(self):
        if self.code in (CHECK, SEAL):
            return self.fields[REF]
        return self.code.to_bytes(2, "big") + hashlib.sha256(self.encode()).digest()

    def reference(self, method):
        require(method in (CHECK, SEAL) and self.code in (PUT, DELETE, CALL))
        return Message(method, {TARGET: self.fields[TARGET], OP: self.fields[OP], REF: self.binding()})


def write(method, path, body=b"", fmt=2, match=None):
    op = (time.time_ns() // 1_000_000).to_bytes(8, "big") + secrets.token_bytes(16)
    fields = {TARGET: path, OP: op}
    if method != DELETE:
        fields[FORMAT] = bytes([fmt])
    if match is not None:
        fields[MATCH] = match
    return Message(method, fields, body)


def decode(raw, response=False):
    require(len(raw) >= HEADER.size)
    magic, version, direction, code, m, b = HEADER.unpack_from(raw)
    require((magic, version, direction) == (b"TN", 1, response))
    # 已知方法和结果码必须符合头部方向。未知码在长度和结构检查后分类。
    if code in NAMES:
        require((code >= VALUE) == response)
    require(m <= 4096 and b <= 1048576, TOO_LARGE)
    pos, end, last = HEADER.size, HEADER.size + m, 0
    require(len(raw) == end + b)
    fields = {}
    while pos < end:
        require(pos + TLV.size <= end)
        tag, length = TLV.unpack_from(raw, pos)
        pos += TLV.size
        require(tag > last and pos + length <= end)
        fields[tag] = raw[pos:pos + length]
        pos += length
        last = tag
    require(code in NAMES, UNSUPPORTED)
    require(not any(6 < tag < 128 for tag in fields), UNSUPPORTED)
    core = {tag for tag in fields if tag < 128}
    if code in (PUT, DELETE):
        core.discard(MATCH)
    require(core == REQUIRED.get(code, set()))
    for tag, size in ((OP, 24), (MATCH, 16), (FORMAT, 1), (VERSION, 16), (REF, 34)):
        if tag in fields:
            require(len(fields[tag]) == size)
    require(fields.get(VERSION) != ZERO and not (code == DELETE and fields.get(MATCH) == ZERO))
    if REF in fields:
        require(int.from_bytes(fields[REF][:2], "big") in (PUT, DELETE, CALL))
    if TARGET in fields:
        path = fields[TARGET]
        require(0 < len(path) <= 1024 and path.startswith(b"/"))
        if path != b"/":
            for segment in path[1:].split(b"/"):
                require(segment not in (b".", b"..") and re.fullmatch(rb"[A-Za-z0-9._-]{1,63}", segment))
    body = raw[end:]
    if FORMAT not in fields:
        require(not body)
    else:
        fmt = fields[FORMAT][0]
        require(fmt in (1, 2, 3), UNSUPPORTED)
        if fmt == 2:
            require(not body.startswith(b"\xef\xbb\xbf"))
            try:
                body.decode("utf-8")
            except UnicodeError as exc:
                raise Invalid() from exc
        elif fmt == 3:
            validate_json(body)
    return Message(code, fields, body)


def paired(req, res, original=None):
    """若有原始请求，进一步检查引用中未携带的 Match 条件。"""
    if res.code >= MALFORMED:
        require(req.code != READ or res.code not in (CONFLICT, EARLY, EXPIRED))
        return
    if req.code == CHECK and res.code == UNSEEN:
        return
    ref = req.code in (CHECK, SEAL)
    method = int.from_bytes(req.fields[REF][:2], "big") if ref else req.code
    allowed = {
        READ: {VALUE, MISSING}, PUT: {STORED, REJECTED, SEALED},
        DELETE: {REMOVED, REJECTED, SEALED}, CALL: {RESULT, REJECTED, SEALED},
    }[method]
    unknown = ref and original is None
    match = MATCH in (original or req).fields
    if method in (PUT, DELETE) and (unknown or match):
        allowed.add(STALE)
    if method == DELETE and (unknown or not match):
        allowed.add(MISSING)
    require(res.code in allowed)
