"""Минимальный SNMP v1/v2c клиент (BER вручную, только stdlib)."""
import random
import socket

CTX_TAGS = {0x80, 0x81, 0x82, 0x83}  # noSuchObject / noSuchInstance / endOfMibView


class SnmpError(Exception):
    pass


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, payload):
    return bytes([tag]) + _len(len(payload)) + payload


def _int(v):
    if v == 0:
        body = b"\x00"
    elif v > 0:
        body = v.to_bytes((v.bit_length() // 8) + 1, "big")
        if body[0] == 0:
            body = body[1:]
    else:
        n = (v.bit_length() // 8) + 1
        body = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "big")
    return _tlv(0x02, body)


def _oid(text):
    parts = [int(x) for x in text.strip(".").split(".")]
    if len(parts) < 2:
        raise SnmpError(f"bad oid: {text}")
    body = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        out = [p & 0x7F]
        p >>= 7
        while p:
            out.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(out)
    return _tlv(0x06, bytes(body))


def _vblist(varbinds):
    items = b""
    for oid, tag, val in varbinds:
        value = b"\x05\x00" if tag is None else _tlv(tag, val)
        items += _tlv(0x30, _oid(oid) + value)
    return _tlv(0x30, items)


def _read_tlv(buf, off):
    tag = buf[off]
    off += 1
    ln = buf[off]
    off += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    return tag, buf[off:off + ln], off + ln


def _decode_oid(b):
    if not b:
        return ""
    first = b[0]
    vals = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    i, cur = 1, 0
    while i < len(b):
        cur = (cur << 7) | (b[i] & 0x7F)
        if not (b[i] & 0x80):
            vals.append(cur)
            cur = 0
        i += 1
    return ".".join(map(str, vals))


def parse_response(data):
    _, body, _ = _read_tlv(data, 0)           # SEQUENCE message -> тело
    o = 0
    _, _, o = _read_tlv(body, o)              # INTEGER version
    _, _, o = _read_tlv(body, o)              # OCTET STRING community
    pdu_tag, pdu, _ = _read_tlv(body, o)      # PDU
    o = 0
    _, _, o = _read_tlv(pdu, o)               # request-id
    _, es_b, o = _read_tlv(pdu, o)            # error-status
    err = int.from_bytes(es_b, "big") if es_b else 0
    _, _, o = _read_tlv(pdu, o)               # error-index
    _, vbs, o = _read_tlv(pdu, o)             # varbind SEQUENCE
    out, q = [], 0
    while q < len(vbs):
        _, vb, q = _read_tlv(vbs, q)
        t, body, r = _read_tlv(vb, 0)
        oid = _decode_oid(body)
        vtag, val, _ = _read_tlv(vb, r)
        out.append((oid, vtag, val))
    return pdu_tag, err, out


def request(ip, community, pdu_tag, varbinds, version=1, timeout=2.0, retries=2):
    """version: 0 = v1, 1 = v2c."""
    rid = random.randint(1, 0x7FFFFFFF)
    pdu = _tlv(pdu_tag, _int(rid) + _int(0) + _int(0) + _vblist(varbinds))
    msg = _tlv(0x30, _int(version) + _tlv(0x04, community.encode()) + pdu)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    last = None
    try:
        for _ in range(retries + 1):
            sock.sendto(msg, (ip, 161))
            try:
                data, _ = sock.recvfrom(65535)
                return parse_response(data)
            except socket.timeout as e:
                last = e
    finally:
        sock.close()
    raise SnmpError(f"snmp timeout ({last})")


def get(ip, community, oids, **kw):
    _, err, vbs = request(ip, community, 0xA0, [(o, None, None) for o in oids], **kw)
    return err, vbs


def getnext(ip, community, oid, **kw):
    return request(ip, community, 0xA1, [(oid, None, None)], **kw)


def setv(ip, community, oid, tag, val, **kw):
    return request(ip, community, 0xA3, [(oid, tag, val)], **kw)


def walk(ip, community, root, max_rows=256, timeout=2.0):
    rows, cur = [], root
    while len(rows) < max_rows:
        try:
            _, err, vbs = getnext(ip, community, cur, timeout=timeout)
        except SnmpError:
            break
        if err or not vbs:
            break
        oid, tag, val = vbs[0]
        if not (oid == root or oid.startswith(root + ".")):
            break
        if tag in CTX_TAGS or (tag == 0x05 and not val):
            break
        rows.append((oid, tag, val))
        cur = oid
    return rows


def s(val):
    return val.decode("latin-1", "replace")


def num(val):
    return int.from_bytes(val, "big") if val else 0
