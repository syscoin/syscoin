#!/usr/bin/env python3
"""Independent deterministic vector for the experimental scheduled WOTS profile."""
import hashlib
import hmac

PROFILE = b"SYS-HIDDEN-SLOT-WOTS-SHA256-OUTER-V1"
MASTER, GENESIS, OPERATOR, TREE = [bytes([i]) * 32 for i in [0x11, 0x22, 0x33, 0x44]]
EPOCH = GENESIS + OPERATOR + TREE + (7).to_bytes(4, "little") + (860).to_bytes(4, "little")
OUTER, MESSAGE = bytes([0x55]) * 32, bytes([0x66]) * 32


def le(value):
    return value.to_bytes(4, "little")


def slot_ctx(slot):
    return EPOCH + le(slot) + bytes([1 if slot < 231 else 2 if slot < 235 else 3])


def tagged(tag, payload, key=None, n=32):
    msg = PROFILE + bytes([tag]) + payload
    return (hashlib.sha256(msg).digest() if key is None else hmac.digest(key, msg, "sha256"))[:n]


def address(kind, slot, chain=0, step=0):
    return bytes(9) + bytes([kind]) + b"".join(i.to_bytes(4, "big") for i in (slot, chain, step))


def wt(seed, addr, payload):
    return hashlib.sha256(seed + bytes(48) + addr + payload).digest()[:16]


def secrets(slot):
    ctx = slot_ctx(slot)
    return [tagged(t, ctx, MASTER, 16) for t in (1, 2, 3)]


def walk(seed, slot, steps):
    sec = secrets(slot)[0]
    result = []
    for chain, count in enumerate(steps):
        value = wt(seed, address(5, slot, chain), sec)
        for step in range(count):
            value = wt(seed, address(0, slot, chain, step), value)
        result.append(value)
    return b"".join(result)


def leaf(slot):
    if slot >= 235:
        return tagged(7, slot_ctx(slot))
    seed = secrets(slot)[1]
    pk = wt(seed, address(1, slot), walk(seed, slot, [15] * 35))
    return tagged(6, slot_ctx(slot) + seed + pk)


def sign(slot):
    _, seed, rk = secrets(slot)
    r = tagged(4, OUTER + slot_ctx(slot) + seed + MESSAGE, rk, 16)
    m = tagged(5, OUTER + slot_ctx(slot) + seed + r + MESSAGE, n=16)
    digits = [digit for b in m for digit in (b >> 4, b & 15)]
    c = 480 - sum(digits)
    return r + walk(seed, slot, digits + [c >> 8, (c >> 4) & 15, c & 15]) + seed


def main():
    nodes = [leaf(slot) for slot in range(256)]
    for level in range(1, 9):
        nodes = [tagged(8 if level == 1 else 9,
                        EPOCH + (b"" if level == 1 else le(level)) + le(i // 2)
                        + nodes[i] + nodes[i + 1])
                 for i in range(0, len(nodes), 2)]
    body = sign(233)
    assert len(body) == 592
    for label, value in [("root", nodes[0]), ("leaf234", leaf(234)),
                         ("body233_sha256", hashlib.sha256(body).digest())]:
        print(label, value.hex())


if __name__ == "__main__":
    main()
