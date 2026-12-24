# <wtl> project: wtlwireless | file: tests/oracle.py | author: watchthelight </wtl>
# Independent oracle for the MtkCrypto tests: the same values computed with Python's hashlib / hmac, so the C
# implementation is checked against a second implementation as well as against the published vectors.
# Run: python3 -I tests/oracle.py   (prints name hexvalue lines; tests/run.sh compares them with the C output)
import hashlib
import hmac


def prf(k, label, data, nbytes):
    out = b''
    i = 0
    while len(out) < nbytes:
        out += hmac.new(k, label + b'\0' + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:nbytes]


print("prf1", prf(b'\x0b' * 20, b'prefix', b'Hi There', 24).hex())
print("prf2", prf(b'Jefe', b'prefix-2', b'what do ya want for nothing?', 32).hex())
print("prf3", prf(b'\xaa' * 80, b'prefix-3', b'Test Using Larger Than Block-Size Key - Hash Key First', 48).hex())
print("psk1", hashlib.pbkdf2_hmac('sha1', b'password', b'IEEE', 4096, 32).hex())
print("psk2", hashlib.pbkdf2_hmac('sha1', b'ThisIsAPassword', b'ThisIsASSID', 4096, 32).hex())
pmk = bytes(range(32))
aa = bytes.fromhex('020000000001')
spa = bytes.fromhex('020000000002')
an = bytes((i * 7) & 255 for i in range(32))
sn = bytes((i * 13 + 5) & 255 for i in range(32))
d = min(aa, spa) + max(aa, spa) + min(an, sn) + max(an, sn)
print("ptk", prf(pmk, b'Pairwise key expansion', d, 48).hex())
f = bytearray((i * 3 + 1) & 255 for i in range(121))
f[81:97] = b'\0' * 16
print("mic", hmac.new(bytes(range(16)), bytes(f), hashlib.sha1).digest()[:16].hex())

# --- WPA3-SAE / SHA-256 / P-256 oracle (independent pure-Python IEEE 802.11-2020) ---

def kdf_sha256(key, label, ctx, nbytes):
    out = b''
    i = 1
    bits = (nbytes * 8).to_bytes(2, 'little')
    while len(out) < nbytes:
        out += hmac.new(key, i.to_bytes(2, 'little') + label + ctx + bits, hashlib.sha256).digest()
        i += 1
    return out[:nbytes]

print("ptk_sha256", kdf_sha256(pmk, b'Pairwise key expansion', d, 48).hex())

P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_A = (P256_P - 3)
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
P256_R = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551

def ec_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, P256_P - 2, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P256_P - 2, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)

def ec_mul(k, P):
    R = None
    Q = P
    while k:
        if k & 1:
            R = ec_add(R, Q)
        Q = ec_add(Q, Q)
        k >>= 1
    return R

def sswu_p256(u_bytes):
    u = int.from_bytes(u_bytes, 'big') % P256_P
    Z = P256_P - 10
    m = (Z * Z * pow(u, 4, P256_P) + Z * u * u) % P256_P
    if m == 0:
        x1 = (P256_B * pow(Z * P256_A % P256_P, P256_P - 2, P256_P)) % P256_P
    else:
        t = pow(m, P256_P - 2, P256_P)
        x1 = ((-P256_B) * pow(P256_A, P256_P - 2, P256_P) * (1 + t)) % P256_P
    gx1 = (pow(x1, 3, P256_P) + P256_A * x1 + P256_B) % P256_P
    x2 = (Z * u * u * x1) % P256_P
    gx2 = (pow(x2, 3, P256_P) + P256_A * x2 + P256_B) % P256_P
    if pow(gx1, (P256_P - 1) // 2, P256_P) in (0, 1):
        x, gx = x1, gx1
    else:
        x, gx = x2, gx2
    y = pow(gx, (P256_P + 1) // 4, P256_P)
    if (y & 1) != (u & 1):
        y = (P256_P - y) % P256_P
    return (x, y)

def hkdf_expand(prk, info, length):
    out, t, c = b'', b'', 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        out += t
        c += 1
    return out[:length]

def sae_pwe_h2e(pw, ssid, mac_a, mac_b):
    seed = hmac.new(ssid, pw, hashlib.sha256).digest()
    u1 = hkdf_expand(seed, b'SAE Hash to Element u1 P1', 48)
    u2 = hkdf_expand(seed, b'SAE Hash to Element u2 P2', 48)
    pt = ec_add(sswu_p256(u1), sswu_p256(u2))
    macs = max(mac_a, mac_b) + min(mac_a, mac_b)
    val = int.from_bytes(hmac.new(b'\0' * 32, macs, hashlib.sha256).digest(), 'big')
    val = (val % (P256_R - 1)) + 1
    pwe = ec_mul(val, pt)
    return b'\x04' + pwe[0].to_bytes(32, 'big') + pwe[1].to_bytes(32, 'big')

def sae_pwe_hnp(pw, mac_a, mac_b):
    macs = max(mac_a, mac_b) + min(mac_a, mac_b)
    p_bytes = P256_P.to_bytes(32, 'big')
    for ctr in range(1, 41):
        seed = hmac.new(macs, pw + bytes([ctr]), hashlib.sha256).digest()
        x = int.from_bytes(kdf_sha256(seed, b'SAE Hunting and Pecking', p_bytes, 32), 'big')
        if x >= P256_P:
            continue
        gx = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
        y = pow(gx, (P256_P + 1) // 4, P256_P)
        if (y * y) % P256_P == gx:
            if (y & 1) != (seed[-1] & 1):
                y = (P256_P - y) % P256_P
            return b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    raise RuntimeError("HnP failed")

sae_aa = bytes.fromhex('021122334455')
sae_spa = bytes.fromhex('020079250001')
print("sae_pwe_h2e", sae_pwe_h2e(b'correct horse', b'yc811', sae_spa, sae_aa).hex())
print("sae_pwe_hnp", sae_pwe_hnp(b'correct horse', sae_spa, sae_aa).hex())
