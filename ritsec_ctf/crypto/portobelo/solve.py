#!/usr/bin/env python3
import socket
import json
import base64
import hashlib
from Crypto.Cipher import AES

HOST = "portobelo.ctf.ritsec.club"
PORT = 1337

PARAMS_B64 = "eyJwIjogIjQ3NDcwNTg5NDIzMDgxODc3MjI4Njk2ODQwMDA1MTg1OTE1Nzk5NzQwNTM4NjA5NDg3MTE2MDAwODgyODQ2NDYzMjI0NzYxMTc2MTY4NzAwNDgzMTkyMTYwMTczMTkxODMyMzkxNzU2NjQxMzIzODk3NDkyOTA1NjIwNzQ2Mjc2NTc3ODAxOTIxNTQ4NzUyOTczMzYxMDM3NjE1OSIsICJwcmltZXMiOiBbMywgNSwgNywgMTEsIDEzLCAxNywgMTksIDIzLCAyOSwgMzEsIDM3LCA0MSwgNDMsIDQ3LCA1MywgNTksIDYxLCA2NywgNzEsIDczLCA3OSwgODMsIDg5LCA5NywgMTAxLCAxMDMsIDEwNywgMTA5LCAxMTMsIDEyNywgMTMxLCAxMzcsIDEzOSwgMTQ5LCAxNTEsIDE1NywgMTYzLCAxNjcsIDE3MywgMTc5LCAxODEsIDE5MSwgMTkzLCAxOTcsIDE5OSwgMjExLCAyMjMsIDIyNywgMjI5LCAyMzMsIDIzOSwgMjQxLCAyNTEsIDI1NywgMjYzLCAyNjksIDI3MSwgMjc3LCAyODEsIDI4MywgMjkzLCAzMDcsIDMxMSwgMzEzLCAzMTcsIDMzMSwgMzM3LCAzNDcsIDM0OSwgMzUzLCAzNTksIDM2NywgMzczLCA1MDNdLCAiYmFzZV9jdXJ2ZV9BIjogMCwgImlzb19jaGFsbGVuZ2VfQSI6ICIyMjI5NTU5NzY2MDUyMzY2MzA5NzE3NzIxODYzNTkyOTgzMjQwNTQ3ODg1MjM4NjYyNzU1NTQ1MjIwMzA2OTQ5NjgxOTQ1NzcxNDIxMTQwNDY5NTA1MjAzOTYzNTY3MzgzNDUwMzk5NTEwNDE1OTYzNjQyODE4MjAwODM1MDE0MzU0MDM3MzM1MDU3MzUzNzMyNjgxMjk4NjA1MCIsICJncjQ4X3BvbHkiOiBbMSwgMSwgMCwgMSwgMSwgMCwgMCwgMCwgMV0sICJncjQ4X2dlbmVyYXRvciI6IFswLCAxLCAwLCAwLCAwLCAwLCAwLCAwXX0="
FLAG_CT_HEX = "af9621ff6f2ea14616f3ec498d5f35ef59e96556b793322546a9d530f80a25de86e35be18fb84247"
FLAG_NONCE_HEX = "79bda4ce6771c5b698501d13"
FLAG_TAG_HEX = "a101b587f1b2829fe6dd581b3eea3b44"

pub = json.loads(base64.b64decode(PARAMS_B64))
p = int(pub["p"])
primes = pub["primes"]
gr48_poly = pub["gr48_poly"]
gr48_gen = pub["gr48_generator"]

flag_ct = bytes.fromhex(FLAG_CT_HEX)
flag_nonce = bytes.fromhex(FLAG_NONCE_HEX)
flag_tag = bytes.fromhex(FLAG_TAG_HEX)

def recv_until_ready(sock):
    data = b""
    while b"READY\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.decode(errors="replace")

def recv_line(sock):
    line = b""
    while not line.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("connection closed")
        line += chunk
    return line.decode(errors="replace").strip()

def query_trace(sock, A):
    sock.sendall(f"QUERY {A}\n".encode())
    s = recv_line(sock)
    if not s.startswith("RESULT "):
        raise RuntimeError(f"unexpected response: {s}")
    _, j_inv, ops_count, trace_val = s.split()
    return int(j_inv), int(ops_count), int(trace_val)

def interpolate_vandermonde(xs, ys, mod):
    n = len(xs)
    mat = [[pow(xs[r], c, mod) for c in range(n)] + [ys[r] % mod] for r in range(n)]

    row = 0
    for col in range(n):
        piv = None
        for r in range(row, n):
            if mat[r][col] % mod != 0:
                piv = r
                break
        if piv is None:
            continue

        mat[row], mat[piv] = mat[piv], mat[row]
        inv = pow(mat[row][col], -1, mod)

        for j in range(col, n + 1):
            mat[row][j] = (mat[row][j] * inv) % mod

        for r in range(n):
            if r != row and mat[r][col] % mod != 0:
                fac = mat[r][col]
                for j in range(col, n + 1):
                    mat[r][j] = (mat[r][j] - fac * mat[row][j]) % mod

        row += 1
        if row == n:
            break

    return [mat[i][n] % mod for i in range(n)]

def to_signed(x, mod):
    return x - mod if x > mod // 2 else x

def mul(a, b, poly):
    deg = 8
    prod = [0] * (2 * deg - 1)
    for i in range(deg):
        for j in range(deg):
            prod[i + j] = (prod[i + j] + a[i] * b[j]) % 4

    for d in range(2 * deg - 2, deg - 1, -1):
        if prod[d] != 0:
            coeff = prod[d]
            for k in range(deg + 1):
                prod[d - deg + k] = (prod[d - deg + k] - coeff * poly[k]) % 4
            prod[d] = 0

    return prod[:deg]

def kdf(secret_key, poly_coeffs, gen_coeffs):
    sk_bytes = bytes([e + 127 for e in secret_key])

    h = hashlib.shake_256(sk_bytes)
    state_bytes = h.digest(136)

    mixed = bytearray()
    for off in range(0, len(state_bytes), 8):
        block = state_bytes[off:off + 8]
        if len(block) < 8:
            block += bytes(8 - len(block))

        elem = [int(b) % 4 for b in block]
        product = mul(elem, gen_coeffs, poly_coeffs)
        mixed.extend(bytes(c % 256 for c in product))

    squeeze = h.digest(32)
    derived = hashlib.shake_256(bytes(mixed)).digest(32)
    return bytes(a ^ b for a, b in zip(derived, squeeze))

def try_decrypt(secret_key):
    key = kdf(secret_key, gr48_poly, gr48_gen)
    cipher = AES.new(key, AES.MODE_GCM, nonce=flag_nonce)
    return cipher.decrypt_and_verify(flag_ct, flag_tag)

def main():
    print("[*] connecting...", flush=True)

    xs = [0, 1] + list(range(3, 75))   # 74 points total
    ys = []
    ops_count = None

    with socket.create_connection((HOST, PORT)) as sock:
        recv_until_ready(sock)

        for idx, A in enumerate(xs, 1):
            _, oc, t = query_trace(sock, A)
            ys.append(t)
            if ops_count is None:
                ops_count = oc
            if idx % 10 == 0 or idx == len(xs):
                print(f"[*] got {idx}/{len(xs)} samples", flush=True)

    print("[*] interpolating...", flush=True)
    coeffs_mod = interpolate_vandermonde(xs, ys, p)
    coeffs = [to_signed(c, p) for c in coeffs_mod]

    print("[+] coefficients =", coeffs)

    known_abs_sum = sum(abs(c) for c in coeffs)
    missing_mag = ops_count - known_abs_sum
    zero_positions = [i for i, c in enumerate(coeffs) if c == 0]

    print("[+] ops_count =", ops_count)
    print("[+] known abs sum =", known_abs_sum)
    print("[+] missing magnitude =", missing_mag)
    print("[+] zero positions =", zero_positions)

    for idx in zero_positions:
        for val in (-missing_mag, missing_mag):
            candidate = coeffs[:]
            candidate[idx] = val
            try:
                pt = try_decrypt(candidate)
                print("[+] poisoned index =", idx)
                print("[+] missing value =", val)
                print("[+] secret key =", candidate)
                print("[+] FLAG =", pt.decode())
                return
            except Exception:
                pass

    print("[-] no candidate decrypted")

if __name__ == "__main__":
    main()
