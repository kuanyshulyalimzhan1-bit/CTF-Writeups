import socket

HOST = "backpack-t32vei5w.alfactf.ru"
PORT = 30034
PASS = "W73QTfjztoOgErihSZwGRQ"
NAME = "p"

def recv_until(s, marker=b"backpack> "):
    data = b""
    while marker not in data:
        data += s.recv(4096)
    return data

def auth():
    s = socket.create_connection((HOST, PORT))
    banner = s.recv(4096)
    print(banner.decode(errors="ignore"))
    s.sendall((PASS + "\n").encode())
    print(recv_until(s).decode(errors="ignore"))
    return s

def cmd(s, c):
    s.sendall(c.encode() + b"\n")
    return recv_until(s)

def put(s, name, data):
    s.sendall(f"put {name} {len(data)}\n".encode() + data)
    return recv_until(s)

def putraw(s, data):
    s.sendall(f"put-raw {len(data)}\n".encode() + data)
    return recv_until(s)

def getraw(s, name):
    s.sendall(f"get-raw {name}\n".encode())
    line = b""
    while not line.endswith(b"\n"):
        line += s.recv(1)

    if not line.startswith(b"OK "):
        raise Exception(line + recv_until(s))

    n = int(line.split()[1])
    data = b""
    while len(data) < n:
        data += s.recv(n - len(data))

    recv_until(s)
    return data

def get(s, name):
    s.sendall(f"get {name}\n".encode())
    return recv_until(s)

def rm(s, name):
    s.sendall(f"rm {name}\n".encode())
    return recv_until(s)

s = auth()

print(cmd(s, "ls").decode(errors="ignore"))

flag_ct = getraw(s, "unknown_file_1")
print("[+] encrypted flag:", flag_ct.hex())

put(s, NAME, b"A")
prefix_ct = getraw(s, NAME)
rm(s, NAME)

prefix = prefix_ct[:48]

def oracle(test_ct):
    r = putraw(s, test_ct)

    if b"uploaded: p" not in r:
        return False

    r = get(s, NAME)
    ok = b"failed to decrypt" not in r

    rm(s, NAME)
    return ok

def recover_block(prev, cur):
    inter = bytearray(16)
    plain = bytearray(16)
    fake = bytearray(16)

    for pad in range(1, 17):
        i = 16 - pad

        for j in range(i + 1, 16):
            fake[j] = inter[j] ^ pad

        for guess in range(256):
            fake[i] = guess
            test = prefix + bytes(fake) + cur

            if oracle(test):
                inter[i] = guess ^ pad
                plain[i] = inter[i] ^ prev[i]
                print(f"[+] byte {i}: {plain[i]:02x} {chr(plain[i]) if 32 <= plain[i] <= 126 else '.'}")
                break
        else:
            raise Exception("byte not found")

    return bytes(plain)

blocks = [flag_ct[i:i+16] for i in range(0, len(flag_ct), 16)]

pt = b""
for i in range(1, len(blocks)):
    print(f"[+] recovering block {i}")
    pt += recover_block(blocks[i-1], blocks[i])
    print("[+] plaintext so far:", pt)

print("\nFLAG / PLAINTEXT:")
print(pt)
print(pt.decode(errors="ignore"))
