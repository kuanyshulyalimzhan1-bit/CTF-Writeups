import socket
import ssl
from PIL import Image
import io

HOST = "meow.sylvie.fyi"
PORT = 443
PATH = "/static/ritsec_catgirl.png"

REQ = (
    f"GET {PATH} HTTP/1.1\r\n"
    f"Host: {HOST}\r\n"
    f"Connection: close\r\n"
    f"\r\n"
).encode()

ctx = ssl.create_default_context()
s = ctx.wrap_socket(socket.socket(socket.AF_INET, socket.SOCK_STREAM), server_hostname=HOST)
s.connect((HOST, PORT))
s.sendall(REQ)

data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
s.close()

body = data[data.index(b"\r\n\r\n") + 4:]

png_start = body.index(b"\x89PNG")
png = body[png_start:]

with open("ritsec_catgirl.png", "wb") as f:
    f.write(png)

img = Image.open(io.BytesIO(png))

coords = [
    (139, 766), (136, 759), (177, 440), (95, 810), (154, 479),
    (136, 758), (179, 439), (95, 808), (158, 456), (136, 758),
    (191, 551), (99, 796), (159, 522), (136, 758), (152, 485),
    (155, 458), (99, 796), (95, 809), (136, 758), (95, 808),
    (159, 522), (136, 758), (179, 439), (95, 808), (158, 456),
    (191, 551), (136, 758), (155, 458), (95, 808), (159, 512),
    (95, 809), (136, 758), (179, 439), (95, 808), (158, 456),
    (136, 758), (159, 512), (155, 458), (95, 808), (158, 456),
    (190, 496), (153, 479), (136, 758), (195, 443), (99, 796),
    (156, 456), (94, 810), (136, 758), (153, 470), (94, 810),
    (152, 485), (152, 485), (161, 450), (191, 551), (136, 758),
    (153, 479), (94, 810), (154, 463), (154, 464), (159, 512),
    (95, 810), (158, 521), (159, 522), (97, 786), (233, 533),
]

flag = "".join(chr(img.getpixel((x, y))[0] ^ img.getpixel((x, y))[1] ^ img.getpixel((x, y))[2]) for x, y in coords)

print(flag)
