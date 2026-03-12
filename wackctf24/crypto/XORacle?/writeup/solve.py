import itertools
import string
from base64 import b64decode, b64encode
from pwn import *

def get_potential_key_bytes(byt, i, enc_flag_bytes, known, keybytes):
    known1 = known.pop()
    guess = byt ^ known1
    for e in enc_flag_bytes:
        if guess ^ e in known:
            known.remove(guess ^ e)
    if len(known) == 0:
        keybytes[i].append(guess)

#p = process(["python3", "../dev/task.py"])
p = remote("ctf.wackattack.eu", 5009)

#context.log_level="debug"
known = b"wack{}"

p.recvuntil(b"ct: ")
ct = p.recvline()[:-1]
ct = b64decode(ct)
ct_len = len(ct)
done = False
payload = b""
respose = b""
while not done:
    p.recvuntil(b">")
    payload = os.urandom(ct_len)
    p.sendline(b64encode(payload))
    respose = p.recvline()[:-1]
    done = b"No " not in respose

payload = [e for e in payload]

all_enc_flag_bytes = []
print("Step one Done")
for i in range(ct_len):
    enc_flag_bytes = []
    org = payload[i]
    for byt in range(256):
        payload[i] = byt
        p.recvuntil(b">")
        p.sendline(b64encode(bytes(payload)))
        respose = p.recvline()[:-1]
        if b"flag" in respose:
            enc_flag_bytes.append(byt)
    payload[i] = org
    all_enc_flag_bytes.append(enc_flag_bytes)
p.close()
print("Step two Done")
keybytes = [[] for _ in range(ct_len)]
for i, enc_flag_bytes in enumerate(all_enc_flag_bytes):
    for byt in enc_flag_bytes:
        get_potential_key_bytes(
            byt,
            i,
            enc_flag_bytes,
            [e for e in known],
            keybytes
        )
print("Step three Done")
flag = ""
for keybyteset in itertools.product(*keybytes):
    for i,j in zip(ct, keybyteset):
        flag += chr(i^j)
    if all([i in string.ascii_letters+string.digits+"{@_}" for i in flag]):
        print(flag)
