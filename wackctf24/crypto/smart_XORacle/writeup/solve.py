from base64 import b64decode, b64encode
from Crypto.Util.number import bytes_to_long, long_to_bytes
from pwn import *

#p = process(["python3", "../dev/task.py"])
p = remote("ctf.wackattack.eu", 5008)

#context.log_level = 'debug'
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
p.close()
respose_ct = respose.split(b" ")[1]
respose_ct = b64decode(respose_ct)
flag = long_to_bytes(bytes_to_long(respose_ct) ^ bytes_to_long(ct) ^ bytes_to_long(payload))
print(flag)
