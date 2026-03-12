from base64 import b64decode
from pwn import *

#p = process(["python3", "../dev/task.py"])
p = remote("ctf.wackattack.eu", 5007)

#context.log_level = 'debug'
p.recvuntil(b"ct: ")
ct = p.recvline()[:-1]
p.recvuntil(b">")
p.sendline(ct)
p.recvuntil(b"ct: ")
flag = p.recvline()[:-1].decode()
p.close()
print(flag)
print(b64decode(flag))
