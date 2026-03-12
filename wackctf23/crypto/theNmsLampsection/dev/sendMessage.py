from pwn import *
from sign import lamport_sign

messages = ["Test", "wow!", "Take_that_quantum!", "wack", "hackerman"]
p = remote("10.20.30.2", 1234)

for i in messages:
    p.recvuntil(b">")
    p.send((lamport_sign("echo " + i)).encode() + b"\n")
    answer = p.recvline()
    print(answer)
    sleep(10)
