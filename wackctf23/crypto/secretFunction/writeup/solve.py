from pwn import *

#p = process("../dev/task.py")
p = remote("localhost", 1025)

c = p.recvuntil(b"\n").split(b":")[1][1:-1]

k = len(c)//2
payload = c[k:len(c)]+c[0:k]

for i in range(1, 256):
    text = p.recvuntil(b">")
    p.sendline(payload)
    text = p.recvuntil(b">")
    p.sendline(str(i).encode())
    text = p.recvuntil(b">")
    p.sendline(str(256-7).encode())
    flag = p.recvuntil(b"\n")
    try:
        flag = bytearray.fromhex(flag.decode()).decode()
        k = len(flag)//2
        flag = flag[k:len(flag)]+flag[0:k]
        print(flag)
    except:
        pass
p.close()
