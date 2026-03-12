# Kocher’s timing attack
# Inspiration for the challange was taken from
# https://github.com/lorenzopalloni/timing-attacks/tree/main

from pwn import *
from fastecdsa.curve import P192
from fastecdsa.point import Point
from curve_parameters import gx, gy, n
import numpy as np
import secrets

G = Point(gx, gy, curve=P192)

#io = process("../dev/task.py")
io = remote("ctf.wackattack.eu", 5029)
#io = remote("localhost", 5017)


def compute_T(s_i):
    io.sendlineafter(b"> ", b"2")
    io.sendlineafter(b"x: ", str(s_i.x).encode())
    io.sendlineafter(b"y: ", str(s_i.y).encode())
    io.recvuntil(b" = ")
    time = int(io.recvline().strip())
    return time

def compute_T_try(s_i, secret_bits):
    io.sendlineafter(b"> ", b"3")
    io.sendlineafter(b"x: ", str(s_i.x).encode())
    io.sendlineafter(b"y: ", str(s_i.y).encode())
    io.sendlineafter(b"> ", str(int(secret_bits, 2)).encode())
    io.recvuntil(b" = ")
    time = int(io.recvline().strip())
    return time

def compute_T_bulk_try(s, secret_bits):
    io.sendlineafter(b"> ", b"4")
    io.sendlineafter(b"_n: ", s.encode())
    io.sendlineafter(b"> ", str(int(secret_bits, 2)).encode())
    io.recvuntil(b" = ")
    time = int
    out = io.recvuntil(b"]").strip()
    time = np.array([int(v.strip()[:-1]) for i, v in enumerate(out[1:-1].split(b",")) if i%2==1])
    return time

def compute_T_bulk(s):
    print(len(s.split(",")))
    io.sendlineafter(b"> ", b"5")
    io.sendlineafter(b"_n: ", s.encode())
    io.recvuntil(b" = ")
    time = int
    out = io.recvuntil(b"]").strip()
    time = np.array([int(v.strip()[:-1]) for i, v in enumerate(out[1:-1].split(b",")) if i%2==1])
    print(len(time))
    return time

def guess_secret(secret):
    io.sendlineafter(b"> ", b"1")
    io.sendlineafter(b"secret: ", str(secret).encode())
    return io.recvall().decode()

guess = "1"
bit_len = len(bin(n)[2:])

work = list(map(int, np.logspace(4., 2.5, bit_len - 1)))
sd = [secrets.randbelow(n-1)+1 for _ in range(work[0])]
sp = []
for i in range(len(sd)):
    if i%400 == 0:
        print(f"Generating points {int((i/len(sd))*100)}% done")
    sp.append(G*sd[i])

io.recvuntil(b"x: ")
alice_x = int(io.recvline().strip())
io.recvuntil(b"y: ")
alice_y = int(io.recvline().strip())

out = ";".join(f"{p.x},{p.y}" for p in sp)
T = compute_T_bulk(out)

for i in range(1,bit_len):
    print(f"Testing with bit_{i} = 0")
    out = ";".join(f"{p.x},{p.y}" for p in sp[:work[i]])
    T_try1 = compute_T_bulk_try(out, guess + "0")
    std1 = np.std(T[:work[i]]-T_try1)

    print(f"Testing with bit_{i} = 1")
    T_try2 = compute_T_bulk_try(out, guess + "1")
    std2 = np.std(T[:work[i]]-T_try2)

    if std1 < std2:
        guess += "0"
    else:
        guess += "1"

    if len(guess) == 64:
        break

alice_secret_key = int(guess, 2)
print(guess)
flag = guess_secret(guess)
print(flag)

