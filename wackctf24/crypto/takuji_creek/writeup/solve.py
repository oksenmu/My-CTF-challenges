from pwn import *
from Crypto.Util.number import  bytes_to_long, long_to_bytes
from extend_mt19937_predictor import ExtendMT19937Predictor
import ast

predictor = ExtendMT19937Predictor()
#p = process(["/bin/python3", "../dev/task.py"])
p = remote("ctf.wackattack.eu", 5027)

known_pt = long_to_bytes(2**19963)

p.recvuntil(b"> ")
p.sendline(b"1")
p.recvuntil(b": ")
p.sendline(known_pt)
enc_known_pt = p.recvline()[:-1].decode()
enc_known_pt = bytes_to_long(ast.literal_eval(enc_known_pt))
p.recvuntil(b"> ")
p.sendline(b"2")
enc_flag = p.recvline()[:-1].decode()
enc_flag = bytes_to_long(ast.literal_eval(enc_flag))
p.close()

bits = []
flag_bits = []

while enc_known_pt != 0:
    bits.append(enc_known_pt & 2**32-1)
    enc_known_pt = enc_known_pt >> 32

while enc_flag != 0:
    flag_bits.append(enc_flag & 2**32-1)
    enc_flag = enc_flag >> 32

for b in bits[::-1]:
    predictor.setrandbits(b, 32)

key = []
for _ in flag_bits:
    key.insert(0,predictor.predict_getrandbits(32))


print(b"".join([long_to_bytes(a ^ b) for a,b in zip(key,flag_bits)]))
