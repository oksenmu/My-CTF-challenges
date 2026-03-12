from pwn import *
from Crypto.Util.strxor import strxor

io = process(["python3", "../CBCBC/cbcbc.py"])
io.recvuntil(b": ")
enc_flag = bytes.fromhex(io.recvline().strip().decode())
iv_1 = enc_flag[:16]
goal = b"echo "
new_iv_1 = strxor(strxor(iv_1[:5], b"wack{"), goal) + iv_1[5:]#}
new_enc_flag = new_iv_1 + enc_flag[16:]
io.sendlineafter(b">", new_enc_flag.hex().encode())
io.interactive()

