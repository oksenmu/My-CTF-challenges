from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor
from Crypto.Util.number import long_to_bytes
from pwn import *

#p = process("../dev/task.py")
p = remote("ctf.wackattack.eu", 5016)

out = b""
for i in range(2**64):
    p.sendlineafter(b"> ", b"CTR")
    p.sendlineafter(b"> ", b"flag".hex().encode())
    p.recvuntil(b"nonce: ")
    nonce = bytes.fromhex(p.recvline().strip().decode())
    p.recvuntil(b"output: ")
    enc_flag = bytes.fromhex(p.recvline().strip().decode())
    enc_flag_blocks = [
        enc_flag[j:j+AES.block_size]
        for j in range(0, len(enc_flag), AES.block_size)
    ]
    p.sendlineafter(b"> ", b"CFB")
    cfb_payload = b"\x00"*16
    p.sendlineafter(b"> ", cfb_payload.hex().encode())
    p.recvuntil(b"output: ")
    cfb_output = bytes.fromhex(p.recvline().strip().decode())
    cfb_blocks = [
        cfb_output[j:j+AES.block_size]
        for j in range(0, len(cfb_output), AES.block_size)
    ]
    ctr_input = nonce + long_to_bytes(i, 4)
    cbc_payload = b"\x00"*16 + strxor(cfb_blocks[0], ctr_input)
    p.sendlineafter(b"> ", b"CBC")
    p.sendlineafter(b"> ", cbc_payload.hex().encode())
    p.recvuntil(b"output: ")
    cbc_output = bytes.fromhex(p.recvline().strip().decode())
    cbc_blocks = [
        cbc_output[j:j+AES.block_size]
        for j in range(0, len(cbc_output), AES.block_size)
    ]
    out += strxor(enc_flag_blocks[i], cbc_blocks[1])
    if b"}" in out: break
    
print(out)
