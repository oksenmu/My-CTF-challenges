from pwn import *
from copy import copy
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

#io = process(["python3", "./cbcbc.py"])
io = remote("ctf.wackattack.eu", "8082")

block_size = AES.block_size
number_of_IVs = 2

# We can observe the following from this figure https://upload.wikimedia.org/wikipedia/commons/2/2a/CBC_decryption.svg
# XORing a byte in a ciphertext block will result in the next block in the decrypted plaintext being xored with the same byte.
# If we chain multiple CBCs it will just meke the change affect a plaintext block farther away.
# This allows us to change the output of the decryption to what we want it to be.


# By scanning thrugh the the ciphertext that is xored with the last plaintext block, we can chane the last block of the message.
# We know that the oracle output differs when the code fails, the only part that may fail in the code example is the unpad function
# So when the oracle message changes, we know we have changed the first byte of padding, and we can therefore decrypt the text.
def find_pad_size(enc_flag_blocks):
    last_block_iv = list(enc_flag_blocks[-number_of_IVs - 1])
    for i in range(block_size):
        new_iv = copy(last_block_iv)
        new_iv[i] ^= 1 
        payload = b"".join(enc_flag_blocks[:-number_of_IVs - 1] + [bytes(new_iv)] + enc_flag_blocks[-number_of_IVs:]).hex().encode()
        io.sendlineafter(b"> ", payload)
        if io.recvline().decode().strip() == "Input an encrypted command":
            return block_size - i
    raise Exception("What")

# To find the last unknown character we do the following, supose we know 4 bytes of plaintext in a block.
# We can then change those bytes in the plaintext to whatever we want.
# If we change the plaintext to the 5 byte padding, the oracle will error unless the last unknown byte decrypts to the valid padding.
# We can then try to XOR all posible bytes into the ciphertext in the correct possision until it no longer fail
def get_char(enc_flag_blocks, retrived):
    block_index = len(enc_flag_blocks) - len(retrived)//block_size - 1
    retrived = retrived[:len(retrived) % 16]
    iv_block_index = block_index - number_of_IVs
    iv_block = list(copy(enc_flag_blocks[iv_block_index]))
    char_index = block_size - len(retrived) - 1
    retrived_len = len(retrived)
    added_padding_length = retrived_len + 1
    for i in range(1, 1+retrived_len):
        iv_block[-i] ^= retrived[-i] ^ (added_padding_length)
    for i in range(256):
        test_iv_block = copy(iv_block)
        test_iv_block[char_index] ^= i
        payload = b"".join(
            enc_flag_blocks[:iv_block_index] + [bytes(test_iv_block)] + enc_flag_blocks[iv_block_index + 1:block_index+1]
        ).hex().encode()
        io.sendlineafter(b"> ", payload)
        response = io.recvline().decode().strip()
        if response == "Invalid command":
            return chr(i ^ added_padding_length).encode()
    raise Exception("Did not find char")

def recover_pt(enc_flag_blocks):
    pad_len = find_pad_size(enc_flag_blocks)
    known_pt = bytes([pad_len]*pad_len)
    flag_len = (len(enc_flag_blocks) - number_of_IVs) * block_size - pad_len
    for _ in range(flag_len):
        known_pt = get_char(enc_flag_blocks, known_pt) + known_pt
        print(known_pt)
    return unpad(known_pt, block_size)


io.recvuntil(b": ")
enc_flag = bytes.fromhex(io.recvline().strip().decode())
enc_flag_blocks = [enc_flag[i:i+AES.block_size] for i in range(0, len(enc_flag), AES.block_size)]
pt = recover_pt(enc_flag_blocks).decode()
print(pt)

