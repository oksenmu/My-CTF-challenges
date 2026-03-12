from sage.all import *
from pwn import *
from Crypto.Util.number import bytes_to_long
from encryption import sbox, rotr1, rotr2, P_c, rotr, associated_data, ciphertext, back_to_bytes

#context.log_level = "debug"

F2 = GF(2)
R = PolynomialRing(F2, "x")
x = R.gen()
MOD = x**64 + 1

MASK = (1 << 64) - 1


inv_sbox = inv_sbox = [0]*32
for i,v in enumerate(sbox):
    inv_sbox[v] = i

### Inverse layers
P_c_inv = P_c

def blocks_with_pad(msg: bytes) -> list[int]:
    chunks = [msg[i:i+16] for i in range(0, len(msg), 16)]
    if len(msg) % 16 == 0:
        chunks.append(b"")
    last = chunks[-1] + b"\x80" + b"\x00"*(16 - len(chunks[-1]) - 1)
    chunks[-1] = last
    return [bytes_to_long(c) for c in chunks]

def P_s_inv(S):
    a = [sum(((S[j] >> i) & 1) << j for j in range(5)) for i in range(64)]
    b = [inv_sbox[a_i] for a_i in a]
    c = [sum(((b[i] >> j) & 1) << i for i in range(64)) for j in range(5)]
    return c

def P_l(S):
    return [s ^ rotr(s, r1) ^ rotr(s, r2) for s, r1, r2 in zip(S, rotr1, rotr2)]

def rol(w, i):
    i &= 63
    w &= MASK
    return ((w << i) | (w >> (64 - i))) & MASK

def lane_inv_poly(a, b):
    ea = (64 - a) % 64
    eb = (64 - b) % 64
    f = 1 + x**ea + x**eb
    return f.inverse_mod(MOD)

INV_POLYS = [lane_inv_poly(a, b) for a, b in zip(rotr1, rotr2)]

def cyclic_mul_word(word, poly):
    out = 0
    for k in poly.exponents():
        out ^= rol(word, k)
    return out & MASK

def P_l_inv(T):
    return [cyclic_mul_word(t, g) for t, g in zip(T, INV_POLYS)]

def ascon_p_inv(S, rnd):
    state = [s for s in S]
    for i in reversed(range(rnd)):
        state = P_c_inv(P_s_inv(P_l_inv(state)), rnd, i)
    return state

def definalization(S):
    s = S
    S = ascon_p_inv(s, 12)
    return S

def deplaintext(S, pt):
    s = [i for i in S]
    pt = blocks_with_pad(pt)[::-1]
    for pt_i in pt[:-1]:
        s[0] ^= pt_i >> 64
        s[1] ^= pt_i & MASK
        s = ascon_p_inv(s,8)
    s[0] ^= pt[-1] >> 64
    s[1] ^= pt[-1] & MASK
    return s

def deassociated_data(S, ad):
    s = [i for i in S]
    s[4] ^= 1
    ad = blocks_with_pad(ad)[::-1]
    for ad_i in ad:
        s = ascon_p_inv(s,8)
        s[0] ^= ad_i >> 64
        s[1] ^= ad_i & MASK
    return s


def ascon_AEAD128_break( known_a_d, known_pt, known_t, a_d, ct):
    S = [bytes_to_long(known_t[i:i+8]) for i in range(0, 8*5, 8)]
    S = definalization(S)
    S = deplaintext(S, known_pt)
    S = deassociated_data(S, known_a_d)
    S = associated_data(S, a_d)
    S, pt, L = ciphertext(S, ct)
    return back_to_bytes(pt[:-1], 128) + pt[-1].to_bytes(L//8, byteorder="big")

if __name__ == "__main__":
    pt = b"test"
    ad = b"wow"
    # io = process(["python3", "./lightweight.py"])
    io = remote("ctf.wackattack.eu", "8083")
    io.sendlineafter(b"> ", b"1")
    io.sendlineafter(b": ", ad)
    io.sendlineafter(b": ", pt)
    io.recvuntil(b"tag: ")
    tag = bytes.fromhex(io.recvline().strip().decode())
    io.recvuntil(b"flag: ")
    flag = bytes.fromhex(io.recvline().strip().decode())
    print(ascon_AEAD128_break(ad, pt, tag, b"The flag is here", flag))

