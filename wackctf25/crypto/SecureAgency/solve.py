from pwn import *
from sage.all import *
from Crypto.Util.number import long_to_bytes
from Crypto.Util.Padding import unpad
from Crypto.Cipher import AES


p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
a = -3
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

# Group order (aka q or n) and cofactor
q = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
h = 1

Fp = GF(p)
E = EllipticCurve(Fp, [a, b])

def points_from_x(x):
    x = Fp(x)
    rhs = x**3 + a*x + b
    if rhs.is_square():
        y = rhs.sqrt()
        return (E.point((x,  y)), E.point((x, -y)))
    else:
        raise ValueError("No point with this x on P-256")

def get_public_parameters(io):
    io.sendlineafter(b"> ", b"4")
    io.recvuntil(b"X: ")
    P_x = int(io.recvline().strip().decode(), 16)
    io.recvuntil(b"Y: ")
    P_y = int(io.recvline().strip().decode(), 16)
    io.recvuntil(b"X: ")
    Q_x = int(io.recvline().strip().decode(), 16)
    io.recvuntil(b"Y: ")
    Q_y = int(io.recvline().strip().decode(), 16)
    P = E.point((Fp(P_x), Fp(P_y)))
    Q = E.point((Fp(Q_x), Fp(Q_y)))
    return P, Q

def recover_secret(io, SAMPLE_SIZE=10):
    samples = []
    for i in range(SAMPLE_SIZE):
        io.sendlineafter(b"> ", b"1")
        io.recvuntil(b"a=")
        h = int(io.recvline())
        io.recvuntil(b"c=")
        r = int(io.recvline())
        io.recvuntil(b"d=")
        s = int(io.recvline())
        u = pow(s, -1, q) * h
        t = pow(s, -1, q) * r
        samples.append((u, t))

    samples_with_short_b = []

    u_1, t_1 = samples[0]

    for u_i, t_i in samples[1:]:
        samples_with_short_b.append(((u_i - u_1) % q, (t_i - t_1) % q))

    SAMPLE_SIZE -= 1

    B = 2**128
    B2 = B * 2

    M = (
        [[0]*SAMPLE_SIZE + [0, 0] for _ in range(SAMPLE_SIZE)] +
        [[B*t for _, t in samples_with_short_b] + [1, 0]] + 
        [[B*u for u, _ in samples_with_short_b] + [0, B2]]
    )

    for i in range(SAMPLE_SIZE):
        M[i][i] = B*q

    M = Matrix(ZZ, M)
    L = M.LLL()

    for v in L:
        if v[-1] != B2: continue
        first = v[:-1]
        if not all(abs(a) < B*q for a in first): continue
        return v[-2]

def get_aes_key(io, P, Q, secret):
    def _updatestate(P, state):
        return (P * state).x()

    def random(P, Q, state):
        out = (Q * state).x()
        _updatestate(P, state)
        return state, out

    def randombytes(P, Q, state, n):
        k = n // 32
        r = n % 32
        n_r = []
        for _ in range(k):
            state, r_i = random(P, Q, state)
            n_r.append(r_i)
        out = b"".join(long_to_bytes(r_i).rjust(32, b"\x00") for r_i in n_r)
        if r != 0:
            state, r_i = random(P, Q, state)
            out += long_to_bytes(int(r_i) % 2**(r*8)).rjust(r, b"\x00")
        return state, out

    io.sendlineafter(b"> ", b"2")
    io.recvuntil(b"value = ")
    r1 = int(io.recvline().strip().decode())
    candidate1, candidate2 = points_from_x(r1)
    io.sendlineafter(b"> ", b"2")
    io.recvuntil(b"value = ")
    r2 = int(io.recvline().strip().decode())
    state = None
    try:
        a1 = (Q * (candidate1 * secret).x()).x()
        if a1 == r2:
            state = (P * (candidate1 * secret).x()).x()
    except:
        pass
    try:
        a2 = (Q * (candidate2 * secret).x()).x()
        if a2 == r2:
            state = (P * (candidate2 * secret).x()).x()
    except:
        pass
    if state is None:
        raise Exception("Failed to regain state")
    _, key = randombytes(P, Q, state, 16)
    return key

def get_flag(io, key):
    io.sendlineafter(b"> ", b"3")
    io.recvuntil(b"Flag = ")
    enc_flag = bytes.fromhex(io.recvline().strip().decode())
    c = AES.new(key, AES.MODE_ECB)
    return unpad(c.decrypt(enc_flag), AES.block_size).decode()

if __name__ == "__main__":
    # io = process(["python3", "./SecureAgency.py"])
    io = remote("localhost", 8085)
    P, Q = get_public_parameters(io)
    secret = recover_secret(io)
    key = get_aes_key(io, P, Q, secret)
    print(get_flag(io, key))

