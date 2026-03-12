from pwn import *
from sage.all import *
from Crypto.Util.number import bytes_to_long, long_to_bytes
from secrets import randbelow

number_of_secrets = 3
number_to_distinguish = 100
e = 65537


def encrypt(p, m, n):
    pm = p+m
    pm = bytes_to_long(pm)
    ct = pow(pm, e, n)
    return ct

def find_secrets(n, a, b, k):

    # === Inputs (replace with your actual integers) ===
    n  = ZZ(n)   # modulus
    a  = ZZ(a)
    b  = ZZ(b)
    ell = ZZ(k)

    # Bounds for small roots: x in (-X,X), y in (-Y,Y)
    # If x,y are 32 bytes each, X = Y = 2^256 is a natural choice:
    X = 2**256 - 1
    Y = 2**256 - 1

    # === Polynomial ring and monomial order ===
    R = PolynomialRing(ZZ, ['u','v'])
    u, v = R.gens()
    monomials = [R(1), u, v, u**2, u*v, v**2, u**2*v, u*v**2]  # column order

    # F(u,v) after scaling x = X*u, y = Y*v
    F = (X*Y)*u*v + (a*X)*u + (b*Y)*v - ell

    # Helpers to place coefficient of a polynomial in the fixed monomial basis
    def coeff_vector(poly, mons):
        """Return vector of coefficients of `poly` wrt `mons`."""
        return vector(ZZ, [poly.monomial_coefficient(m) for m in mons])

    rows = []

    # --- n-padding rows (one for each monomial column) ---
    # These enforce divisibility by n for each basis monomial.
    rows.append([n, 0, 0, 0, 0, 0, 0, 0])                  # 1
    rows.append([0, n*X, 0, 0, 0, 0, 0, 0])                # u
    rows.append([0, 0, n*Y, 0, 0, 0, 0, 0])                # v
    rows.append([0, 0, 0, n*X**2, 0, 0, 0, 0])              # u^2
    rows.append([0, 0, 0, 0, n*X*Y, 0, 0, 0])              # u*v
    rows.append([0, 0, 0, 0, 0, n*Y**2, 0, 0])              # v^2
    rows.append([0, 0, 0, 0, 0, 0, n*X**2*Y, 0])            # u^2*v
    rows.append([0, 0, 0, 0, 0, 0, 0, n*X*Y**2])            # u*v^2

    # --- Rows from F, uF, vF ---
    rows.append(list(coeff_vector(F, monomials)))          # F
    rows.append(list(coeff_vector(u*F, monomials)))        # uF
    rows.append(list(coeff_vector(v*F, monomials)))        # vF

    # Build the lattice matrix over ZZ
    B = Matrix(ZZ, rows)

    # --- Run LLL ---
    B_lll = B.LLL()

    nz = [row for row in B_lll.rows() if any(row)]
    nz.sort(key=lambda r: r.norm())

    # --- Convert a short vector back to a polynomial in (u,v) ---
    def vector_to_poly(vec, mons):
        """vec in ZZ^len(mons) -> polynomial sum vec[i]*mons[i]."""
        return sum(ZZ(vec[i]) * mons[i] for i in range(len(mons)))

    G1 = vector_to_poly(nz[0], monomials)
    G2 = vector_to_poly(nz[1], monomials)

    # Work over nested rings with rational coefficients
    Su = PolynomialRing(QQ, ["u"]); uQ = Su.gen()
    Sv = PolynomialRing(Su, ["v"]); vQ = Sv.gen()

    # Convert G1,G2 into Sv (polys in v with coeffs in QQ[u])
    G1v = Sv(G1)    # coercion handles ZZ -> QQ
    G2v = Sv(G2)

    Rqq = PolynomialRing(QQ, ['u','v']); uq, vq = Rqq.gens()
    G1q = Rqq(G1)
    G2q = Rqq(G2)

    # Work over QQ[u,v] for elimination
    Rqq = PolynomialRing(QQ, ['u','v']); uq, vq = Rqq.gens()
    G1q = Rqq(G1)
    G2q = Rqq(G2)

    # Resultant wrt v -> univariate in u
    Ru_q = G1q.resultant(G2q, vq)      # in QQ[u] (no v present)
    Su = PolynomialRing(QQ, ['u']); u1 = Su.gen()
    Ru_u = Su(Ru_q)                    # coerce to true univariate ring QQ[u]

    # Rational roots for u
    roots_u = [ur for (ur, mult) in Ru_u.roots(QQ)]

    cands = []
    Rv = PolynomialRing(QQ, ['v']); v1 = Rv.gen()

    for ur in roots_u:
        # x = u*X must be integer
        x_rat = ur * X                 # already reduced as a Rational
        if x_rat.denominator() != 1:
            continue
        x = int(x_rat.numerator())

        # substitute u = ur into G1 and solve univariate in v over QQ
        G1_u = Rv(G1q.subs({uq: ur}))  # polynomial in v over QQ
        for vr, mult in G1_u.roots(QQ):
            y_rat = vr * Y
            if y_rat.denominator() != 1:
                continue
            y = int(y_rat.numerator())

            # final check in the original congruence
            if (x*y + a*x + b*y - ell) % n == 0:
                cands.append((x, y))

    if cands[0][0] != cands[0][1]:
        return cands[0]
    return None

def oracle():
    # io = process(["python3", "./RSApadding.py"])
    io = remote("ctf.wackattack.eu", 8084)
    io.recvuntil(b"n=")
    n = int(io.recvuntil(b" ").strip().decode())

    distinguish_padding = []
    distinguish_enc = []
    for _ in range(number_to_distinguish):
        io.recvuntil(b"p='")
        p = io.recvuntil(b"'")[:-1].strip().decode()
        distinguish_padding.append(p)
        io.recvuntil(b"ct=")
        ct = io.recvline().strip().decode()
        distinguish_enc.append(int(ct))

    distinguish_padding_int = [bytes_to_long(bytes.fromhex(dp)) << (32*8) for dp in distinguish_padding]
    guesses = [randbelow(100) for _ in range(2)]
    secret_enc = [distinguish_enc[g] for g in guesses]
    secret_padding = [distinguish_padding_int[g] for g in guesses]

    io.sendlineafter(b"> ", f"{secret_enc[0] * secret_enc[1]}".encode())
    io.recvuntil(b": ")
    k = int(io.recvline())
    k = (k-secret_padding[0] * secret_padding[1]) % n
    secr = find_secrets(n, secret_padding[1], secret_padding[0], k)
    if secr is None:
        io.close()
        return
    known_s = [long_to_bytes(s).rjust(32, b"\x00") for s in secr]
    numbers = []
    for ct, p in zip(distinguish_enc, distinguish_padding):
        for i, s in enumerate(known_s):
            if encrypt(bytes.fromhex(p), s, n) == ct:
                numbers.append(i)
                break
        else:
            numbers.append(len(known_s))
    io.sendlineafter(b"> ", b",".join([str(n_i).encode() for n_i in numbers]))
    answer = io.recvline().strip().decode()
    io.close()
    return answer

while True:
    a = oracle()
    if a is None:
        continue
    if "wack" in a:
        print(a)
        break
