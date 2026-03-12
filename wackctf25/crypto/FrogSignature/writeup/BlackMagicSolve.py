# This code is an expantion of https://github.com/WardBeullens/BreakingRainbow/blob/main/SimpleAttack.sage

from sage.all import *
from pwn import *
from rainbow import Eval, Differential, Make_UD
from bitarray import bitarray
from hashlib import sha256
from math import log2

q = 2
K = GF(q)
n = 75
m = 45
o2 = 30
attempts = 0
target = "getflag"




def get_PK(io):
    io.recvuntil(b"Matrix")
    io.recvline()
    PK = []
    while len(PK) != m:
        M = []
        while "Matrix" not in (a := io.recvline().strip().decode()) and "End" not in a:
            M.append([K.from_integer(int(i)) for i in a.split(",")])
        M = Matrix(K, M)
        PK.append(M)
    return PK


def elt_to_str(a):
    if q == 2:
        return str(a)
    else:
        return str(hex(sum([2**i * a.polynomial()[i].lift() for i in range(K.degree())])))[2:]

D = { elt_to_str(a): a for a in K }

def str_to_elt(str):
    return D[str]   

basis_Fn = (K**n).basis()
basis_Fm = (K**m).basis()

def UD_to_string(M):
    S = ""
    for i in range(M.ncols()):
        for j in range(i+1):
            S += elt_to_str(M[j,i]) + ' '
    S += ';\n'
    return S

# if you run without O2, the system is not guaranteed to have a solution
def Attack(PK, O2 = None):
    global attempts

    # pick a random vector x
    x = vector([K.random_element() for i in range(n)])
    while Eval(PK,x)[0] == 0:
        x = vector([K.random_element() for i in range(n)])

    # compute linear map D_x = P'(x,.)
    D_x = Matrix(K, [ Differential(PK,x,b) for b in basis_Fn ] )
    D_x_ker = Matrix(D_x.kernel().basis())

    if q%2 == 0:
        D_x_ker[0] = x

    if D_x_ker.rank() != n-m:
            return Attack(PK, O2)

    attempts += 1

    Sol = None
    if not O2 is None:
        V = K**n
        I = V.span(D_x_ker).intersection(V.span(O2.transpose()))
        if I.dimension() == 0:
            print("Attack would fail. resample x")
            return Attack(PK,O2)

        print("Intersection has dimension:", I.dimension())
        Sol = I.basis()[0]

        Sol = D_x_ker.transpose().solve_right(Sol)

        if Sol[-1] == 0:
            print("last entry is zero, resample x")
            return Attack(PK,O2)

        Sol = Sol/Sol[-1]

        print("Good D_x found after %d attempts." % attempts)

        print("The expected solution is:")
        print(Sol)

    # Compose smaller system D_x(o)= 0 and P(o) = 0
    SS = [ D_x_ker*M*D_x_ker.transpose() for M in PK ]
    for s in SS:
        Make_UD(K, s)

    if not Sol is None:
        print("Sanity check: evaluation of sol")
        print(Eval(SS, Sol))

    Px = Eval(PK,x)
    a1 = Px[0]
    S00_sub = SS[0][1:, 1:]
    SSS = [ (SS[i]*Px[0] + SS[0]*Px[i])[1:,1:] for i in range(1,len(SS)) ]

    if not Sol is None:
        print("Sanity check: evaluation of sol[1:]")
        print(Eval(SSS, Sol[1:]))

    SS = SSS

    fname = 'system'+str(len(SS))+'-'+str(SS[0].ncols())+'.txt'
    f = open(fname,'w')
    for s in SS:
        f.write(UD_to_string(s))
    f.close()
    print("System written to: " + fname )
    # print("Use block Wiedemann XL algorithm of Niederhagen to find a solution:")
    # print("http://polycephaly.org/projects/xl")
    return x, fname, D_x_ker, a1, S00_sub


def solve_Wiedemann_XL(filename):
    xl = process(["/home/jo/Documents/install/xl-20230922/xl", "--challenge", filename, "--all"])
    xl_output = xl.recvall().strip().decode()
    if len([x for x in xl_output.split("\n") if "sol" in x]) == 0:
        print(xl_output)
        exit()
    sol_line = [x for x in xl_output.split("\n") if "sol" in x][0]
    xl.close()
    print(f"xl result: {sol_line}")
    if "is sol" in sol_line:
        result = vector([K.from_integer(int(e,16)) for e in sol_line.split("  ")[0].split(" ")], K)
        return result
    else:
        return None

def lift_solution_char2(yprime, D_x_ker, a1, S00_sub):
    """
    yprime : vector in Y (length n-m-1) = XL's solution
    D_x_ker: (n-m) x n matrix whose rows are a basis of ker(Dx)
             row 0 has been set to x in your code for char-2 case
    a1     : first coordinate of P(x), guaranteed nonzero
    S00_sub: bottom-right block of SS[0] (size (n-m-1) x (n-m-1))
    returns: oil vector o in F_q^n
    """
    K = yprime.base_ring()
    # α = p̃_1([0, y’]) / a1  (all in char 2)
    alpha = (yprime * S00_sub * yprime) / a1
    # β = sqrt(α); in GF(2) this is just α; in GF(2^k), use alpha.sqrt()
    beta = alpha if K.order() == 2 else alpha.sqrt()

    # y-coordinates in ker(Dx): [β] ⊕ yprime
    ycoords = vector(K, [beta] + list(yprime))

    # Map coordinates in ker(Dx) back to Fn: o = D_x_ker^T * ycoords
    o_vec = D_x_ker.transpose() * ycoords
    return o_vec

def recover_W(PK, o):
    # Build the n rows [ P'(e_i, o) ] ∈ F_q^m
    rows = [Differential(PK, e, o) for e in basis_Fn]   # each is length m
    M = Matrix(K, rows)                                 # shape n × m

    # Row space is ⟨P'(e_i, o)⟩ ⊆ F_q^m; take a basis and return as m × r with columns = basis
    RS = M.row_space()
    B = matrix(K, RS.basis())        # r × m (r should be o2)
    W2 = B.transpose()               # m × r, columns span W2

    return W2

def make_V_from_W(W2):
    # W2: m x o2 (columns span W), full column rank
    K = W2.base_ring()
    m, o2 = W2.nrows(), W2.ncols()
    assert W2.rank() == o2, "W2 must have full column rank."

    # A: (m - o2) x m with A*W2 = 0  (basis of the left kernel of W2)
    A = W2.left_kernel().basis_matrix()  # rows span W^⊥
    assert A.nrows() == m - o2 and A.ncols() == m

    # G: o2 x m with G*W2 = I  (a right-inverse of W2)
    # Solve (W2^T) * g^T = e_i for each i
    WT = W2.transpose()                  # o2 x m
    rows_G = []
    for i in range(o2):
        e_i = vector(K, [1 if j == i else 0 for j in range(o2)])
        g_col = WT.solve_right(e_i)      # m-col solves WT * g = e_i
        rows_G.append(g_col)             # store as column; we'll stack and transpose
    G = matrix(K, rows_G)    # o2 x m
    assert (G * W2) == identity_matrix(K, o2)

    # Stack to form V: (m x m)
    V = A.stack(G)                       # rows: first A (kill W), then G (select W coords)

    # Sanity: V*W2 = [0; I]
    assert (V[:m - o2, :] * W2).is_zero()
    assert (V[m - o2:, :] * W2) == identity_matrix(K, o2)
    assert V.is_invertible()
    return V

def apply_output_change(PK, V):
    m = len(PK)
    return [ sum(V[i, j] * PK[j] for j in range(m)) for i in range(m) ]

def kernel_matrix_from_P1(PK1, basis_Fn):
    L_blocks = []
    for ei in basis_Fn:
        cols = [ vector(Differential(PK1, ei, ej)) for ej in basis_Fn ]
        Li = matrix(cols).transpose()
        L_blocks.append(Li)
    # len(L_blocks) block-rows, 1 block-column
    B = block_matrix(len(L_blocks), 1, L_blocks, subdivide=False)
    return B

def make_U_from_O2(O2_cols):
    K = O2_cols.base_ring()
    n, o2 = O2_cols.nrows(), O2_cols.ncols()
    assert O2_cols.rank() == o2

    I = identity_matrix(K, n)
    complement_cols = []
    cur = O2_cols
    for j in range(n):
        c = I.column(j)                       # n×1 column
        if cur.augment(c).rank() > cur.rank():
            complement_cols.append(c)
            cur = cur.augment(c)
            if len(complement_cols) == n - o2:
                break
    assert len(complement_cols) == n - o2, "Failed to complete to a basis."

    # Build B by stacking columns (no kwargs)
    B = column_matrix(complement_cols)        # n × (n-o2)
    U = B.augment(O2_cols)                    # n × n
    assert U.is_invertible()

    # sanity
    Vn = VectorSpace(K, n)
    assert Vn.span(U.columns()[n-o2:]) == Vn.span(O2_cols.columns())
    return U


def apply_input_change(PK, U):
    # Quadratic forms: x^T M x  →  (Ux)^T M (Ux) = x^T (U^T M U) x
    return [ U.transpose() * M * U for M in PK ]

def S(M):  # symmetrized matrix that drives the derivative
    return M + M.transpose()


# --- helpers for evaluating quadratic systems ---
def eval_quad_form(M, x):
    # Robust: column-matrix sandwich -> always 1×1, then pick [0,0].
    K = M.base_ring()
    xc = vector(K, x).column()
    return (xc.transpose() * M * xc)[0, 0]

def eval_system(forms, x):
    K = forms[0].base_ring()
    # (Optional) ensure symmetric/UD; skip if you already called Make_UD on all
    # forms = [ (M + M.transpose()) for M in forms ]  # or Make_UD(K, M)
    return vector(K, [eval_quad_form(M, x) for M in forms])


# --- find vinegar z with F1(z) = t1 (or F1(z) = top(V*t) if you pass full t and V) ---
def find_vinegar_for_F1(F1, t, V=None):
    """
    F1 : list of m' quadratic n'×n' matrices (top block after applying U,V)
    t  : either length m' (interpreted as t1), or length m with V provided (interpreted as full t)
    V  : optional m×m output transform; only needed if t has length m (full vector)

    Returns z ∈ K^{n'} with F1(z) = t1, or None if not found within the try budget.
    """
    K = F1[0].base_ring()
    mprime = len(F1)
    nprime = F1[0].nrows()

    # make sure forms are in a symmetric/UD rep (safe in char-2 and general)
    for i in range(len(F1)):
        Make_UD(K, F1[i])

    # normalize target to t1
    if V is not None and len(t) != mprime:
        # t is full (length m): map to reduced coords then take top block
        t_full = (V * vector(K, t).column()).column()
        t1 = t_full[:mprime]
    else:
        t1 = vector(K, t)
        assert len(t1) == mprime, "t must be length m' (or pass full t and V)."

    # plain UOV spoof on F1: random z until F1(z) == t1 (success prob ≈ q^{-m'})
    max_tries = max(10000, 1 << (mprime + 2))  # generous cap; adjust if you like
    for _ in range(max_tries):
        z = vector(K, [K.random_element() for _ in range(nprime)])
        if eval_system(F1, z) == t1:
            return z
    return None

# --- build L(v) and RHS b = t2 - F2(v,0) ---
def build_L_from_F2(F2, v, n, o2):
    """
    F2 : list of o2 quadratic n×n matrices (bottom block of F)
    v  : length n' = n-o2 vinegar vector with F1(v)=t1
    returns L ∈ K^{o2×o2} so that F2(v,o) = F2(v,0) + L o
    """
    K = F2[0].base_ring()
    x = vector(K, list(v) + [K(0)]*o2).column()  # (v||0)
    rows = []
    for Mi in F2:
        svec = S(Mi) * x           # n×1
        oil_slice = [ svec[n - o2 + j, 0] for j in range(o2) ]
        rows.append(oil_slice)
    return matrix(K, rows)          # o2 × o2

def F2_at_v0(F2, v, n, o2):
    K = F2[0].base_ring()
    x = vector(K, list(v) + [0]*o2)
    return vector(K, [eval_quad_form(Mi, x) for Mi in F2])  # length o2

if __name__ == "__main__":

    # io = process(["python3", "./FrogSignature/FrogSignature.py"])
    io = remote("challs2.wackattack.eu", 8087)

    PK = get_PK(io)

    result = None
    o = None
    while True:
        x, fname, D_x_ker, a1, S00_sub = Attack(PK)  # pass O2 for early rejection
        yprime = solve_Wiedemann_XL(fname)

        if yprime is None: 
            continue

        o = lift_solution_char2(yprime, D_x_ker, a1, S00_sub)
        print(f"found o, {o}")
        break

    W2 = recover_W(PK, o)

    Vm = VectorSpace(K, m)
    print(f"W2s dimentions (should be {o2}):", W2.dimensions())

    V = make_V_from_W(W2)

    VP = apply_output_change(PK, V)  # re-mix equations by V
    P1 = VP[:m - o2]                # first m-o2 equations
    # P2 = VP[m - o2:]              # last o2 (not needed here)

    B = kernel_matrix_from_P1(P1, basis_Fn)
    print(f"B shape (should be {(m-o2)*n} x {n}):", B.nrows(), "x", B.ncols())  # expect (m-o2)*n x n -> e.g. 320 x 40

    O2_cols = B.right_kernel().basis_matrix().transpose()  # n x o2
    print(f"O2_cols shape: (Should be {n} x {o2})", O2_cols.nrows(), "x", O2_cols.ncols())  # expect 40 x 16

    Vn = VectorSpace(K, n)
    print("dim ker(B) =", O2_cols.ncols())                            # expect o2

    U  = make_U_from_O2(O2_cols)
    F  = apply_output_change(apply_input_change(PK, U), V)
    F1 = F[:m - o2]
    F2 = F[m - o2:]
    mprime = len(F1)
    nprime = n-o2

    print(f"nprime (should be {n-o2})", nprime)
    print(f"mprime (should be {m-o2})", mprime)


    # zero columns in oil slots:
    print("Zero columns in oil slots? (should be True)", all(S(M).submatrix(0, n - o2, n, o2).is_zero() for M in F1))

    # F2 must have no oil–oil quadratic terms:
    print("F2 have no oil-oil quadratic terms? (should be True)", all(S(M).submatrix(n - o2, n - o2, o2, o2).is_zero() for M in F2 ))

    # 1) Pick a random full target y (you can replace this later with a specific one)
    bits = bitarray()
    bits.frombytes(sha256(target.encode()).digest())
    y = vector(K, (K.from_integer(i) for i in bits[:int(log2(q)*m)]))

    # 2) Move to reduced output coordinates: t = V * y, then split t = (t1, t2)
    t = V * y
    t1 = t[:mprime]   # length m'
    t2 = t[mprime:]   # length m'

    # 3) Find vinegar z with F1(z) = t1
    while True:
        z = vector(K, [K.random_element() for _ in range(nprime)] + [0]*o2)   # random vinegar
        if eval_system(F1, z) == t1:
            break

    print("Found vinegar z of length", len(z))
    print("Check F1(z) == t1 ? (shuld be true)", eval_system(F1, z) == t1)


    # we already found z (== v) with F1(z) = t1
    v = z[:nprime]

    # 1) Build L(v) and RHS
    L = build_L_from_F2(F2, v, n, o2)
    b = t2 - F2_at_v0(F2, v, n, o2)

    print("L is invertable?", L.is_invertible())

    if not L.is_invertible():
        print("Finding new v until L is invertable")
        # retry loop: resample v until both F1(v)=t1 and L invertible
        # (with v=24, o=16 over GF(2), invertible happens with very high prob.)
        while True:
            v_try = vector(K, [K.random_element() for _ in range(nprime)] + [0]*o2)
            if eval_system(F1, v_try) != t1:
                continue
            print("New v found")
            v_try = v_try[:nprime]
            L_try = build_L_from_F2(F2, v_try, n, o2)
            if L_try.is_invertible():
                v, L = v_try, L_try
                b = t2 - F2_at_v0(F2, v, n, o2)
                break
            print("Still not invertable")

    o = L.solve_right(b)  # length o2

    # 4) Assemble z_full = (v || o) and verify in the reduced system
    z_full = vector(K, list(v) + list(o))
    F_values = eval_system(F1 + F2, z_full)  # evaluate full reduced system F at z_full

    print("Solved oils. Check F(z) == t ?", F_values == t)

    x = U * z_full

    Px = eval_system(PK, x)
    print("P(x) == y ?", Px == y)   #
    print("x length ?", len(x))   #
    payload = ":".join(str(i) for i in x)
    io.sendlineafter(b"Command: ", target.encode())
    io.sendlineafter(b"Signature: ", payload.encode())
    print(io.recvline().strip().decode())


