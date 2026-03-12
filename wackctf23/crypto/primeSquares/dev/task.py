from Crypto.Util.number import bytes_to_long, getPrime, inverse
from flag import flag

p = getPrime(1024)
q = getPrime(1024)
e = 65537

n = p*q
phi=(p-1)*(q-1)
d = inverse(e, phi)

def encrypt(pt):
    return pow(pt, e, n)

c = encrypt(bytes_to_long(flag))

prime_square1 = encrypt((p+q)**2)
prime_square2 = encrypt((p-q)**2)
prime_square3 = encrypt((p+q)*(p-q))

print(f"n = {n}")
print(f"e = {e}")
print(f"ciphertext = {c}")
print(f"prime squares = {[prime_square1, prime_square2, prime_square3]}")

