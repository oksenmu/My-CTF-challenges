from Crypto.Util.number import  inverse, long_to_bytes, GCD
from output import n, e, prime_squares, ciphertext

p = GCD(prime_squares[1]+prime_squares[2], n)
q = n // p

phi=(p-1)*(q-1)
d = inverse(e, phi) 

def decrypt(ct):
    return pow(ct, d, n)

plaintext = long_to_bytes(decrypt(ciphertext))


print(f"flag = {plaintext}")

