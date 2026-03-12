import numpy as np
import unicodedata
from prvkey import private_key
from itertools import product
from program import multihash, hash_split
from Crypto.Util.number import long_to_bytes
from pwn import *

def winternitz_sign(message: str, block_size: int, signature_number : int) -> str:
    signed_message = long_to_bytes(len(message)).rjust(4, b"\x00",)
    signed_message += message.encode()
    signed_message += chr(block_size).encode()
    signed_message += chr(signature_number).encode()
    message_hash = hash_split(message.encode(), block_size)
    for mh, sk in zip(message_hash, private_key[signature_number]):
        signed_message += multihash(sk, mh)
    return signed_message.hex()


def normalize(c):
    return [chr(x) for x in range(65536) if unicodedata.normalize('NFKC', chr(x)) == c]

def check_letter_combinations(word, known):
    letter_combinations = product(*(normalize(char.lower()) + normalize(char.upper()) for char in word))
    for combination in letter_combinations:
        result = ''.join(combination) 
        result_values = np.array(hash_split(result.encode(), 16))
        if any([all(hvc - result_values <= 0) for hvc in known ]):
            return result

test_strings = [
    "Lattice-based cryptography",
    "Code-based cryptography",
    "Multivariate polynomial cryptography",
    "Hash-based cryptography",
    "NTRUEncrypt",
    "Falcon",
    "McEliece cryptosystem",
    "Rainbow",
    "Dilithium",
    "Picnic",
    "Hash-based message authentication code (HMAC)",
    "Quantum-resistant algorithms",
    "Supersingular isogeny key exchange",
    "Cryptographic hash functions",
    "NIST Post-Quantum Cryptography Standardization",
    "SPHINCS+",
    "XMSS",
    "NTRU",
    "CRYSTALS-Kyber",
    "NewHope",
    "FrodoKEM",
    "ThreeFish",
    "BLISS",
    "Lizard",
    "FrodoMAC",
    "Grasshopper",
    "Kyber",
    "Falcon-1024",
    "Picnic3",
    "Rainbow-Ia",
    "SPHINCS",
    "CRYSTALS-Dilithium",
    "FrodoPKE",
    "NTRUEncrypt",
    "McBits",
    "qTESLA",
    "Falcon-512",
    "HoneyBadger",
    "NTRUEncrypt",
    "Daggers",
    "NTRUEncrypt",
    "Lizard",
    "BLISS",
    "CRYSTALS-Kyber",
    "FrodoKEM",
    "Rainbow-Ia",
    "Falcon",
    "Picnic",
    "CRYSTALS-Dilithium",
    "FrodoPKE",
    "NewHope",
    "FrodoMAC",
    "Kyber",
    "SPHINCS+",
    "XMSS",
    "Picnic3",
    "Rainbow",
    "Hash-based cryptography",
    "Quantum-safe digital signatures",
    "Isogeny-based cryptography",
    "Lattice-based digital signatures",
    "Post-quantum key exchange",
    "Cryptographic hash functions",
    "Code-based public-key cryptography",
    "Error-correcting codes",
    "Multivariate polynomial cryptography",
    "Quantum-resistant algorithms",
    "Quantum-safe elliptic curve cryptography",
    "Quantum-safe symmetric-key cryptography",
    "NIST PQC Standardization",
]

if __name__ == "__main__":

    #p = process("./program.py")
    p = remote("10.20.30.2", 5015)
    commands = ["echo " + word for word in test_strings]
    commands += ["exit"]
    for i, command in enumerate(commands):
        print(p.recvuntil(b"> "))
        p.sendline(winternitz_sign(command, 16, i).encode())
    print(p.recvuntil(b"> "))
    p.sendline(winternitz_sign("exit", 16, len(test_strings)).encode())
    print(p.recvall())


