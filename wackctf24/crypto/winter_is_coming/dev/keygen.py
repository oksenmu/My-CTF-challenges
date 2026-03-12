import random
from hashlib import sha256
from Crypto.Util.number import long_to_bytes
from program import multihash

block_size = 16

pk = f"public_key = [\n"#]
sk = f"private_key = [\n"#]

for i in range(200):
    pk += "\t["#]
    sk += "\t["#]
    print(i)
    for i in range(256//block_size):
        a = sha256(long_to_bytes(random.randint(0,2**256-1))).digest()
        sk += f" {a}, " 
        pk += f" {multihash(a, 2**block_size)}, " 
    pk += "],\n"#]
    sk += "],\n"#]

pk += f"]"
sk += f"]"

with open("pubkey.py", 'w') as file:
    file.write(pk)

with open("prvkey.py", 'w') as file:
    file.write(sk)
