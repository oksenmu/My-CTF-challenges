import random
import string
from hashlib import sha256

def generate_random_string(length):
    letters = string.ascii_letters + string.digits  # Includes both letters and digits
    return ''.join(random.choice(letters) for _ in range(length))

pk = f"public_key=[\n"
sk = f"private_key=[\n"

for _ in range(196):
    a = generate_random_string(15)
    b = generate_random_string(15)
    pk += f"\t[\"{sha256(a.encode()).hexdigest()}\",\"{sha256(b.encode()).hexdigest()}\"],\n" 
    sk += f"\t[\"{a}\",\"{b}\"],\n"

pk += f"]"
sk += f"]"

with open("pubkey.py", 'w') as file:
    file.write(pk)

with open("prvkey.py", 'w') as file:
    file.write(sk)
