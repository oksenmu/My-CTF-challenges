import json
from hashlib import sha256
from pubkey import public_key
from pwn import *

def bitArray(hex):
    hash_bytes = bytes.fromhex(hex)
    binary_array = [int(bit) for byte in hash_bytes for bit in f'{byte:08b}']
    return binary_array

def update_secret_key(message, secret_key):
    message = message.split(":")
    if len(message) != 2:
        raise Exception("Invalid signature")
    message_hash = bitArray(sha256(message[0].encode()).hexdigest())[0:196]
    signature = message[1].split("-")
    if len(signature)!=196:
        raise Exception("Invalid signature")
    for i, (mh, pk, s) in enumerate(zip(message_hash, public_key, signature)):
        if sha256(s.encode()).hexdigest() != pk[mh]:
            raise Exception("Invalid signature")
        secret_key[i][mh]=s

def generate_random_string(length):
    characters = string.ascii_letters + string.digits  
    random_string = ''.join(random.choice(characters) for _ in range(length))
    return random_string

def verify_payload(payload, secret_key):
    payload_hash = bitArray(sha256(payload.encode()).hexdigest())[0:196]
    for ph, sk in zip(payload_hash, secret_key):
        if sk[ph] == "x":
            return False
    return True

def sign_payload(payload, secret_key):
    signed_payload = payload + ":"
    message_hash = bitArray(sha256(payload.encode()).hexdigest())[0:196]
    for mh, sk in zip(message_hash, secret_key):
        signed_payload += sk[mh] + "-"
    return signed_payload[:-1]

# Filtered for the server destination address, and exported as json
file_path = 'mim.json'

# Step 1: Open and read the JSON file
with open(file_path, 'r') as json_file:
    data = json.load(json_file)

valid_messages = []

# Extacts all the datafields and converts them from hex
for i in data:
    try:
        valid_messages.append(
            bytes.fromhex(i["_source"]["layers"]["data"]["data.data"].replace(":","")).decode()[:-1]
        )
    except:
        pass

secret_key = [["x","x"] for _ in range (196)]

# Fill in all the known parts of the secret_key
for i in valid_messages:
    update_secret_key(i, secret_key)

# Find out what parts of the secret key is missing
missing_bits = []
for i, val in enumerate(secret_key):
    if val[0] == "x":
        missing_bits.append([i,0])
    elif val[1] == "x":
        missing_bits.append([i,1])
payload = ""

while True:
    payload = "printFlagg " + generate_random_string(10)
    if verify_payload(payload, secret_key):
        break

p = remote("10.20.30.2", 1234)
p.recvuntil(b">")
p.send(sign_payload(payload, secret_key).encode() + b"\n")
print(p.recvline())

