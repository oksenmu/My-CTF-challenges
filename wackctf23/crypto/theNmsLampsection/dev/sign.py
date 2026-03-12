from prvkey import private_key
from hashlib import sha256

def bitArray(hex):
    hash_bytes = bytes.fromhex(hex)
    binary_array = [int(bit) for byte in hash_bytes for bit in f'{byte:08b}']
    return binary_array

def lamport_sign(message) -> str:
    signed_message = message + ":"
    message_hash = bitArray(sha256(message.encode()).hexdigest())[0:196]
    for mh, sk in zip(message_hash, private_key):
        signed_message += sk[mh] + "-"
    return signed_message[:-1]

