from flag import flag
from pubkey import public_key
from hashlib import sha256
import sys

def bitArray(hex):
    hash_bytes = bytes.fromhex(hex)
    binary_array = [int(bit) for byte in hash_bytes for bit in f'{byte:08b}']
    return binary_array


def verify(message):
    message = message.split(":")
    if len(message) != 2:
        return False
    message_hash = bitArray(sha256(message[0].encode()).hexdigest())[0:196]
    signature = message[1].split("-")
    if len(signature)!=196:
        return False
    testvalue = 0
    for mh, pk, s in zip(message_hash, public_key, signature):
        testvalue+=1
        if sha256(s.encode()).hexdigest() != pk[mh]:
            return False
    return True

while True:
    inn = input(">")

    if not verify(inn):
        print("Verification failed")
        sys.exit()

    inn = inn.split(":")[0]
    command = inn.split(" ")

    if command[0] == "printFlagg":
        print(flag)
    elif command[0] == "echo":
        print(command[1])
    else:
        print("Command not recognized")

