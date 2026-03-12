import json
import unicodedata
import numpy as np
from itertools import product
from program import hash_split, multihash
from Crypto.Util.number import bytes_to_long, long_to_bytes
from pwn import *


# Observes from the signature that all messages has block_size = 16
block_size = 16

# exported pcaps going to the program as json
def parse_json(file):
    with open(file, 'r') as json_file:
        data = json.load(json_file)
    messages = []
    for i in data:
        try:
            messages.append(
                bytes.fromhex(i["_source"]["layers"]["data"]["data.data"].replace(":","")).decode()[:-1]
            )
        except:
            pass
    return messages

def parse_data(hex_data):
    out = {}
    data = bytes.fromhex(hex_data)
    message_len = bytes_to_long(data[:4])
    message = data[4:message_len+4]
    signature_info = data[message_len+4:]
    block_size = signature_info[0]
    signature_number = signature_info[1]
    signature = [] 
    message_hash = np.array(hash_split(message, block_size))
    for i in range(0, 256//block_size):
        signature.append(signature_info[2:][(i*256//8):((i+1)*256//8)])
    out["message"] = message
    out["message_hash"] = message_hash
    out["block_size"] = block_size
    out["signature_number"] = signature_number
    out["signature"] = signature
    return out



def normalize(c):
        return [chr(x) for x in range(65536) if unicodedata.normalize('NFKC', chr(x)) == c]

def check_letter_combinations(word, known):
    letter_combinations = product(*(normalize(char.lower()) + normalize(char.upper()) for char in word))
    for combination in letter_combinations:
        result = ''.join(combination) 
        result_values = np.array(hash_split(result.encode(), block_size))
        for hvc in known:
            if all(hvc["message_hash"] - result_values <= 0):
                return result, hvc
    return None,None 

def spoof_signature(message, target):
    signature = [
        multihash(ts, required - current)
        for ts, required, current in 
        zip(target["signature"], hash_split(message.encode(), block_size), target["message_hash"])
    ]
    spoofed_message = long_to_bytes(len(message.encode())).rjust(4, b"\x00",)
    spoofed_message += message.encode()
    spoofed_message += chr(16).encode()
    spoofed_message += chr(target["signature_number"]).encode()
    spoofed_message += b"".join(signature)
    return spoofed_message.hex()

data = parse_json("mim.json")
parsed_data = [parse_data(d) for d in data]
goal = "printflag"
find = check_letter_combinations(goal, [parsed for parsed in parsed_data])
spoofed_message = spoof_signature(*find)

p = remote("ctf.wackattack.eu", 5015)
#p = process("./program.py")
p.recvuntil(b"> ")
p.sendline(spoofed_message.encode())
print(p.recvline().decode())
