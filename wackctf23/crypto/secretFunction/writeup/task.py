#!/bin/python

from Crypto.Util.number import bytes_to_long, long_to_bytes, getRandomNBitInteger
from secret import secret_function, flag

def super_hash_sub(bytes, key):
    assert len(bytes) > 32
    assert len(bytes) % 2 == 0
    k = len(bytes) // 2
    a,b = bytes[0:k], bytes[k:len(bytes)]
    a2,b2 = b, long_to_bytes(bytes_to_long(a) ^ bytes_to_long(secret_function(b, key)))
    while len(b2)!=len(b):
        b2 = b"\x00"+b2
    return a2+b2

def super_hash(bytes, initial, increment):
    key = initial
    for _ in range(1000):
        key = (key + increment) % 256
        bytes = super_hash_sub(bytes, key)
    return bytes.hex()

print(f"The flag is: {super_hash(flag, getRandomNBitInteger(1024), 7)}")

while True:
    user_hex = input("What do you want to hash\n>")
    user_initial = input("What is your initial key\n>")
    user_increment = input("What is your increment\n>")
    try:
        user_initial, user_increment = int(user_initial), int(user_increment)
    except:
        print("increment and key must be a number")
        continue
    if user_increment < 1:
        print("invalid increment")

    print(super_hash(bytearray.fromhex(user_hex), user_initial, user_increment))
