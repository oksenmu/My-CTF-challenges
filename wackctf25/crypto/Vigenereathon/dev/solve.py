from pwn import *
from string import ascii_uppercase
from itertools import zip_longest
import numpy as np
import math

alphabet = ascii_uppercase

letter_freq = {
    "E": 0.12702,
    "T": 0.09056,
    "A": 0.08167,
    "O": 0.07507,
    "I": 0.06966,
    "N": 0.06749,
    "S": 0.06327,
    "H": 0.06094,
    "R": 0.05987,
    "D": 0.04253,
    "L": 0.04025,
    "C": 0.02782,
    "U": 0.02758,
    "M": 0.02406,
    "W": 0.02360,
    "F": 0.02228,
    "G": 0.02015,
    "Y": 0.01974,
    "P": 0.01929,
    "B": 0.01492,
    "V": 0.00978,
    "K": 0.00772,
    "J": 0.00153,
    "X": 0.00150,
    "Q": 0.00095,
    "Z": 0.00074,
}


cut_off = [0, 0.004, 0.003]
np_frequency = np.array([letter_freq[key] for key in alphabet])

def index_of_coincidence(txt, distribution):
    distribution = {key:(val*len(txt)) for key,val in distribution.items()}
    txt_len = len(txt)
    return (
        sum([ v*(v-1) for _,v in distribution.items()])/
        ((txt_len*(txt_len-1))/len(distribution))
    )

def get_distribution(txt, string_size):
    distribution = [0]*2**(7*string_size)
    for i in range(0, len(txt)-string_size+1):
        index = sum([ ord(txt[i+j-1]) << 7*(j-1) for j in range(string_size, 0, -1)])
        distribution[index] += 1
    distribution_dict = {}
    for i,val in enumerate(distribution):
        key = "".join(chr(i>>7*j & (2**7-1)) for j in range(string_size))
        if val/((len(txt)-1)*2) > cut_off[string_size - 1]:
            distribution_dict[key] = val/((len(txt)-string_size+1)*string_size)
    return distribution_dict

def viginere(txt, max_key_len = 32):
    new_txts = [""]
    distributions = [{}]
    max_ioc = 0
    best_distributions = []
    best_newtxts = []
    for key_len in range(4, max_key_len):
        new_txts = [""] * key_len 
        for i in range(len(txt)):
            new_txts[i%key_len] += txt[i]
        distributions = [{}]*key_len
        for i,new_txt in enumerate(new_txts):
            distributions[i] = get_distribution(new_txt, 1)
        ioc = sum([
            index_of_coincidence(new_txt,dist) 
            for new_txt,dist 
            in zip(new_txts, distributions)
        ])/len(distributions)
        if ioc > max_ioc:
            max_ioc = ioc
            best_distributions = distributions
            best_newtxts = new_txts
        if ioc >= 1.4:
            break
    else:
        distributions = best_distributions
        new_txts = best_newtxts
        ioc = max_ioc
    rotated = []
    decryption_key = []
    for new_txt,dist in zip(new_txts, distributions):
        decrypt = ceasear(new_txt, dist)
        rotated.append(None if decrypt is None else decrypt[0])
        decryption_key.append(None if decrypt is None else decrypt[1])
    pt = ""
    for t in zip_longest(*rotated, fillvalue=''):
        pt += "".join(t)
    return pt, "".join([alphabet[i] for i in decryption_key]), "Viginere"


def ceasear(txt, distribution):
    np_distribution = np.array([
        0 if key not in distribution else distribution[key]
        for key in alphabet
    ])
    corealation_value = -math.inf
    ofset = 0
    for i in range(len(letter_freq)):
        cv = abs(np.correlate(np_distribution, np_frequency, mode='valid')[0])
        if cv > corealation_value:
            corealation_value = cv
            ofset = i
        np_distribution = np.roll(np_distribution,-1)
    pt = ""
    for c in txt:
        pt += alphabet[(alphabet.index(c) - ofset) % len(alphabet)]
    return pt, ofset, "Ceasear"

if __name__ == "__main__":
    # io = process(["python3", "./vigenereathon.py"])
    io = remote("localhost", 8086)
    io.sendlineafter(b"?", b"")
    for i in range(1000):
        io.recvuntil(b"ciphertext\n")
        ct = io.recvline().strip().decode()
        pt, key, _ = viginere(ct, max_key_len = 8)
        io.sendlineafter(b"> ", pt.encode())
        response = io.recvline().strip().decode()
        if response != "That is correct":
            print(f"Failed on iteration {i}")
            print(response)
            print(key)
            exit(0)
    print(io.recvall().decode().strip())

