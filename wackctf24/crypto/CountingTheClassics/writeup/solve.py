
BLOCK_SIZE = 10


def decrypt(ct: bytes):
    if len(ct) % BLOCK_SIZE != 0:
        raise Exception("Plaintext must be divisable with block length")
    pt = []
    for i in range(BLOCK_SIZE):
        freq = [0] * 128
        for j in range(0, len(ct), BLOCK_SIZE):
            freq[ct[j+i]] += 1
        max = -1
        max_c = 0
        for j in range(len(freq)):
            if max < freq[j]:
                max = freq[j]
                max_c = j
        key = b" "[0] ^ max_c
        pt.append([])
        for j in range(0, len(ct), BLOCK_SIZE):
            pt[i].append(chr(ct[j+i] ^ key))
    pt = "".join("".join(i) for i in zip(*pt))
            
    return pt

if __name__ == "__main__":
    with open("../handout/output", "rb") as f:
        data = f.read().strip()
    pt = decrypt(data)
    print(pt.encode())

