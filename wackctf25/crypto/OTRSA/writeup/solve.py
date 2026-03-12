

with open("../OTRSA/handout.txt") as f:
    data = f.read().strip()

flag = ""
for l in data.split("\n"):
    ct, e, n = [int(a) for a in l.split(" ")]
    for c in range(256):
        if pow(c, e, n) == ct:
            flag += chr(c)

print(flag)
