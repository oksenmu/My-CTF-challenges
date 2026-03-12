png = b'\x89\x50\x4E\x47\x0D\x0A\x1A\x0A'
png = list(png)

with open("encrypted", "rb") as file:
    data = list(file.read())

key = []

for i, val in enumerate(png):
    key.append(data[i] ^ val)

out = []

for i, val in enumerate(data):
    out.append(val ^ key[i % len(key)])

with open("solved", "wb") as outfile:
    outfile.write(bytes(out))
