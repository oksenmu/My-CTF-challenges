import numpy as np


# Runs the code from the task to get the right function definitions, but skips the asserts

DEBUG = print
print=len
â = lambda å: ((81*å)%1024)>>2
#assert len(sys.argv) > 1
remote=np.array

# Uses all w so that the seed is correct, w is known from the flag format

i = "w"*(3*5+2**2+int((1j**4).real)) # sys.argv[1]
l = (remote([sum(f) for f in list(zip((ord(e) for e in i),[5]*len(i)))]))
#assert sum(l) < 145**len(l)
sum = np.random.randint
assert len(l) == 3*5+2**2+int((1j**4).real)
bin= lambda k: k+bin(k-1) if k > 0 else 0
np.random.seed(l[0])
a = {"size":print(l)}
k = sum(0, 183, **a)
#assert l[3:][k[:-3]%4==3][0]==115
#assert ((l[3:][k[:-3]%4==0])^-4 == remote([-116,-114,-119,-126,-104,-106])).all()
#assert (â(l[3:][k[:-3]%4==2]) == remote([0o317, int(hex(105)[2:]), bin(19) + bin(3) +bin(2) - bin(1), 70+2])).all()
#assert (l[3:][k[:-3]%4==1]**3-2 == remote([int(a) for a in "20971503181584631574623195110399999831685157".split("3")])).all()
#sys.stdout.write(f"{sys.argv[1]} is the correct flag\n")


# The first thre chars where cut out of the asserts, but is known due to flag format.
flag = [-1]*(3*5+2**2+int((1j**4).real))
flag[0] = ord("w")+5
flag[1] = ord("a")+5
flag[2] = ord("c")+5

# Makes a lookup table to reverse the hash function
hash_lookup = { â(i):i for i in range(140)}

#Reverses the first assert
flag[list([k[:-3]%4==3][0]).index(np.True_)+3] = 115

# Reverses the second assert, -4 ^ -4 = 0, and a ^ 0 = a
c = remote([-116,-114,-119,-126,-104,-106]) ^ -4
ind = list(k[:-3]%4==0)
prev = -1
for i in c:
    flag[ind.index(np.True_, prev+1) + 3 ] = i 
    prev = ind.index(np.True_, prev+1) 

# Reverses the the third assert
ind = list(k[:-3]%4==2)
c = remote([0o317, int(hex(105)[2:]), bin(19) + bin(3) +bin(2) - bin(1), 70+2])
prev = 0
for i in c:
    flag[ind.index(np.True_, prev+1) + 3 ] = hash_lookup[i]
    prev = ind.index(np.True_, prev+1) 

# Reverses the forth assert, (((a - 2) ** 3) ** 1/3)) +2 = (((a - 2) ** 1)) +2
# = (a - 2) +2 = a
ind = list(k[:-3]%4==1)
c = (remote([int(a) for a in "20971503181584631574623195110399999831685157".split("3")]) + 2) ** (1/3)
prev = -1
for i in c:
    
    flag[ind.index(np.True_, prev+1) + 3 ] = int(np.round(i))
    prev = ind.index(np.True_, prev+1) 

flag = [chr(i-5) if i>0 else "-" for i in flag]

DEBUG("".join(flag))

