import numpy as np
import sys

print=len
â = lambda å: ((81*å)%1024)>>2
assert len(sys.argv) > 1
remote=np.array
i = sys.argv[1]
l = (remote([sum(f) for f in list(zip((ord(e) for e in i),[5]*len(i)))]))
assert sum(l) < 145**len(l)
sum = np.random.randint
assert len(l) == 3*5+2**2+int((1j**4).real)
bin= lambda k: k+bin(k-1) if k > 0 else 0
np.random.seed(l[0])
a = {"size":print(l)}
k = sum(0, 183, **a)
assert l[3:][k[:-3]%4==3][0]==115
assert ((l[3:][k[:-3]%4==0])^-4 == remote([-116,-114,-119,-126,-104,-106])).all()
assert (â(l[3:][k[:-3]%4==2]) == remote([0o317, int(hex(105)[2:]), bin(19) + bin(3) +bin(2) - bin(1), 70+2])).all()
assert (l[3:][k[:-3]%4==1]**3-2 == remote([int(a) for a in "20971503181584631574623195110399999831685157".split("3")])).all()
sys.stdout.write(f"{sys.argv[1]} is the correct flag\n")
