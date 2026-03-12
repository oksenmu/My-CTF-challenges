from sage.all import *
from curve_parameters import a, b, gx, gy, n, p
from curve import ElipticCurve as myEC
import secrets

K = GF(p)
E = EllipticCurve(K, (a, b))
G = E(gx, gy)

my_E = myEC(a, b, p)
my_G = my_E.getpoint(gx, gy)


def test_mult():
    l = len(bin(n)[2:])
    sd = [secrets.randbelow(n-1)+1 for _ in range(l)]
    for i in range(len(sd)):
        sagePoint = G*sd[i]
        myPoint = my_G*sd[i]
        assert sagePoint[0] == myPoint.x
        assert sagePoint[1] == myPoint.y

def test_double():
    sagePoint = G
    myPoint = my_G
    assert sagePoint[0] == myPoint.x
    assert sagePoint[1] == myPoint.y
    for _ in range(500):
        sagePoint = sagePoint+sagePoint
        myPoint = myPoint+myPoint
        assert sagePoint[0] == myPoint.x
        assert sagePoint[1] == myPoint.y

def test_add():
    sagePoint = G
    myPoint = my_G
    assert sagePoint[0] == myPoint.x
    assert sagePoint[1] == myPoint.y
    for _ in range(500):
        sagePoint = sagePoint+sagePoint+sagePoint
        myPoint = myPoint+myPoint+myPoint
        assert sagePoint[0] == myPoint.x
        assert sagePoint[1] == myPoint.y


test_double()
test_add()
test_mult()
print("Tests completed, and pased")
