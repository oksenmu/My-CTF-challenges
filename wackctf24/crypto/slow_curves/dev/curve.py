from Crypto.Util.number import inverse
from time_simulator import timer

class ElipticCurveExeption(Exception):
    pass
class ElipticCurve:
    def __init__(self, a:int , b: int, mod: int) -> None:
        self.a: int = a % mod
        self.b: int = b % mod
        self.mod: int = mod

    def getpoint(self, x: int, y:int):
        if not y**2 % self.mod == (x**3+self.a*x+self.b) % self.mod:
            raise ElipticCurveExeption("Point not on curve")
        else:
            return CurvePoint(self, x, y)

    def getIdentity(self):
        return CurvePoint(self, None, 0)

    def __str__(self) -> str:
        return f"y^2 = x^3 + {self.a}x + {self.b} mod {self.mod}"
    
    def __repr__(self) -> str:
        return self.__str__()


class CurvePoint:
    def __init__(self, curve: ElipticCurve, x: int | None, y: int) -> None:
        self.curve: ElipticCurve = curve
        self.time = None
        if x == None:
            self.identity = True
        else:
            self.identity = False
            self.x: int = x % curve.mod
            self.y: int = y % curve.mod

    def pointDoubling(self):
        if self.identity:
            return CurvePoint(self.curve, None, 0)
        s = ((3*self.x**2+self.curve.a)*inverse(2*self.y, self.curve.mod)) % self.curve.mod
        x = (s**2-2*self.x) % self.curve.mod
        y = (s*(self.x-x)-self.y) % self.curve.mod
        return CurvePoint(self.curve, x, y)

    def __add__(self, other):
        if self.curve != other.curve:
            raise ElipticCurveExeption("Can't add points on different curves")
        if self.identity and other.identity:
            return CurvePoint(self.curve, None, 0)
        if self.identity:
            return CurvePoint(self.curve, other.x, other.y)
        if other.identity:
            return CurvePoint(self.curve, self.x, self.y)
        if self.x == other.x and self.y == other.y:
            return self.pointDoubling()
        s = ((other.y- self.y) * inverse(other.x - self.x, self.curve.mod)) % self.curve.mod
        x = (s**2-self.x-other.x) % self.curve.mod
        y = (s*(self.x - x)- self.y) % self.curve.mod
        return CurvePoint(self.curve, x, y)

    def __mul__(self, scalar: int):
        time = timer(self.x)
        #print(time.gettime())
        s_bit = bin(scalar)[2:]
        i = 1
        p = CurvePoint(self.curve, self.x, self.y)
        res = CurvePoint(self.curve, self.x, self.y)
        while i < len(s_bit):
            res = res+res
            time.update1()
            if s_bit[i] == "1":
                res = res+p
                time.update2(res.x)
            i = i+1
        res.time = time.gettime()
        #print(f"DEBUG: Execution time = {time.gettime()}")
        return res


    def __eq__(self, other) -> bool:
        return self.x == other.x and self.y == other.y
        
    
    def __str__(self) -> str:
        return f"x: {self.x}\ny: {self.y}" if not self.identity else "O"

    def __repr__(self) -> str:
        return self.__str__()
