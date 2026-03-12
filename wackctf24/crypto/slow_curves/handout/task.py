#!/bin/env python3

from curve import ElipticCurve, ElipticCurveExeption
from curve_parameters import a, b, gx, gy, n, p
from flag import FLAG
import secrets

c = ElipticCurve(a, b, p)
G = c.getpoint(gx, gy)

alice_secret_key = secrets.randbelow(n-1)+1
alice_public_key = G * alice_secret_key
print(f"DEBUG: Execution time = {alice_public_key.time}")

print("Alice public key:")
print(alice_public_key)
print()

def guess():
    print("Proove that it is insecure by guessing the 64 first bits of alices secret key")
    x = input("secret: ")
    if x == bin(alice_secret_key)[2:66]:
        print("Whow, thanks for telling me it was insecure")
        print("Here is a flag for your effort: " + FLAG)
        exit()
    else:
        print(f"That is wrong, the secret was {alice_secret_key}")
        exit()

def key_exchange():
    print("Give me your public key")
    x = input("x: ")
    y = input("y: ")
    try:
        p = c.getpoint(int(x), int(y)) 
    except ElipticCurveExeption:
        print("That point is not on the curve")
        return
    shared = p * alice_secret_key
    print(f"DEBUG: Execution time = {shared.time}")

    

def test():
    print("Fist give me a point")
    x = input("x: ")
    y = input("y: ")
    try:
        p = c.getpoint(int(x), int(y)) 
    except ElipticCurveExeption:
        print("That point is not on the curve")
        return
    print("Now give me a scalar")
    s = input("> ")
    test = p*int(s)
    print(f"DEBUG: Execution time = {test.time}")
    print(test)

def bulk_test():
    print("First give me a list of points")
    l = [ e.split(",") for e in input("x_1,y_1;x_2,y_2;x_3,y_3;...;x_n,y_n: " ).split(";")]
    try:
        points = [c.getpoint(int(e[0]), int(e[1])) for e in l]
    except ElipticCurveExeption:
        print("One of the points are not valid")
        return
    print("Now give me a scalar")
    s = int(input("> "))
    tests = [p*s for p in points]
    print(f"Results: = {[(t, t.time) for t in tests]}")
    print(test)

def bulk_exchange():
    print("First give me a list of points")
    l = [ e.split(",") for e in input("x_1,y_1;x_2,y_2;x_3,y_3;...;x_n,y_n: " ).split(";")]
    try:
        points = [c.getpoint(int(e[0]), int(e[1])) for e in l]
    except ElipticCurveExeption:
        print("One of the points are not valid")
        return
    tests = [p*alice_secret_key for p in points]
    print(f"Results: = {[(t, t.time) for t in tests]}")
    print(test)

while True:
    options = {"1":guess, "2":key_exchange, "3":test, "4":bulk_test, "5":bulk_exchange}
    print("\nWhat do you want to do (1/2/3/4/5)")
    print("1. Guess the shared secret")
    print("2. Key exchange with Alice")
    print("3. Test the library")
    print("4. Bulk test the library")
    print("5. Bulk exchange")
    choice = input("> ")
    if choice in options:
        options[choice]()
    else:
        print("invalid option")

