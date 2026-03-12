import numpy as np

"""
Used to simulate an idealized version of time measurement for point multiplication,
it simulates a world where the operation a + b remains constant for the same points a and b.
No annoying schedulers to confuse you.
"""

class timer():
    def __init__(self, seed):
        np.random.seed(seed % 32)
        self.time = 0

    def update1(self):
        self.time += np.random.normal(1000,50)

    def update2(self, seed):
        np.random.seed(seed % 2**32-1)
        self.time += np.random.normal(1000,50)

    def gettime(self):
        return int(self.time)
