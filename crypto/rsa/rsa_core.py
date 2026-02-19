import secrets

def is_probable_prime(n: int, k: int = 8) -> bool:
    # Miller-Rabin primality test
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n % p == 0:
            return n == p
        
    # write n-1 as d*(2^s)
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2  # in [2, n-2]
        x = pow(a, d, n)  # a^d mod n
        if x == 1 or x == n - 1: 
            continue
        
        # square x for s-1 times
        for __ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break   # if x becomes n-1 then it's probably prime
        else:
            return False
        
    return True

def generate_prime(bits: int) -> int:
    # generate a prime number of 'bits' bits.
    assert bits >= 16
    while True:
        # ensure top bit set to get proper size, and odd
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p, k=10):
            return p

def egcd(a: int, b: int):
    # Extended Euclidean
    # returns (g, x, y) such that ax + by = g = gcd(a,b)
    if b == 0:
        return (a, 1, 0)
    else:
        g, x1, y1 = egcd(b, a % b)
        return (g, y1, x1 - (a // b) * y1)

def modinv(a: int, m: int) -> int:
    # Modular inverse of a mod m.
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("modinv does not exist")
    return x % m
