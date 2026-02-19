from typing import List
from .utils import S_BOX

# Left-most bytes of Round constants for AES-128
# (Could be caculated by bitwise left shift, if overflow then XOR with 0x11B))
RCON = [
    0x00,
    0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36,
]


# ---------- Key expansion (AES-128) ----------
# From 16-byte key, expands to 11 round with 16 bytes for each (total 176 bytes)
def key_expansion(key: bytes) -> List[List[int]]:
    assert len(key) == 16
    
    Nk = 4  # words in key
    Nb = 4  # words in a state
    Nr = 10 # AES-128 has 10 rounds

    w = [0] * (Nb * (Nr + 1) * 4)  # array with 176 elements

    # fill first Nk words (16 bytes) with key
    for i in range(16):
        w[i] = key[i]

    # expand
    i = Nk
    while i < Nb * (Nr + 1):
        # generate 4 bytes
        t = [w[4*(i-1)+j] for j in range(4)] # take the previous word 

        # if this is a new round
        if i % Nk == 0:
            # RotWord: [a0, a1, a2, a3] -> [a1, a2, a3, a0]
            t = t[1:] + t[:1]
            # SubWord: use S-box to sub each byte in word
            t = [S_BOX[b] for b in t]
            # Rcon: XOR first byte with Rcon
            t[0] ^= RCON[i//Nk]

        # w[i] = w[i-Nk] XOR t
        for j in range(4):
            w[4*i + j] = w[4*(i-Nk) + j] ^ t[j]

        i += 1

    # convert to round keys as list of 11 16-byte lists
    round_keys = []
    for r in range(Nr + 1):
        start = 16 * r
        round_keys.append(bytes(w[start:start+16]))
        
    return round_keys