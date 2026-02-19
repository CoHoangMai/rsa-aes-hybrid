from typing import List
from .utils import (
    GALOIS_2, GALOIS_3, 
    GALOIS_9, GALOIS_11, GALOIS_13, GALOIS_14,
    S_BOX, INV_S_BOX
)

# ---------- State helpers ----------
def bytes2state(b: bytes) -> List[List[int]]:
    # state as 4x4 column-major
    assert len(b) == 16

    matrix = []
    for row in range(4):
        new_row = []
        for col in range(4):
            index = row + 4 * col
            new_row.append(b[index])
        matrix.append(new_row)

    return matrix

def state2bytes(s: List[List[int]]) -> bytes:
    # flatten column-major
    out = bytearray(16)
    for row in range(4):
        for col in range(4):
            out[row + 4*col] = s[row][col]
    return bytes(out)

# ---------- SubBytes ----------
def sub_bytes(s: List[List[int]]):
    for r in range(4):
        for c in range(4):
            s[r][c] = S_BOX[s[r][c]]

def inv_sub_bytes(s: List[List[int]]):
    for r in range(4):
        for c in range(4):
            s[r][c] = INV_S_BOX[s[r][c]]

# ---------- ShiftRows ----------
def shift_rows(s: List[List[int]]):
    # row r rotated left by r
    for r in range(1,4):
        s[r] = s[r][r:] + s[r][:r]

def inv_shift_rows(s: List[List[int]]):
    for r in range(1,4):
        s[r] = s[r][-r:] + s[r][:-r]

# ---------- MixColumns ----------
def mix_columns(s: List[List[int]]):
    for c in range(4):
        # Column c: s[0][c], s[1][c], s[2][c], s[3][c]
        a = [s[r][c] for r in range(4)]
        s[0][c] = GALOIS_2[a[0]] ^ GALOIS_3[a[1]] ^ a[2]           ^ a[3]
        s[1][c] = a[0]           ^ GALOIS_2[a[1]] ^ GALOIS_3[a[2]] ^ a[3]
        s[2][c] = a[0]           ^ a[1]           ^ GALOIS_2[a[2]] ^ GALOIS_3[a[3]]
        s[3][c] = GALOIS_3[a[0]] ^ a[1]           ^ a[2]           ^ GALOIS_2[a[3]]

def inv_mix_columns(s: List[List[int]]):
    # use matrix with elements 14,11,13,9
    for c in range(4):
        a = [s[r][c] for r in range(4)]
        s[0][c] = GALOIS_14[a[0]] ^ GALOIS_11[a[1]] ^ GALOIS_13[a[2]] ^ GALOIS_9[a[3]]
        s[1][c] = GALOIS_9[a[0]]  ^ GALOIS_14[a[1]] ^ GALOIS_11[a[2]] ^ GALOIS_13[a[3]]
        s[2][c] = GALOIS_13[a[0]] ^ GALOIS_9[a[1]]  ^ GALOIS_14[a[2]] ^ GALOIS_11[a[3]]
        s[3][c] = GALOIS_11[a[0]] ^ GALOIS_13[a[1]] ^ GALOIS_9[a[2]]  ^ GALOIS_14[a[3]]

# ---------- AddRoundKey ----------
def add_round_key(s: List[List[int]], rk: bytes):
    for row in range(4):
        for col in range(4):
            s[row][col] ^= rk[row + 4*col]

# ---------- AES-128 Block Encrypt ----------
def encrypt_block(block16: bytes, round_keys: List[bytes]) -> bytes:
    assert len(block16) == 16
    state = bytes2state(block16)
    Nr = 10
    add_round_key(state, round_keys[0])
    for r in range(1, Nr):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[r])
    # final round
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[Nr])
    return state2bytes(state)

# ---------- AES-128 Block Decrypt ----------
def decrypt_block(block16: bytes, round_keys: List[bytes]) -> bytes:
    assert len(block16) == 16
    state = bytes2state(block16)
    Nr = 10
    add_round_key(state, round_keys[Nr])
    inv_shift_rows(state)
    inv_sub_bytes(state)
    for r in range(Nr-1, 0, -1):
        add_round_key(state, round_keys[r])
        inv_mix_columns(state)
        inv_shift_rows(state)
        inv_sub_bytes(state)
    add_round_key(state, round_keys[0])
    return state2bytes(state)