import json
from pathlib import Path
from typing import Dict
from .rsa_core import generate_prime, modinv

def generate_rsa_keypair(bits: int = 2048, e: int = 65537) -> dict:
    # Generate {n, e, d, p, q} 
    
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue

        n = p * q
        # ensure n has the requested size
        if n.bit_length() != bits:
            continue

        phi = (p - 1) * (q - 1)
        try:
            d = modinv(e, phi)
            break
        except ValueError:
            # e and phi not coprime, try new primes
            continue
    return {"n": n, "e": e, "d": d, "p": p, "q": q}

# def keypair_to_json(keydict: dict) -> str:
#     # Convert ints to hex strings for safe JSON storage
#     j = {k: hex(v) for k, v in keydict.items()}
#     return json.dumps(j, indent=2)

# def json_to_keypair(s: str) -> dict:
#     j = json.loads(s)
#     return {k: int(v, 16) for k, v in j.items()}

def save_key_json(path: str, keydict: Dict[str, int]) -> None:
    # save key dict to JSON, converting ints to hex strings.
    hex_dict = {k: hex(v) for k, v in keydict.items()}

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)  

    with open(p, "w") as f:
        json.dump(hex_dict, f, indent=2)

    print(f"[rsa_key_io] Saved key to {path}")

def load_key_json(path: str) -> Dict[str, int]:
    # load key from JSON, convert hex strings back to ints
    p = Path(path)
    with open(p, "r") as f:
        hex_dict = json.load(f)

    int_dict = {k: int(v, 16) for k, v in hex_dict.items()}
    return int_dict

def get_public_part(key_dict: Dict[str, int]) -> Dict[str, int]:
    # extract public (n, e) from full key dict
    return {"n": key_dict["n"], "e": key_dict["e"]}
