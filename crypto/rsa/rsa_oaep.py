import hashlib
import secrets
from .rsa_core import modinv
from typing import Tuple

# helper conversions (pkcs1)
def i2osp(x: int, x_len: int) -> bytes:
    if x < 0 or x >= 256**x_len:
        raise ValueError("integer too large")
    return x.to_bytes(x_len, "big") # big-endian

def os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")

# MGF1 using SHA-256
def mgf1(seed: bytes, mask_len: int, hash_algo=hashlib.sha256) -> bytes:
    # output of hash, SHA-256 -> 32 bytes
    hlen = hash_algo().digest_size

    if mask_len > (1 << 32) * hlen:
        raise ValueError("mask too long")
    
    T = bytearray()
    for counter in range(0, (mask_len + hlen - 1) // hlen): # ceil(mask_len/hash_len)
        C = i2osp(counter, 4) # 4 bytes
        T.extend(hash_algo(seed + C).digest())

    return bytes(T[:mask_len])

# OAEP encode / decode using SHA-256 (RFC 8017)
def oaep_encode(message: bytes, k: int, label: bytes = b"", hash_algo=hashlib.sha256) -> bytes:
    """
    message: bytes to encode
    k: intended length in bytes of RSA modulus (i.e., octet length of n)
    returns: encoded message EM of length k
    """
    h = hash_algo()
    hlen = h.digest_size
    mlen = len(message)
    if mlen > k - 2*hlen - 2:
        raise ValueError("message too long")
    
    # create data block
    lhash = hash_algo(label).digest()
    ps = b"\x00" * (k - mlen - 2*hlen - 2)  # padding string
    db = lhash + ps + b"\x01" + message

    # create mask for db using seed then xor with db
    seed = secrets.token_bytes(hlen)
    db_mask = mgf1(seed, k - hlen - 1, hash_algo)
    masked_db = bytes(x ^ y for x, y in zip(db, db_mask))

    # create mask for seed using db then xor with seed
    seed_mask = mgf1(masked_db, hlen, hash_algo)
    masked_seed = bytes(x ^ y for x, y in zip(seed, seed_mask))

    em = b"\x00" + masked_seed + masked_db
    assert len(em) == k
    return em

def oaep_decode(em: bytes, k: int, label: bytes = b"", hash_algo=hashlib.sha256) -> bytes:
    h = hash_algo()
    hlen = h.digest_size

    if len(em) != k or k < 2*hlen + 2:
        raise ValueError("decryption error")
    if em[0] != 0x00:
        raise ValueError("decryption error")
    
    masked_seed = em[1:1+hlen]
    masked_db = em[1+hlen:]
    seed_mask = mgf1(masked_db, hlen, hash_algo)
    seed = bytes(x ^ y for x, y in zip(masked_seed, seed_mask))
    db_mask = mgf1(seed, k - hlen - 1, hash_algo)
    db = bytes(x ^ y for x, y in zip(masked_db, db_mask))

    lhash = h.digest()
    lhash_prime = db[:hlen]
    if lhash_prime != lhash:
        raise ValueError("decryption error (lHash mismatch)")
    
    # find 0x01 separator
    rest = db[hlen:]
    # rest = PS || 0x01 || M
    try:
        idx = rest.index(b"\x01")
    except ValueError:
        raise ValueError("decryption error (0x01 not found)")
    message = rest[idx+1:]
    return message

# Raw RSA primitives
def rsa_encrypt_raw(m_int: int, e: int, n: int) -> int:
    return pow(m_int, e, n) # c = m^e (mod n)

def rsa_decrypt_raw(c_int: int, d: int, n: int) -> int:
    return pow(c_int, d, n) # m = c^d (mod n)

# High-level wrappers
def rsa_oaep_encrypt(message: bytes, pubkey, label: bytes = b"", hash_algo=hashlib.sha256) -> bytes:
    # pubkey: (n, e) as ints
    # returns ciphertext bytes of length k

    if isinstance(pubkey, dict):
        n = pubkey["n"]
        e = pubkey["e"]
    else:
        n, e = pubkey
        
    k = (n.bit_length() + 7) // 8 # numbers of bytes for n

    em = oaep_encode(message, k, label, hash_algo)
    m_int = os2ip(em)
    c_int = rsa_encrypt_raw(m_int, e, n)
    return i2osp(c_int, k)

def rsa_oaep_decrypt(ciphertext: bytes, privkey: Tuple[int,int,int], label: bytes = b"", hash_algo=hashlib.sha256) -> bytes:
    # privkey: (n, d, maybe e) as ints (expect n,d present)
    # ciphertext length must be k

    if isinstance(privkey, dict):
        n = privkey["n"]
        d = privkey["d"]
    else:
        n, d = privkey[:2]
        
    k = (n.bit_length() + 7) // 8
    if len(ciphertext) != k:
        raise ValueError("decryption error (bad ciphertext length)")
    
    c_int = os2ip(ciphertext)
    m_int = rsa_decrypt_raw(c_int, d, n)
    em = i2osp(m_int, k)
    return oaep_decode(em, k, label, hash_algo)
