from crypto.aes.utils import xor_bytes, pkcs7_pad, pkcs7_unpad
from crypto.aes.aes_core import encrypt_block, decrypt_block
from crypto.aes.key_schedule import key_expansion

class AESCipher:
    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError("This implementation supports AES-128 (16-byte key) only")
        self.key = key
        self.round_keys = key_expansion(key)

    def encrypt_cbc(self, plaintext: bytes, iv: bytes) -> bytes:
        if len(iv) != 16:
            raise ValueError("IV must be 16 bytes")
        plaintext_padded = pkcs7_pad(plaintext, 16)
        blocks = [plaintext_padded[i:i+16] for i in range(0, len(plaintext_padded), 16)]

        prev = iv
        out = bytearray()
        for blk in blocks:
            x = xor_bytes(blk, prev)
            enc = encrypt_block(x, self.round_keys)
            out.extend(enc)
            prev = enc
        return bytes(out)

    def decrypt_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:
        if len(iv) != 16:
            raise ValueError("IV must be 16 bytes")
        if len(ciphertext) % 16 != 0:
            raise ValueError("Ciphertext length must be multiple of 16")
        blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
        
        prev = iv
        out = bytearray()
        for blk in blocks:
            dec = decrypt_block(blk, self.round_keys)
            out.extend(xor_bytes(dec, prev))
            prev = blk
        return pkcs7_unpad(bytes(out), 16)
