import os
from crypto.aes.cbc_mode import AESCipher
from crypto.rsa.rsa_oaep import rsa_oaep_encrypt, rsa_oaep_decrypt

class HybridEncryptor:
    def __init__(self, use_encrypt: bool, rsa_public=None, rsa_private=None):
        self.use_encrypt = use_encrypt
        self.aes = None
        self.rsa_public = rsa_public
        self.rsa_private = rsa_private

    def initialize_aes(self) -> bytes:
        key = os.urandom(16) # AES-128
        self.aes = AESCipher(key)
        return key

    def load_aes(self, key):
        self.aes = AESCipher(key)

    def wrap_key(self, aes_key: bytes) -> bytes:
        if not self.use_encrypt:
            return aes_key
        if not self.rsa_public:
            raise ValueError("RSA Public Key is missing!")
        return rsa_oaep_encrypt(aes_key, self.rsa_public)
    
    def unwrap_key(self, encrypted_key: bytes) -> bytes:
        if not self.use_encrypt:
            return encrypted_key
        if not self.rsa_private:
            raise ValueError("RSA Private Key is missing!")
        return rsa_oaep_decrypt(encrypted_key, self.rsa_private)

    def encrypt(self, msg: bytes) -> bytes:
        if not self.use_encrypt or not self.aes:
            return msg
        
        fresh_iv = os.urandom(16)  
        ciphertext = self.aes.encrypt_cbc(msg, fresh_iv)
        
        return fresh_iv + ciphertext

    def decrypt(self, data: bytes) -> bytes:
        if not self.use_encrypt or not self.aes:
            return data
        
        if len(data) < 16:
            raise ValueError("Ciphertext too short (missing IV)")
        
        iv = data[:16]
        actual_ciphertext = data[16:]

        return self.aes.decrypt_cbc(actual_ciphertext, iv)

