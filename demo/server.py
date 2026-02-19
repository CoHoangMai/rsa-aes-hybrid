import socket
import threading
import json
import os
from utils.config_loader import CONFIG
from crypto.encryptor import HybridEncryptor
from crypto.rsa.rsa_key import load_key_json, save_key_json, generate_rsa_keypair, get_public_part

class Server:
    def __init__(self):
        self.host = CONFIG["network"]["host"]
        self.port = CONFIG["network"]["port"]
        self.use_encrypt = CONFIG["crypto"]["use_encrypt"]

        self.rsa_private = self._prepare_rsa_keys() if self.use_encrypt else None
        self.crypto = HybridEncryptor(
            use_encrypt=self.use_encrypt,
            rsa_private=self.rsa_private
        )

        self.conn = None
        self.sock = None
        self.running = True

    def _prepare_rsa_keys(self):
        key_dir = CONFIG["paths"]["key_dir"]
        pub_path = CONFIG["paths"]["public_key"]
        priv_path = CONFIG["paths"]["private_key"]

        os.makedirs(key_dir, exist_ok=True)
        if not os.path.exists(priv_path):
            print("[SERVER] No RSA keys found. Generating...")
            k_size = CONFIG["crypto"]["rsa"]["key_size"]
            full_key = generate_rsa_keypair(k_size)
            save_key_json(pub_path, get_public_part(full_key))
            save_key_json(priv_path, full_key)
            print(f"[SERVER] Keys saved to {self.key_dir}")
            return full_key
        else:
            print(f"[SERVER] Loading existing RSA keys from {priv_path}")
            return load_key_json(priv_path)

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((self.host, self.port))
        self.sock.listen(1)
        print(f"[SERVER] Listening on {self.host}:{self.port} ...")

        try:
            self.conn, addr = self.sock.accept()
            print(f"[SERVER] Client connected:", addr)

            if self.use_encrypt:
                self._recv_aes_key()

            threading.Thread(target=self.recv_loop, daemon=True).start()
            self.send_loop()
        except KeyboardInterrupt:
            self.shutdown()

    def _recv_aes_key(self):
        print("[SERVER] Waiting for AES key packet...")
        packet = self.conn.recv(4096)
        data = json.loads(packet.decode())

        enc_key = bytes.fromhex(data["enc_key"])
        aes_key = self.crypto.unwrap_key(enc_key)

        self.crypto.load_aes(aes_key)
        print("[SERVER] AES session established.")

    def recv_loop(self):
        while self.running:
            try:
                data = self.conn.recv(4096)
                if not data:
                    print("[SERVER] Client disconnected")
                    break

                if self.use_encrypt:
                    print(f"\n[CLIENT]: {data.decode('utf-8', errors='replace')}")

                msg_bytes = self.crypto.decrypt(data)
                msg = msg_bytes.decode()
                if msg.lower() == "exit":
                    print("\n[SERVER] Client requested to close connection.")
                    self.shutdown()
                    break
                
                if self.use_encrypt:
                    print(f"\nDecrypted: {msg}")
                else:
                    print(f"\n: {msg}")
            
                print("[Server]: ", end="", flush=True)
            except:
                break

    def send_loop(self):
        while self.running:
            try:
                msg = input("[Server]: ")
                if not self.running: break

                ciphertext = self.crypto.encrypt(msg.encode())

                if self.use_encrypt:
                    print(f"[DEBUG] AES Ciphertext: {ciphertext.decode('utf-8', errors='replace')}")

                self.conn.sendall(ciphertext)

                if msg.lower() == "exit":
                    self.shutdown()
                    break
            except (OSError, BrokenPipeError):
                break
            except Exception as e:
                print(f"[SERVER] Send error: {e}")
                break
    
    def shutdown(self):
        if not self.running: return
        self.running = False
        print("\n[SERVER] Shutting down...")

        if self.conn: self.conn.close()
        if self.sock:
            self.sock.close()
            self.sock = None
        
        os._exit(0)

if __name__ == "__main__":
    srv = Server()
    srv.start()
