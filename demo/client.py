import socket
import threading
import json
import os
from utils.config_loader import CONFIG
from crypto.encryptor import HybridEncryptor
from crypto.rsa.rsa_key import load_key_json

class Client:
    def __init__(self):
        self.host = CONFIG["network"]["host"]
        self.port = CONFIG["network"]["port"]
        self.use_encrypt = CONFIG["crypto"]["use_encrypt"]

        self.pub_path = CONFIG["paths"]["public_key"]
        self.rsa_public = self._load_public_key()

        self.crypto = HybridEncryptor(
            use_encrypt=self.use_encrypt,
            rsa_public=self.rsa_public
        )

        self.sock = None
        self.running = True

    def _load_public_key(self):
        if self.use_encrypt:
            if not os.path.exists(self.pub_path):
                print(f"[CLIENT] Error: Public key not found at {self.pub_path}")
                print("[CLIENT] Start Server first to generate keys.")
                return None
            return load_key_json(self.pub_path)
        return None

    def connect(self):
        if not self.rsa_public and self.use_encrypt:
            print("[CLIENT] Aborting: Encryption enabled but no public key found.")
            return
        
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((self.host, self.port))
            print(f"[CLIENT] Connected to server {self.host}:{self.port}")

            if self.use_encrypt:
                self._send_aes_key()

            threading.Thread(target=self.recv_loop, daemon=True).start()
            self.send_loop()
        except ConnectionRefusedError:
            print("[CLIENT] Error: Could not connect to Server. Is it running?")
        except KeyboardInterrupt:
            self.shutdown()

    def _send_aes_key(self):
        print("[CLIENT] Initializing AES session...")
        key = self.crypto.initialize_aes()
        enc_key = self.crypto.wrap_key(key)

        packet = {"enc_key": enc_key.hex()}
        self.sock.sendall(json.dumps(packet).encode())
        print("[CLIENT] AES key sent to server.")


    def recv_loop(self):
        while self.running:
            try:
                data = self.sock.recv(4096)
                if not data:
                    print("[CLIENT] Server disconnected")
                    break
                
                if self.use_encrypt:
                    print(f"\n[SERVER]: {data.decode('utf-8', errors='replace')}")

                msg_bytes = self.crypto.decrypt(data)
                msg = msg_bytes.decode()
                
                if msg.lower() == "exit":
                    print("\n[CLIENT] Server requested to close connection.")
                    self.shutdown()
                    break

                if self.use_encrypt:
                    print(f"\nDecrypted: {msg}")
                else:
                    print(f"\n[SERVER]: {msg}")
                print("[Client]: ", end="", flush=True)
            except:
                break

    def send_loop(self):
        while self.running:
            try:
                msg = input("[Client]: ")
                if not self.running: break

                ciphertext = self.crypto.encrypt(msg.encode())
                if self.use_encrypt:
                    print(f"[DEBUG] AES Ciphertext: {ciphertext.decode('utf-8', errors='replace')}")
                if self.sock:
                    self.sock.sendall(ciphertext)

                if msg.lower() == "exit":
                    self.shutdown()
                    break
            except (OSError, BrokenPipeError):
                break
            except Exception as e:
                print(f"[CLIENT] Send error: {e}")
                break


    def shutdown(self):
        if not self.running: return
        self.running = False
        print("\n[CLIENT] Shutting down...")

        if self.sock:
            self.sock.shutdown(socket.SHUT_RDWR) 
            self.sock.close()
            self.sock = None
        
        os._exit(0)

if __name__ == "__main__":
    c = Client()
    c.connect()
