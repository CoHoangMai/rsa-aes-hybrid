import socket
import threading

class Client:
    def __init__(self, host="127.0.0.1", port=5000):
        self.host = host
        self.port = port
        self.sock = None

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))
        print(f"[CLIENT] Connected to server {self.host}:{self.port}")

        threading.Thread(target=self.recv_loop, daemon=True).start()
        self.send_loop()

    def recv_loop(self):
        while True:
            try:
                data = self.sock.recv(4096)
                if not data:
                    print("[CLIENT] Server disconnected")
                    break
                print(f"\n[Server]: {data.decode()}")
            except:
                break

    def send_loop(self):
        while True:
            msg = input()
            self.sock.sendall(msg.encode())
