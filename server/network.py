import socket
import threading

class Server:
    def __init__(self, host="127.0.0.1", port=5000):
        self.host = host
        self.port = port
        self.conn = None
        self.addr = None

    def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind((self.host, self.port))
        s.listen(1)
        print(f"[SERVER] Listening on {self.host}:{self.port} ...")

        self.conn, self.addr = s.accept()
        print(f"[SERVER] Client connected:", self.addr)

        threading.Thread(target=self.recv_loop, daemon=True).start()
        self.send_loop()

    def recv_loop(self):
        while True:
            try:
                data = self.conn.recv(4096)
                if not data:
                    print("[SERVER] Client disconnected")
                    break
                print(f"\n[Client]: {data.decode()}")
            except:
                break

    def send_loop(self):
        while True:
            msg = input()
            self.conn.sendall(msg.encode())
