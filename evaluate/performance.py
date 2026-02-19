import time
import os
import tracemalloc
from evaluate.base_evaluate import BaseEvaluation
from crypto.rsa.rsa_key import generate_rsa_keypair

class PerformanceBenchmark(BaseEvaluation):
    def __init__(self):
        super().__init__()

    def run_all(self, encryptor):
        print("\n--- Starting Performance Tests ---")

        self.test_keygen(iterations=3)

        temp_kp = generate_rsa_keypair(2048)
        encryptor.rsa_public = temp_kp 
        encryptor.rsa_private = temp_kp

        self.test_rsa_logic(encryptor, iterations=50)
        self.test_throughput(encryptor, iterations=3)
        print("\n[DONE")

    # time to generate a RSA key pair (1024, 2048, 4096)
    def test_keygen(self, iterations):
        print(f"\n>>> Testing RSA Key Generation (Avg of {iterations} runs)...")
        sizes = [1024, 2048, 4096]
        filename = "rsa_keygen.csv"
        headers = ["Key_Size_Bits", "Avg_Time_Sec", "Mem_Usage_MB"]

        for size in sizes:
            times = []
            peaks = []
            
            for _ in range(iterations):
                tracemalloc.start()
                start_time = time.perf_counter()
                
                generate_rsa_keypair(size)
                
                times.append(time.perf_counter() - start_time)
                _, peak = tracemalloc.get_traced_memory()
                peaks.append(peak / 1024) # Store in KB
                tracemalloc.stop()

            avg_t = sum(times) / len(times)
            avg_m = sum(peaks) / len(peaks)
            
            print(f" - RSA {size}-bit: {avg_t:.4f}s | Peak RAM: {avg_m:.2f} KB")
            self.save_to_csv(filename, headers, [size, avg_t, avg_m])
    
    # time to wrap/unwrap AES-128 key using RSA 2048
    def test_rsa_logic(self, encryptor, iterations):
        print(f"\n>>> Testing RSA Key Wrapping & Unwrapping ({iterations} runs)...")
        aes_key = os.urandom(16)
        
        wrap_times = []
        unwrap_times = []

        tracemalloc.start()

        for _ in range(iterations):
            t1 = time.perf_counter()
            encrypted_key = encryptor.wrap_key(aes_key)
            wrap_times.append(time.perf_counter() - t1)

            t2 = time.perf_counter()
            encryptor.unwrap_key(encrypted_key)
            unwrap_times.append(time.perf_counter() - t2)
        
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        avg_wrap = (sum(wrap_times) / len(wrap_times)) * 1000
        avg_unwrap = (sum(unwrap_times) / len(unwrap_times)) * 1000
        peak_kb = peak / 1024

        print(f" - RSA Wrap (Client): {avg_wrap:.4f} ms")
        print(f" - RSA Unwrap (Server): {avg_unwrap:.4f} ms")
        print(f" - Peak RAM: {peak_kb:.2f} KB")
        
        headers = ["Operation", "Avg_Time_ms", "Peak_RAM_KB"]
        self.save_to_csv("rsa_performance.csv", headers, ["Wrap", avg_wrap, peak_kb])
        self.save_to_csv("rsa_performance.csv", headers, ["Unwrap", avg_unwrap, peak_kb])

    # time to enc/dec using AES-128, along with throughput and peak memory usage
    def test_throughput(self, encryptor, iterations):
        print(f"\n>>> Testing Throughput (Avg of {iterations} runs per size)...")
        sizes_mb = [0.1, 0.2, 0.4, 0.6, 0.8, 1.0]
        filename = "throughput.csv"
        headers = ["File_Size_MB", "Avg_Enc_Sec", "Avg_Dec_Sec", "Throughput_MBs", "Peak_Mem_KB"]

        for size in sizes_mb:
            data_size_bytes = int(size * 1024 * 1024) 
            data = os.urandom(data_size_bytes)

            enc_times = []
            dec_times = []
            peak_mems = []

            for _ in range(iterations):
                encryptor.initialize_aes()
                tracemalloc.start()
                
                # Encrypt
                t1 = time.perf_counter()
                ciphertext = encryptor.encrypt(data)
                t2 = time.perf_counter()
                
                # Decrypt
                t3 = time.perf_counter()
                encryptor.decrypt(ciphertext)
                t4 = time.perf_counter()
                
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                
                enc_times.append(t2 - t1)
                dec_times.append(t4 - t3)
                peak_mems.append(peak / 1024)

            avg_enc = sum(enc_times) / len(enc_times)
            avg_dec = sum(dec_times) / len(dec_times)
            avg_mem = sum(peak_mems) / len(peak_mems)
            throughput = size / avg_enc

            print(f" - File {size}MB: Enc: {avg_enc:.4f}s | Speed: {throughput:.2f} MB/s | RAM: {avg_mem:.2f} KB")
            self.save_to_csv(filename, headers, [size, avg_enc, avg_dec, throughput, avg_mem])