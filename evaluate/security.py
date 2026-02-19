import random
import math
from collections import Counter
from evaluate.base_evaluate import BaseEvaluation

class SecurityBenchmark(BaseEvaluation):
    def __init__(self):
        super().__init__()

    def run_all(self, encryptor):
        print("\n--- Starting Security Analysis ---")
        self.test_avalanche(encryptor)
        self.test_entropy(encryptor)
        self.test_aes_semantic(encryptor)
        self.test_rsa_oaep_semantic(encryptor)
        self.test_integrity(encryptor)
        print("\n[DONE] Security metrics saved")

    def test_avalanche(self, encryptor, iterations=100):
        print(f"\n>>> Measuring Avalanche Effect ({iterations} samples)...")
        filename = "security_avalanche.csv"
        headers = ["Sample_ID", "Bit_Flip_Ratio_Pct"]
        
        results = []
        for i in range(iterations):
            # generate 16 bytes of random data
            msg1 = bytearray(random.getrandbits(8) for _ in range(16))

            # flip exactly 1 random bit
            msg2 = bytearray(msg1)
            byte_idx = random.randint(0, 15)
            bit_idx = random.randint(0, 7)
            msg2[byte_idx] ^= (1 << bit_idx)

            # encrypt both
            c1 = encryptor.encrypt(bytes(msg1))
            c2 = encryptor.encrypt(bytes(msg2))

            # count differing bits via XOR
            diff_bits = sum(bin(b1 ^ b2).count('1') for b1, b2 in zip(c1, c2))
            ratio = (diff_bits / (len(c1) * 8)) * 100
            results.append(ratio)
            self.save_to_csv(filename, headers, [i, ratio])

        avg_av = sum(results) / len(results)
        print(f" - Average Avalanche: {avg_av:.2f}% (Ideal: 50.00%)")


    def test_entropy(self, encryptor):
        print("\n>>> Measuring Shannon Entropy (Randomness)...")
        data = bytearray(random.getrandbits(8) for _ in range(1024))
        ciphertext = encryptor.encrypt(bytes(data))
        
        counts = Counter(ciphertext)
        total = len(ciphertext)
        entropy = -sum((count/total) * math.log2(count/total) for count in counts.values())
        
        print(f" - Entropy Score: {entropy:.4f} bits/byte (Ideal: 8.0)")
        self.save_to_csv("security_metrics.csv", ["Metric", "Value"], ["Entropy", entropy])


    def test_aes_semantic(self, encryptor):
        print("\n>>> Testing Semantic Security (CPA Resistance)...")
        msg = b"Repeatable secret message"
        
        # encrypting the same plaintext twice
        c1 = encryptor.encrypt(msg)
        c2 = encryptor.encrypt(msg)
        
        is_secure = (c1 != c2)
        status = "PASS" if is_secure else "FAIL"
        print(f" - Identical plaintexts produce unique ciphertexts: {status}")
        self.save_to_csv("security_metrics.csv", 
                         ["Metric", "Value"], ["Semantic_Security_Pass", int(is_secure)])
    

    def test_rsa_oaep_semantic(self, encryptor):
        print("\n>>> Testing RSA-OAEP Semantic Security...")
        aes_key = b"Repeatable secret message" 
        
        # encrypt the same key twice
        ct1 = encryptor.wrap_key(aes_key)
        ct2 = encryptor.wrap_key(aes_key)
        
        is_random = (ct1 != ct2)
        status = "PASS" if is_random else "FAIL"
        
        print(f" - Same AES key produced different RSA ciphertexts: {status}")
        self.save_to_csv("security_metrics.csv", 
                         ["Metric", "Value"], ["RSA_OAEP_Randomness_Pass", int(is_random)])

    def test_integrity(self, encryptor):
        print("\n>>> Testing Data Integrity (Tamper Resistance)...")
        original_msg = b"This is a secret message that is long enough for multiple blocks."
        ciphertext_original = encryptor.encrypt(original_msg)

        results = []
        tamper_detected_count = 0
        total_tests = len(ciphertext_original)

        for i in range(total_tests):
            ciphertext_tampered = bytearray(ciphertext_original)
            
            ciphertext_tampered[i] = (ciphertext_tampered[i] + 1) % 256
            
            try:
                decrypted = encryptor.decrypt(bytes(ciphertext_tampered))
                status = "FAILED (Accepted Tampered Data)"
                is_passed = 0
            except Exception:
                status = "OK (Blocked by Padding Error)"
                is_passed = 1
                tamper_detected_count += 1
            
            results.append(is_passed)
        
        detection_rate = (tamper_detected_count / total_tests) * 100
        print(f"--- Results ---")
        print(f"Total Bytes Tested: {total_tests}")
        print(f"Tamper Detection Rate: {detection_rate:.2f}%")
        print(f"Conclusion: {'UNSAFE' if detection_rate < 100 else 'SECURE'}")

        self.save_to_csv("security_metrics.csv", 
                     ["Metric", "Value"], 
                     ["Integrity_Detection_Rate", f"{detection_rate}%"])
    
    