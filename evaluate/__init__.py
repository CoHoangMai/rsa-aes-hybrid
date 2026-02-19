from .performance import PerformanceBenchmark
from .security import SecurityBenchmark
from crypto.encryptor import HybridEncryptor

def run_all_evaluations():
    try:
        # use a shared encryptor instance for all tests
        encryptor = HybridEncryptor(use_encrypt=True)
        encryptor.initialize_aes()

        # run performance  
        perf_suite = PerformanceBenchmark()
        perf_suite.run_all(encryptor)

        # run security 
        sec_suite = SecurityBenchmark()
        sec_suite.run_all(encryptor)

        print("\n" + "="*60)
        print("   SUCCESS: ALL METRICS SAVED")
        print("="*60)

    except Exception as e:
        print(f"\n[!] Critical Error during benchmarking: {e}")
        print("Please ensure crypto modules are correctly configured.")