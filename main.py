import time
import sys
import os
from utils.config_loader import CONFIG
import evaluate

def run_demo():
    # start Server node followed by Client node
    print("\n" + "="*40)
    print("         DEMO MODE")
    print("="*40)
    
    server_cmd = f'start "SERVER_NODE" cmd /k "{sys.executable} -m demo.server"'
    client_cmd = f'start "CLIENT_NODE" cmd /k "{sys.executable} -m demo.client"'
    
    os.system(server_cmd)
    print("[SYSTEM] Server terminal opened. Waiting for initialization...")
    time.sleep(5)
    os.system(client_cmd)
    print("[SYSTEM] Client terminal opened.")

def run_eval_mode():
    print("\n" + "="*40)
    print("         EVALUATION MODE")
    print("="*40)
    
    evaluate.run_all_evaluations()
    
    print("\n[SYSTEM] All tests completed.")

def main():
    mode = CONFIG.get("mode", "demo")
    
    if mode == "demo":
        run_demo()
    elif mode == "evaluation":
        run_eval_mode()
    else:
        print(f"[ERROR] Invalid mode '{mode}' in config.json")
        print("Available modes: 'demo', 'evaluation'")

if __name__ == "__main__":
    main()