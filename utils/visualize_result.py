import pandas as pd
import matplotlib.pyplot as plt
import os
import warnings
from config_loader import CONFIG

warnings.filterwarnings("ignore")
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
    "axes.edgecolor": "black",
    "grid.linestyle": ":",
    "grid.alpha": 0.5
})

results_dir = CONFIG["paths"]["output_eval"]
output_dir = CONFIG["paths"]["output_charts"]
os.makedirs(output_dir, exist_ok=True)

def plot_rsa_keygen():
    print(">>> Generating RSA KeyGen Line Chart...")
    path = f"{results_dir}/rsa_keygen.csv"
    if not os.path.exists(path): return
    
    df = pd.read_csv(path)
    df['Key_Size_Bits'] = df['Key_Size_Bits'].astype(int)
    df = df.groupby('Key_Size_Bits').mean().reset_index().sort_values('Key_Size_Bits')
    
    plt.figure(figsize=(7, 5))
    plt.plot(df['Key_Size_Bits'], df['Avg_Time_Sec'], marker='o', color='black', linewidth=1.5, mfc='white')
    
    plt.title('Độ phức tạp thời gian sinh khóa RSA', fontweight='bold')
    plt.xlabel('Kích thước khóa (Bits)')
    plt.ylabel('Thời gian (Giây)')
    plt.xticks([1024, 2048, 4096])
    
    plt.ylim(0, df['Avg_Time_Sec'].max() * 1.2)
    
    for x, y in zip(df['Key_Size_Bits'], df['Avg_Time_Sec']):
        plt.annotate(f'{y:.2f}s', (x, y), textcoords="offset points", 
                     xytext=(0,10), ha='center', fontsize=9, fontweight='bold')
        
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(f"{output_dir}/rsa_keygen_time.png", dpi=300)
    plt.close()

def plot_throughput_performance():
    print(">>> Generating Throughput & Efficiency Charts...")
    path = f"{results_dir}/throughput.csv"
    if not os.path.exists(path): return
    
    df = pd.read_csv(path)
    col_map = {
        'Avg_Enc_Sec': 'Avg_Enc_Sec', 'Enc_Time_Sec': 'Avg_Enc_Sec',
        'Avg_Dec_Sec': 'Avg_Dec_Sec', 'Dec_Time_Sec': 'Avg_Dec_Sec',
        'Peak_Mem_KB': 'Peak_Mem_KB', 'Mem_Peak_MB': 'Peak_Mem_KB'
    }
    df = df.rename(columns=col_map)
    df['File_Size_MB'] = df['File_Size_MB'].astype(float)
    df = df.groupby('File_Size_MB').mean().reset_index().sort_values('File_Size_MB')

    # --- Chart 1: Time Usage ---
    plt.figure(figsize=(8, 6))
    plt.plot(df['File_Size_MB'], df['Avg_Enc_Sec'], marker='o', ls='-', color='black', label='Encryption')
    plt.plot(df['File_Size_MB'], df['Avg_Dec_Sec'], marker='s', ls='--', color='gray', label='Decryption')
    
    max_time = max(df['Avg_Enc_Sec'].max(), df['Avg_Dec_Sec'].max())
    plt.ylim(0, max_time * 1.25)

    plt.title('Thời gian xử lý AES-CBC', fontweight='bold')
    plt.xlabel('Kích thước tệp (MB)')
    plt.ylabel('Thời gian (Giây)')
    plt.legend(loc='upper left')
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(f"{output_dir}/aes_processing_time.png", dpi=300)
    plt.close()

    # --- Chart 2: Memory Usage ---
    plt.figure(figsize=(8, 6))
    df['Mem_MB'] = df['Peak_Mem_KB'] / 1024
    plt.plot(df['File_Size_MB'], df['Mem_MB'], marker='D', color='black', linewidth=1.5)
    
    plt.ylim(0, df['Mem_MB'].max() * 1.2)
    
    for x, y in zip(df['File_Size_MB'], df['Mem_MB']):
        plt.annotate(f'{y:.2f} MB', (x, y), textcoords="offset points", xytext=(0,10), ha='center', fontsize=9, fontweight='bold')
    
    plt.title('Dung lượng bộ nhớ tiêu thụ nhiều nhất trong một thời điểm', fontweight='bold')
    plt.xlabel('Kích thước tệp (MB)')
    plt.ylabel('Sử dụng RAM (MB)')
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(f"{output_dir}/memory_usage.png", dpi=300)
    plt.close()

if __name__ == "__main__":
    plot_rsa_keygen()
    plot_throughput_performance()
    print(f"\n[SUCCESS] Charts with data labels saved in: {output_dir}")