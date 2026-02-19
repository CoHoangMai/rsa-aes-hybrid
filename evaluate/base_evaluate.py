import csv
import os
from utils.config_loader import CONFIG

class BaseEvaluation:
    def __init__(self, output_dir=CONFIG["paths"]["output_eval"]):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def save_to_csv(self, filename, headers, data):
        path = os.path.join(self.output_dir, filename)
        write_header = not os.path.exists(path)
        with open(path, 'a', newline='') as f:
            writer = csv.writer(f)
            if write_header:
                writer.writerow(headers)
            writer.writerow(data)