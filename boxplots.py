import os
import json
import matplotlib.pyplot as plt

results_dir = "results_1k"
output_dir = "boxplots"
os.makedirs(output_dir, exist_ok=True)

files = sorted(f for f in os.listdir(results_dir) if f.endswith(".json"))

# Filter files by algorithm family
mlkem_files = [f for f in files if "ML-KEM" in f]
dilithium_files = [f for f in files if "Dilithium" in f]


def plot_boxplot(data_dict, output_file, title):
    # Standard Tukey boxplot over every sample: box = Q1..Q3, whiskers reach
    # the furthest sample within 1.5 * IQR, anything beyond is drawn as an outlier.
    plt.figure(figsize=(10, 6))
    plt.boxplot(list(data_dict.values()), tick_labels=list(data_dict.keys()),
                whis=1.5, showmeans=True)
    plt.ylabel("Time (ms)")
    plt.title(title)
    plt.grid(True)
    plt.xticks(rotation=15)
    plt.tight_layout()
    plt.savefig(output_file)
    plt.close()
    print(f"Saved boxplot to {output_file}")


def load_times(fnames, operation):
    op_data = {}
    for fname in fnames:
        with open(os.path.join(results_dir, fname), "r") as f:
            data = json.load(f)
        if operation in data and "times" in data[operation]:
            op_data[fname.replace(".json", "")] = data[operation]["times"]
    return op_data


for family, fnames, operations in [
    ("ML-KEM", mlkem_files, ["encrypt", "decrypt"]),
    ("Dilithium", dilithium_files, ["sign", "verify"]),
]:
    for operation in operations:
        op_data = load_times(fnames, operation)
        if op_data:
            plot_boxplot(
                op_data,
                os.path.join(output_dir, f"{family}_{operation}_boxplot.png"),
                f"{family} {operation.capitalize()} Time Distribution",
            )
