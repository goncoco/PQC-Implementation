import json
import matplotlib.pyplot as plt
import os

import math

def plot_benchmark_bars(json_files, algorithms, operation_labels, title, ylabel, output_file):
    means = {label: [] for label in operation_labels}
    ci95s = {label: [] for label in operation_labels}

    for alg_file in json_files:
        with open(alg_file, 'r') as f:
            data = json.load(f)
            for label in operation_labels:
                if label in data and "mean" in data[label] and "stdev" in data[label]:
                    mean = data[label]["mean"]
                    stdev = data[label]["stdev"]
                    n = len(data[label]["times"])  # Obtener número de muestras
                    ci95 = 1.96 * stdev / math.sqrt(n)

                    means[label].append(mean)
                    ci95s[label].append(ci95)

    x = range(len(algorithms))
    width = 0.35

    fig, ax = plt.subplots()
    for i, label in enumerate(operation_labels):
        offset = (i - len(operation_labels)/2) * width
        ax.bar(
            [p + offset for p in x],
            means[label],
            width,
            yerr=ci95s[label],
            capsize=5,
            label=label
        )

    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.set_xticks(list(x))
    ax.set_xticklabels(algorithms, rotation=45)
    ax.legend()
    ax.grid(True, linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(output_file)
    plt.close()


# ------------------------
# Paths to JSON result files
kem_algorithms = ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']
kem_files = [f"results_100/{alg}.json" for alg in kem_algorithms]

dilithium_algorithms = ['Dilithium2', 'Dilithium3', 'Dilithium5']
dilithium_files = [f"results_100/{alg}.json" for alg in dilithium_algorithms]

# ------------------------
# Generate KEM graph
plot_benchmark_bars(
    json_files=kem_files,
    algorithms=kem_algorithms,
    operation_labels=["encrypt", "decrypt"],
    title="ML-KEM Encryption/Decryption Performance",
    ylabel="Time (ms)",
    output_file="kem_performance.png"
)

# Generate Dilithium graph
plot_benchmark_bars(
    json_files=dilithium_files,
    algorithms=dilithium_algorithms,
    operation_labels=["sign", "verify"],
    title="Dilithium Signature/Verification Performance",
    ylabel="Time (ms)",
    output_file="dilithium_performance.png"
)
