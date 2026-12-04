import os
import json
import math
import matplotlib.pyplot as plt

results_dir = "results"
output_dir = "graphs"
os.makedirs(output_dir, exist_ok=True)

def compute_ci95(stdev, n):
    return 1.96 * stdev / math.sqrt(n)

def plot_benchmark_bars(json_files, algorithms, operation_labels, title, ylabel, output_file):
    means = {label: [] for label in operation_labels}
    ci95s = {label: [] for label in operation_labels}

    for alg_file in json_files:
        with open(os.path.join(results_dir, alg_file), 'r') as f:
            data = json.load(f)
            for label in operation_labels:
                if label in data and "mean" in data[label] and "stdev" in data[label]:
                    mean = data[label]["mean"]
                    stdev = data[label]["stdev"]
                    n = len(data[label]["times"])
                    ci = compute_ci95(stdev, n)
                    means[label].append(mean)
                    ci95s[label].append(ci)
                else:
                    means[label].append(0)
                    ci95s[label].append(0)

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
    ax.set_xticklabels(algorithms, rotation=45, ha="right")
    ax.legend()
    ax.grid(True, linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, output_file))
    plt.close()

# Define all test cases
test_cases = [
    # KEM - Security Levels
    {
        "title": "KEM Level 1 Encryption/Decryption",
        "algorithms": ["ML-KEM-512", "BIKE-L1", "FrodoKEM-640-AES"],
        "operations": ["encrypt", "decrypt"],
        "filename": "kem_level1.png"
    },
    {
        "title": "KEM Level 3 Encryption/Decryption",
        "algorithms": ["ML-KEM-768", "BIKE-L3", "FrodoKEM-976-AES"],
        "operations": ["encrypt", "decrypt"],
        "filename": "kem_level3.png"
    },
    {
        "title": "KEM Level 5 Encryption/Decryption",
        "algorithms": ["ML-KEM-1024", "BIKE-L5", "FrodoKEM-1344-AES"],
        "operations": ["encrypt", "decrypt"],
        "filename": "kem_level5.png"
    },

    # Signature - Security Levels
    {
        "title": "Signature Level 1 Sign/Verify",
        "algorithms": ["Dilithium2", "Falcon-512", "SPHINCS+-SHA2-128f-simple", "ML-DSA-44"],
        "operations": ["sign", "verify"],
        "filename": "sig_level1.png"
    },
    {
        "title": "Signature Level 3 Sign/Verify",
        "algorithms": ["Dilithium3", "Falcon-1024", "SPHINCS+-SHA2-192f-simple", "ML-DSA-65"],
        "operations": ["sign", "verify"],
        "filename": "sig_level3.png"
    },
    {
        "title": "Signature Level 5 Sign/Verify",
        "algorithms": ["Dilithium5", "SPHINCS+-SHA2-256f-simple", "ML-DSA-87"],
        "operations": ["sign", "verify"],
        "filename": "sig_level5.png"
    },

    # MAYO / CROSS vs standard
    {
        "title": "Signature L1: MAYO & CROSS vs ML-DSA & Dilithium",
        "algorithms": ["MAYO-1", "cross-rsdp-128-balanced", "ML-DSA-44", "Dilithium2"],
        "operations": ["sign", "verify"],
        "filename": "sig_l1_mayo_cross.png"
    },
    {
        "title": "Signature L3: MAYO & CROSS vs ML-DSA & Dilithium",
        "algorithms": ["MAYO-2", "cross-rsdp-192-balanced", "ML-DSA-65", "Dilithium3"],
        "operations": ["sign", "verify"],
        "filename": "sig_l3_mayo_cross.png"
    },
    {
        "title": "Signature L5: MAYO & CROSS vs ML-DSA & Dilithium",
        "algorithms": ["MAYO-3", "cross-rsdp-256-balanced", "ML-DSA-87", "Dilithium5"],
        "operations": ["sign", "verify"],
        "filename": "sig_l5_mayo_cross.png"
    }
]

# Ejecutar todos los casos definidos
for case in test_cases:
    files = [f"{alg}.json" for alg in case["algorithms"]]
    plot_benchmark_bars(
        json_files=files,
        algorithms=case["algorithms"],
        operation_labels=case["operations"],
        title=case["title"],
        ylabel="Time (ms)",
        output_file=case["filename"]
    )
