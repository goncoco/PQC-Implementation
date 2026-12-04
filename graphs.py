import os
import json
import math
import matplotlib.pyplot as plt

from algorithms import nist_level, sizes

results_dir = "results_1k"
output_dir = "graphs"
os.makedirs(output_dir, exist_ok=True)

def compute_ci95(stdev, n):
    return 1.96 * stdev / math.sqrt(n)

def plot_benchmark_bars(json_files, algorithms, operation_labels, title, ylabel, output_file,
                        source_dir=results_dir, error="ci95", log_scale=False):
    # error="ci95": 95% confidence interval of the mean; error="stdev": +/- one standard deviation
    means = {label: [] for label in operation_labels}
    errors = {label: [] for label in operation_labels}

    for alg_file in json_files:
        with open(os.path.join(source_dir, alg_file), 'r') as f:
            data = json.load(f)
            for label in operation_labels:
                if label in data and "mean" in data[label] and "stdev" in data[label]:
                    stdev = data[label]["stdev"]
                    n = len(data[label]["times"])
                    means[label].append(data[label]["mean"])
                    errors[label].append(compute_ci95(stdev, n) if error == "ci95" else stdev)
                else:
                    means[label].append(0)
                    errors[label].append(0)

    x = range(len(algorithms))
    width = 0.35

    fig, ax = plt.subplots()
    for i, label in enumerate(operation_labels):
        offset = (i - (len(operation_labels) - 1) / 2) * width
        ax.bar(
            [p + offset for p in x],
            means[label],
            width,
            yerr=errors[label],
            capsize=5,
            label=label
        )

    if log_scale:
        # Timings within a level span several orders of magnitude (e.g. SPHINCS+
        # vs MAYO signing); on a linear axis the fast algorithms are invisible.
        ax.set_yscale("log")
        ylabel = ylabel.replace("(ms)", "(ms, log scale)")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.set_xticks(list(x))
    ax.set_xticklabels(algorithms, rotation=45, ha="right")
    ax.legend()
    ax.grid(True, linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, output_file))
    plt.close()

# Group every benchmarked algorithm by type and by its real NIST level
groups = {}
for fname in sorted(os.listdir(results_dir)):
    if not fname.endswith(".json"):
        continue
    with open(os.path.join(results_dir, fname)) as f:
        data = json.load(f)
    alg = fname[:-len(".json")]
    if "encrypt" in data:
        kind = "kem"
    elif "sign" in data:
        kind = "sig"
    else:
        print(f"Skipping {alg}: no measurements in {results_dir}/")
        continue
    groups.setdefault((kind, nist_level(alg)), []).append(alg)

for (kind, level), algorithms in sorted(groups.items()):
    if len(algorithms) < 2:
        print(f"Skipping {kind} level {level}: only {algorithms[0]}, nothing to compare")
        continue
    if kind == "kem":
        title, operations = f"KEM Level {level} Encryption/Decryption", ["encrypt", "decrypt"]
    else:
        title, operations = f"Signature Level {level} Sign/Verify", ["sign", "verify"]
    plot_benchmark_bars(
        json_files=[f"{alg}.json" for alg in algorithms],
        algorithms=algorithms,
        operation_labels=operations,
        title=title,
        ylabel="Time (ms)",
        output_file=f"{kind}_level{level}.png",
        log_scale=True,
    )

# Per-family charts: how cost grows with the parameter set, for the 100 and
# 1000 iteration runs, with either error bar type
families = [
    ("mlkem", "ML-KEM", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"], ["encrypt", "decrypt"], "Encryption/Decryption"),
    ("dilithium", "Dilithium", ["Dilithium2", "Dilithium3", "Dilithium5"], ["sign", "verify"], "Signature/Verification"),
]
runs = [("results_100", 100), ("results_1k", 1000)]
error_types = [("ci95", "95% CI"), ("stdev", "±1 stdev")]

for prefix, family, algorithms, operations, ops_title in families:
    for source_dir, n in runs:
        for error, error_label in error_types:
            plot_benchmark_bars(
                json_files=[f"{alg}.json" for alg in algorithms],
                algorithms=algorithms,
                operation_labels=operations,
                title=f"{family} {ops_title}\n{n} iterations, error bars: {error_label}",
                ylabel="Time (ms)",
                output_file=f"{prefix}_{error}_{n}.png",
                source_dir=source_dir,
                error=error,
            )

# Key, ciphertext and signature sizes of every benchmarked algorithm, by level
def plot_sizes(algorithms, fields, title, output_file):
    labels = [f"{alg} (L{nist_level(alg)})" for alg in algorithms]
    x = range(len(algorithms))
    width = 0.4

    fig, ax = plt.subplots(figsize=(12, 5))
    for i, (field, legend) in enumerate(fields):
        offset = (i - (len(fields) - 1) / 2) * width
        ax.bar([p + offset for p in x], [sizes(alg)[field] for alg in algorithms], width, label=legend)

    ax.set_yscale("log")
    ax.set_ylabel("Size (bytes, log scale)")
    ax.set_title(title)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, rotation=45, ha="right")
    ax.legend()
    ax.grid(True, axis="y", linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, output_file))
    plt.close()


def by_level(kind):
    return [alg for (k, level), algs in sorted(groups.items()) if k == kind for alg in algs]


plot_sizes(by_level("kem"), [("public_key", "public key"), ("ciphertext", "ciphertext")],
           "KEM public key and ciphertext sizes", "sizes_kem.png")
plot_sizes(by_level("sig"), [("public_key", "public key"), ("signature", "signature")],
           "Signature scheme public key and signature sizes", "sizes_sig.png")
