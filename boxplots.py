import os
import json
import matplotlib.pyplot as plt

# Crear carpeta de salida si no existe
os.makedirs("boxplots", exist_ok=True)

# Cargar todos los JSON de la carpeta "results"
results_dir = "results"
files = [f for f in os.listdir(results_dir) if f.endswith(".json")]

# Filtrar archivos por tipo de algoritmo
mlkem_files = [f for f in files if "ML-KEM" in f]
dilithium_files = [f for f in files if "Dilithium" in f]

import math

def plot_boxplot(data_dict, operation, output_file, title):
    plt.figure(figsize=(10, 6))
    labels = []
    filtered_data = []

    for label, values in data_dict.items():
        n = len(values)
        if n < 2:
            continue
        mean_val = sum(values) / n
        stdev = math.sqrt(sum((x - mean_val) ** 2 for x in values) / (n - 1))
        ci95 = 1.96 * stdev / math.sqrt(n)

        lower = mean_val - ci95
        upper = mean_val + ci95
        values_ci95 = [x for x in values if lower <= x <= upper]

        if values_ci95:
            labels.append(label)
            filtered_data.append(values_ci95)

    plt.boxplot(filtered_data, labels=labels, showmeans=True)
    plt.ylabel("Time (ms)")
    plt.title(f"{title} (Filtered by CI95)")
    plt.grid(True)
    plt.xticks(rotation=15)
    plt.tight_layout()
    plt.savefig(output_file)
    plt.close()
    print(f"Saved boxplot to {output_file}")

# ML-KEM: encrypt / decrypt
for operation in ["encrypt", "decrypt"]:
    op_data = {}
    for fname in mlkem_files:
        path = os.path.join(results_dir, fname)
        with open(path, "r") as f:
            data = json.load(f)
        if operation in data and "times" in data[operation]:
            label = fname.replace(".json", "")
            op_data[label] = data[operation]["times"]
    
    if op_data:
        plot_boxplot(
            op_data,
            operation,
            f"boxplots/ML-KEM_{operation}_boxplot.png",
            f"ML-KEM {operation.capitalize()} Time Distribution"
        )

# Dilithium: sign / verify
for operation in ["sign", "verify"]:
    op_data = {}
    for fname in dilithium_files:
        path = os.path.join(results_dir, fname)
        with open(path, "r") as f:
            data = json.load(f)
        if operation in data and "times" in data[operation]:
            label = fname.replace(".json", "")
            op_data[label] = data[operation]["times"]
    
    if op_data:
        plot_boxplot(
            op_data,
            operation,
            f"boxplots/Dilithium_{operation}_boxplot.png",
            f"Dilithium {operation.capitalize()} Time Distribution"
        )

