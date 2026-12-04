import os
import json
import math

from algorithms import nist_level

results_dir = "results_1k"
kem_rows = []
sig_rows = []

def ci95(stdev, n):
    return 1.96 * stdev / math.sqrt(n)

for filename in os.listdir(results_dir):
    if not filename.endswith(".json"):
        continue

    path = os.path.join(results_dir, filename)
    with open(path, "r") as f:
        data = json.load(f)

    alg = data["username"]
    level = nist_level(alg)
    n = data.get("iterations", 1)

    if "encrypt" in data and "decrypt" in data:
        # It's a KEM
        e = data["encrypt"]
        d = data["decrypt"]
        row = f"{alg} & Level {level} & {e['mean']:.3f} & {e['stdev']:.3f} & {ci95(e['stdev'], n):.3f} & {d['mean']:.3f} & {d['stdev']:.3f} & {ci95(d['stdev'], n):.3f} \\\\"
        kem_rows.append((level, alg, row))
    elif "sign" in data and "verify" in data:
        # It's a Signature
        s = data["sign"]
        v = data["verify"]
        row = f"{alg} & Level {level} & {s['mean']:.3f} & {s['stdev']:.3f} & {ci95(s['stdev'], n):.3f} & {v['mean']:.3f} & {v['stdev']:.3f} & {ci95(v['stdev'], n):.3f} \\\\"
        sig_rows.append((level, alg, row))

# LaTeX output
out = []
out.append("\n% --------- KEM TABLE ---------\n")
out.append("\\begin{table}[H]")
out.append("\\centering")
out.append("\\begin{tabular}{|l|c|c|c|c|c|c|c|}")
out.append("\\hline")
out.append("Algorithm & Level & Mean Enc & Stdev & CI95 & Mean Dec & Stdev & CI95 \\\\ \\hline")
for _, _, row in sorted(kem_rows):
    out.append(row)
out.append("\\hline")
out.append("\\end{tabular}")
out.append("\\caption{KEM algorithm performance (1000 iterations)}")
out.append("\\end{table}")

out.append("\n% --------- SIGNATURE TABLE ---------\n")
out.append("\\begin{table}[H]")
out.append("\\centering")
out.append("\\begin{tabular}{|l|c|c|c|c|c|c|c|}")
out.append("\\hline")
out.append("Algorithm & Level & Mean Sign & Stdev & CI95 & Mean Verify & Stdev & CI95 \\\\ \\hline")
for _, _, row in sorted(sig_rows):
    out.append(row)
out.append("\\hline")
out.append("\\end{tabular}")
out.append("\\caption{Signature algorithm performance (1000 iterations)}")
out.append("\\end{table}")

os.makedirs("tables", exist_ok=True)
output_file = f"tables/{results_dir}.tex"
with open(output_file, "w") as f:
    f.write("\n".join(out) + "\n")
print(f"Saved LaTeX tables to {output_file}")
