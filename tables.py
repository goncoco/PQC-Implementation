import os
import json
import math

results_dir = "results_1k"
kem_rows = []
sig_rows = []

def get_security_level(alg):
    if "512" in alg or "-1" in alg:
        return "Level 1"
    elif "768" in alg or "-3" in alg:
        return "Level 3"
    elif "1024" in alg or "-5" in alg:
        return "Level 5"
    else:
        return "Unknown"

def ci95(stdev, n):
    return 1.96 * stdev / math.sqrt(n)

for filename in os.listdir(results_dir):
    if not filename.endswith(".json"):
        continue

    path = os.path.join(results_dir, filename)
    with open(path, "r") as f:
        data = json.load(f)

    alg = data["username"]
    level = get_security_level(alg)
    n = data.get("iterations", 1)

    if "encrypt" in data and "decrypt" in data:
        # It's a KEM
        e = data["encrypt"]
        d = data["decrypt"]
        row = f"{alg} & {level} & {e['mean']:.3f} & {e['stdev']:.3f} & {ci95(e['stdev'], n):.3f} & {d['mean']:.3f} & {d['stdev']:.3f} & {ci95(d['stdev'], n):.3f} \\\\"
        kem_rows.append(row)
    elif "sign" in data and "verify" in data:
        # It's a Signature
        s = data["sign"]
        v = data["verify"]
        row = f"{alg} & {level} & {s['mean']:.3f} & {s['stdev']:.3f} & {ci95(s['stdev'], n):.3f} & {v['mean']:.3f} & {v['stdev']:.3f} & {ci95(v['stdev'], n):.3f} \\\\"
        sig_rows.append(row)

# LaTeX output
print("\n% --------- KEM TABLE ---------\n")
print("\\begin{table}[H]")
print("\\centering")
print("\\begin{tabular}{|l|c|c|c|c|c|c|c|}")
print("\\hline")
print("Algorithm & Level & Mean Enc & Stdev & CI95 & Mean Dec & Stdev & CI95 \\\\ \\hline")
for row in sorted(kem_rows):
    print(row)
print("\\hline")
print("\\end{tabular}")
print("\\caption{KEM algorithm performance (1000 iterations)}")
print("\\end{table}")

print("\n% --------- SIGNATURE TABLE ---------\n")
print("\\begin{table}[H]")
print("\\centering")
print("\\begin{tabular}{|l|c|c|c|c|c|c|c|}")
print("\\hline")
print("Algorithm & Level & Mean Sign & Stdev & CI95 & Mean Verify & Stdev & CI95 \\\\ \\hline")
for row in sorted(sig_rows):
    print(row)
print("\\hline")
print("\\end{tabular}")
print("\\caption{Signature algorithm performance (1000 iterations)}")
print("\\end{table}")
