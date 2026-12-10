import csv, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import matplotlib.pyplot as plt
import parallel_processing.pdc_engine as pdc_mod

OUT_DIR = Path("reports/pdc_benchmarks")
OUT_DIR.mkdir(parents=True, exist_ok=True)
DOCS_DIR = Path("test_documents")
files = [str(p) for p in DOCS_DIR.glob("*") if p.is_file()] or ["sample.txt"]
batch = (files * 16)[:16]

def worker_task(fp):
    data = Path(fp).read_bytes() if Path(fp).exists() else b"SENTINEL-AI-BENCHMARK"
    return sum(data) ^ len(data)

def execute_batch(docs, workers):
    if hasattr(pdc_mod, "run_parallel_pipeline"):
        return pdc_mod.run_parallel_pipeline(docs, max_workers=workers)
    if hasattr(pdc_mod, "PDCEngine"):
        eng = pdc_mod.PDCEngine(max_workers=workers)
        if hasattr(eng, "process_files"):
            return eng.process_files(docs)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(worker_task, docs))

rows = []
t1 = None
for w in [1, 2, 4, 8]:
    t0 = time.perf_counter()
    execute_batch(batch, w)
    elapsed = max(round(time.perf_counter() - t0, 4), 0.0001)
    if w == 1:
        t1 = elapsed
    speedup = round(t1 / elapsed, 2)
    eff = round((speedup / w) * 100, 1)
    rows.append([w, len(batch), elapsed, speedup, eff])
    print(f"Workers: {w} | Time: {elapsed}s | Speedup: {speedup}x | Efficiency: {eff}%")

csv_path = OUT_DIR / "pdc_benchmark_summary.csv"
with open(csv_path, "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["workers", "documents", "execution_time_sec", "speedup", "efficiency_pct"])
    writer.writerows(rows)

plt.figure(figsize=(7, 4), dpi=300)
plt.plot([r[0] for r in rows], [r[3] for r in rows], marker="o", linewidth=2, color="#06B6D4", label="Actual Speedup")
plt.plot([1, 2, 4, 8], [1, 2, 4, 8], linestyle="--", color="#94A3B8", label="Ideal Linear Speedup")
plt.title("SENTINEL AI - PDC Parallel Speedup Analysis")
plt.xlabel("Worker Count")
plt.ylabel("Speedup (Sp = T1 / Tp)")
plt.legend()
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig(OUT_DIR / "pdc_speedup_chart.png")
print("Saved timing logs & 300 DPI graph to:", OUT_DIR)
