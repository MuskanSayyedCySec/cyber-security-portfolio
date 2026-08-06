
import json

RESULTS_FILE = "benchmark_results_canonical.json"

OPERATIONS = [
    ("Key generation",             "Per key rotation",  "keygen_ms"),
    ("Signing, three values",      "Per bundle upload", "sign_3x_ms"),
    ("Verification, three values", "Per session",       "verify_3x_ms"),
]


def load_results(path=RESULTS_FILE):
    with open(path) as f:
        return json.load(f)


if __name__ == "__main__":
    results = load_results()

    print("\n  Latency in milliseconds, median over 200 runs, "
          "standard deviation in brackets.\n")

    header = f"{'Operation':<28}{'Occurs':<20}"
    for r in results:
        header += f"{r['scheme']:>26}"
    print(header)
    print("-" * len(header))

    for label, frequency, key in OPERATIONS:
        row = f"{label:<28}{frequency:<20}"
        for r in results:
            cell = f"{r[key]['median']:.4f} ({r[key]['stdev']:.4f})"
            row += f"{cell:>26}"
        print(row)

    print()

    baseline = results[0]
    print(f"  Per-session cost relative to {baseline['scheme']}:\n")
    for r in results[1:]:
        ratio = r["verify_3x_ms"]["median"] / baseline["verify_3x_ms"]["median"]
        if ratio > 1:
            verdict = f"{ratio:.3f} times slower"
        else:
            verdict = f"{1 / ratio:.3f} times faster"
        print(f"    {r['scheme']:<24}{verdict}")

    print()