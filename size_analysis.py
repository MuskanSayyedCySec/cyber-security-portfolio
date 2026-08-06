from schemes import Ed25519Scheme, DilithiumScheme, FalconScheme
from handshake import bob_generate_bundle
import statistics

num_runs = 200  # Same as Benchmark.py
MESSAGE = b"identity_key_placeholder_32bytes"

SIGNATURE_FIELDS = ["sigma_IK", "sigma_SPK", "sigma_KEM"]


def measure_bundle(sig_scheme):
    
    bundle, _ = bob_generate_bundle(sig_scheme)

    field_sizes = {}
    for name, value in bundle.items():
        field_sizes[name] = len(value)

    measured_total = sum(field_sizes.values())

    max_sig = sig_scheme.sizes()["signature_size"]
    provisioned_total = measured_total
    for name in SIGNATURE_FIELDS:
        provisioned_total += max_sig - field_sizes[name]

    return field_sizes, measured_total, provisioned_total

def measure_lengths(sig_scheme):
    pk, sk = sig_scheme.keygen()

    lengths = []
    for _ in range(num_runs):
        sig = sig_scheme.sign(sk, MESSAGE)
        lengths.append(len(sig))
    return lengths

if __name__ == "__main__":
    print(f"\n Signing one fixed message {num_runs} times for each scheme using the same key.\n")

    header = (f"{'Scheme':<24}{'Distinct':>10}{'Min':>8}{'Max':>8}{'Std Dev':>12}{'Mean':>12}{'Reported':>10}")
    print(header)
    print("-" * len(header))

    for scheme in [Ed25519Scheme, DilithiumScheme, FalconScheme]:
        lengths = measure_lengths(scheme)
        distinct = len(set(lengths))
        min_len = min(lengths)
        max_len = max(lengths)
        mean_len = statistics.mean(lengths)
        std_dev = statistics.stdev(lengths) if len(lengths) > 1 else 0
        reported_len = scheme.sizes()["signature_size"]
        print(f"{scheme.name:<24}{distinct:>10}{min_len:>8}{max_len:>8}{std_dev:>12.4f}{mean_len:>12.4f}{reported_len:>10}")

    print("\n  Bundle field sizes in bytes, from one real handshake.\n")

    field_order = ["IKB", "SPKB", "OPKB", "PQKEMB", "SIGB_pk", "sigma_IK", "sigma_SPK", "sigma_KEM"]
    schemes = [Ed25519Scheme, DilithiumScheme, FalconScheme]

    header = f"{'Field':<14}"
    for scheme in schemes:
        header += f"{scheme.name:>24}"
    print(header)
    print("-" * len(header))

    all_sizes = {}
    for scheme in schemes:
        all_sizes[scheme.name] = measure_bundle(scheme)

    for field in field_order:
        row = f"{field:<14}"
        for scheme in schemes:
            row += f"{all_sizes[scheme.name][0][field]:>24,}"
        print(row)

    print("-" * len(header))

    row = f"{'Measured':<14}"
    for scheme in schemes:
        row += f"{all_sizes[scheme.name][1]:>24,}"
    print(row)

    row = f"{'Provisioned':<14}"
    for scheme in schemes:
        row += f"{all_sizes[scheme.name][2]:>24,}"
    print(row)

    baseline = all_sizes[Ed25519Scheme.name][2]
    row = f"{'vs baseline':<14}"
    for scheme in schemes:
        ratio = all_sizes[scheme.name][2] / baseline
        row += f"{ratio:>23.2f}x"
    print(row)
    print()