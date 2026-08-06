
import time
import statistics


def benchmark_scheme(sig_scheme, num_runs=200):

    print(f"\n{'='*60}")
    print(f"  Benchmarking: {sig_scheme.name}")
    print(f"  Runs: {num_runs}")
    print(f"{'='*60}")

    keygen_times = []
    sign_times = []
    verify_times = []
    total_times = []

    for i in range(num_runs):
        # Time one full run
        t_total_start = time.perf_counter()

        # Time key generation
        t_kg_start = time.perf_counter()
        pk, sk = sig_scheme.keygen()
        t_kg_end = time.perf_counter()
        keygen_times.append((t_kg_end - t_kg_start) * 1000)  # ms

        # Sign the three bundle values, one signature each: IK_B, SPK_B, PQK_B
        message1 = b"identity_key_placeholder_32bytes"   # IK_B  (identity key)
        message2 = b"signed_prekey_placeholder_32bytes"  # SPK_B (signed prekey)
        message3 = b"pq_kem_prekey_placeholder_bytes!"   # PQK_B (KEM prekey)

        t_sign_start = time.perf_counter()
        sig1 = sig_scheme.sign(sk, message1)
        sig2 = sig_scheme.sign(sk, message2)
        sig3 = sig_scheme.sign(sk, message3)
        t_sign_end = time.perf_counter()
        sign_times.append((t_sign_end - t_sign_start) * 1000)  # ms

        # Verify the three signatures, one per bundle value: IK_B, SPK_B, PQK_B
        t_verify_start = time.perf_counter()
        sig_scheme.verify(pk, message1, sig1)
        sig_scheme.verify(pk, message2, sig2)
        sig_scheme.verify(pk, message3, sig3)
        t_verify_end = time.perf_counter()
        verify_times.append((t_verify_end - t_verify_start) * 1000)  # ms

        t_total_end = time.perf_counter()
        total_times.append((t_total_end - t_total_start) * 1000)  # ms

    sizes = sig_scheme.sizes()

    # Calculate statistics
    results = {
        "scheme": sig_scheme.name,
        "public_key_size_bytes": sizes["public_key_size"],
        "signature_size_bytes": sizes["signature_size"],
        "total_signature_overhead_bytes": sizes["signature_size"] * 3,  # 3 sigs in bundle
        "total_bundle_auth_overhead_bytes": sizes["public_key_size"] + (sizes["signature_size"] * 3),
        "keygen_ms": {
            "mean": round(statistics.mean(keygen_times), 4),
            "median": round(statistics.median(keygen_times), 4),
            "stdev": round(statistics.stdev(keygen_times), 4) if len(keygen_times) > 1 else 0,
        },
        "sign_3x_ms": {
            "mean": round(statistics.mean(sign_times), 4),
            "median": round(statistics.median(sign_times), 4),
            "stdev": round(statistics.stdev(sign_times), 4) if len(sign_times) > 1 else 0,
        },
        "verify_3x_ms": {
            "mean": round(statistics.mean(verify_times), 4),
            "median": round(statistics.median(verify_times), 4),
            "stdev": round(statistics.stdev(verify_times), 4) if len(verify_times) > 1 else 0,
        },
        "total_auth_ms": {
            "mean": round(statistics.mean(total_times), 4),
            "median": round(statistics.median(total_times), 4),
            "stdev": round(statistics.stdev(total_times), 4) if len(total_times) > 1 else 0,
        },
    }

    print(f"\n  Sizes:")
    print(f"    Public key:           {results['public_key_size_bytes']:>6} bytes")
    print(f"    Single signature:     {results['signature_size_bytes']:>6} bytes")
    print(f"    3 signatures total:   {results['total_signature_overhead_bytes']:>6} bytes")
    print(f"    Bundle auth overhead:  {results['total_bundle_auth_overhead_bytes']:>6} bytes")
    print(f"        (= 1 public key + 3 signatures)")
    print(f"\n  Latency (median over {num_runs} runs):")
    print(f"    Key generation:       {results['keygen_ms']['median']:>8.4f} ms")
    print(f"    Signing (3x):         {results['sign_3x_ms']['median']:>8.4f} ms")
    print(f"    Verification (3x):    {results['verify_3x_ms']['median']:>8.4f} ms")
    print(f"    Total auth flow:      {results['total_auth_ms']['median']:>8.4f} ms")

    return results


def print_comparison(results_list):
    print(f"\n{'='*102}")
    print(f"  COMPARISON TABLE")
    print(f"{'='*102}")

    # Header
    header = f"{'Metric':<30}"
    for r in results_list:
        header += f"  {r['scheme']:>22}"
    print(header)
    print("-" * 102)

    # Sizes
    row = f"{'Public key (bytes)':<30}"
    for r in results_list:
        row += f"  {r['public_key_size_bytes']:>22,}"
    print(row)

    row = f"{'Signature (bytes)':<30}"
    for r in results_list:
        row += f"  {r['signature_size_bytes']:>22,}"
    print(row)

    row = f"{'Bundle auth overhead (bytes)':<30}"
    for r in results_list:
        row += f"  {r['total_bundle_auth_overhead_bytes']:>22,}"
    print(row)

    print("-" * 102)

    # Latency
    row = f"{'Key generation (ms)':<30}"
    for r in results_list:
        row += f"  {r['keygen_ms']['median']:>22.4f}"
    print(row)

    row = f"{'Signing 3x (ms)':<30}"
    for r in results_list:
        row += f"  {r['sign_3x_ms']['median']:>22.4f}"
    print(row)

    row = f"{'Verification 3x (ms)':<30}"
    for r in results_list:
        row += f"  {r['verify_3x_ms']['median']:>22.4f}"
    print(row)

    row = f"{'Total auth flow (ms)':<30}"
    for r in results_list:
        row += f"  {r['total_auth_ms']['median']:>22.4f}"
    print(row)

    print(f"{'='*102}")

    # Size increase relative to Ed25519
    baseline = results_list[0]
    print(f"\n  Size increase vs Ed25519 baseline:")
    for r in results_list[1:]:
        pk_increase = r['public_key_size_bytes'] / baseline['public_key_size_bytes']
        sig_increase = r['signature_size_bytes'] / baseline['signature_size_bytes']
        bundle_increase = r['total_bundle_auth_overhead_bytes'] / baseline['total_bundle_auth_overhead_bytes']
        print(f"    {r['scheme']}:")
        print(f"      Public key:     {pk_increase:.1f}x larger")
        print(f"      Signature:      {sig_increase:.1f}x larger")
        print(f"      Bundle overhead: {bundle_increase:.1f}x larger")
