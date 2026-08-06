
import json
from cryptography.exceptions import InvalidSignature
from schemes import Ed25519Scheme, DilithiumScheme, FalconScheme, generate_dh_keypair
from handshake import (
    PLAINTEXT,
    bob_generate_bundle,
    alice_verify_and_send,
    bob_process_message,
)
from benchmark import benchmark_scheme, print_comparison


def test_full_handshake(sig_scheme, alice_identity):
    print(f"\n  Testing {sig_scheme.name}")

    # Phase 1: Bob builds and signs his bundle
    bundle, bob_secret = bob_generate_bundle(sig_scheme)

    # Phase 2: Alice verifies the signatures and derives her session key
    ok, message, SK_alice = alice_verify_and_send(bundle, sig_scheme, alice_identity)
    if not ok:
        print("    Handshake: FAILED (signature verification)")
        return False

    # Phase 3: Bob recomputes the DH values and derives his session key
    try:
        SK_bob, plaintext = bob_process_message(bob_secret, message)
    except InvalidSignature:
        print("    Handshake: FAILED (ciphertext authentication failed)")
        return False

    # Handshake Passed when both sides derived the same session key
    if SK_alice == SK_bob and plaintext == PLAINTEXT:
        print(f"    Handshake: PASSED (decrypted: {plaintext.decode()})")
        return True
    else:
        print("    Handshake: FAILED (session keys differ, message not decrypted)")
        return False


if __name__ == "__main__":
    print("=" * 60)
    print("\n  PQXDH Post-Quantum Authentication - Proof of Concept")
    print("=" * 60)

    print("\n 1) Protocol correctness tests ")
    schemes = [Ed25519Scheme, DilithiumScheme, FalconScheme]

    # Alice's long-term identity key, generated once and reused across sessions
    alice_identity = generate_dh_keypair()

    for scheme in schemes:
        assert test_full_handshake(scheme, alice_identity), f"{scheme.name} failed!"
    print("\n  All handshakes passed.")

    print("\n 2) Performance benchmarks ")
    NUM_RUNS = 200
    all_results = []
    for scheme in schemes:
        results = benchmark_scheme(scheme, num_runs=NUM_RUNS)
        all_results.append(results)

    print("\n 3) Comparison ")
    print_comparison(all_results)

    with open("benchmark_results.json", "w") as f:
        json.dump(all_results, f, indent=2)
    print("\n  Results saved to benchmark_results.json")
    print("\n  Done.")
