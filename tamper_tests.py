

from cryptography.exceptions import InvalidSignature
from pqcrypto.kem import ml_kem_1024
from schemes import (Ed25519Scheme, DilithiumScheme, FalconScheme, generate_dh_keypair)
from handshake import (bob_generate_bundle, alice_verify_and_send, bob_process_message)


def flip_one_byte(data):
    # Middle byte, so the change falls inside the signature data rather than any header the encoding may begin with.
    tampered = bytearray(data)
    middle = len(tampered) // 2
    tampered[middle] = tampered[middle] ^ 0x01
    return bytes(tampered)


def tampered_signature(sig_scheme, alice_identity):
    
    bundle, bob_secret = bob_generate_bundle(sig_scheme)
    bundle["sigma_IK"] = flip_one_byte(bundle["sigma_IK"])

    accepted, message, SK = alice_verify_and_send(bundle, sig_scheme, alice_identity)
    return accepted is False

def substituted_kem_prekey(sig_scheme, alice_identity):
    
    bundle, bob_secret = bob_generate_bundle(sig_scheme)
    attacker_pk, attacker_sk = ml_kem_1024.generate_keypair()
    bundle["PQKEMB"] = attacker_pk

    accepted, message, SK = alice_verify_and_send(bundle, sig_scheme, alice_identity)
    return accepted is False


def substituted_identity_key(sig_scheme, alice_identity):
 
    bundle, bob_secret = bob_generate_bundle(sig_scheme)
    attacker_pk, attacker_sk = generate_dh_keypair()
    bundle["IKB"] = attacker_pk

    accepted, message, SK = alice_verify_and_send(bundle, sig_scheme, alice_identity)
    return accepted is False


def substituted_one_time_prekey(sig_scheme, alice_identity):
    
    bundle, bob_secret = bob_generate_bundle(sig_scheme)
    attacker_pk, attacker_sk = generate_dh_keypair()
    bundle["OPKB"] = attacker_pk

    accepted, message, SK_alice = alice_verify_and_send(bundle, sig_scheme, alice_identity)
    if not accepted:
        return False

    try:
        SK_bob, plaintext = bob_process_message(bob_secret, message)
    except InvalidSignature:
        return True

    return False


TESTS = [
    ("Tampered signature rejected",       tampered_signature),
    ("Substituted KEM prekey rejected",   substituted_kem_prekey),
    ("Substituted identity key rejected", substituted_identity_key),
    ("Substituted one-time prekey fails", substituted_one_time_prekey),
]


if __name__ == "__main__":
    print("\n  Negative tests: the handshake must not succeed on a tampered bundle.\n")

    alice_identity = generate_dh_keypair()
    schemes = [Ed25519Scheme, DilithiumScheme, FalconScheme]

    header = f"{'Test':<38}"
    for scheme in schemes:
        header += f"{scheme.name:>24}"
    print(header)
    print("-" * len(header))

    all_passed = True
    for label, test in TESTS:
        row = f"{label:<38}"
        for scheme in schemes:
            passed = test(scheme, alice_identity)
            all_passed = all_passed and passed
            row += f"{'PASSED' if passed else 'FAILED':>24}"
        print(row)

    print()
    print("  All negative tests passed." if all_passed
          else "  At least one negative test failed.")
    print()