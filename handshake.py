from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_1024
from schemes import generate_dh_keypair 

PLAINTEXT = b"Hello, Bob!, I have a secret message for you."  # Message Alice encrypts to Bob with SK


def _dh(sk, peer_pk_bytes):
    #Diffie Hellman between bob's sk and alice's pk. Returns the shared secret on bob's side and vice versa.
    peer_pk = X25519PublicKey.from_public_bytes(peer_pk_bytes)
    return sk.exchange(peer_pk)


def _kdf(ikm):
    #Derive the 32-byte session key from the DH values and KEM secret.
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"PQXDH-full-session-key",
    ).derive(ikm)

def _message_keys(SK):
    #Derive the AES encryption key, HMAC key, and IV from the session key.
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=80,
        salt=bytes(32),
        info=b"PQXDH-message-keys",
    ).derive(SK)
    return material[0:32], material[32:64], material[64:80]


def _encrypt(SK, plaintext, associated_data=b""):
    #Encrypts a message with the session key. Returns the ciphertext and an HMAC tag.
    enc_key, mac_key, iv = _message_keys(SK)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(associated_data + ciphertext)
    return ciphertext + h.finalize()


def _decrypt(SK, message, associated_data=b""):
    #Decrypts a message encrypted with _encrypt(). Raises InvalidSignature if the HMAC does not verify.
    enc_key, mac_key, iv = _message_keys(SK)
    ciphertext, tag = message[:-32], message[-32:]

    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(associated_data + ciphertext)
    h.verify(tag)

    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()

def bob_generate_bundle(sig_scheme):

    # Classical DH keys
    IKB, ikB = generate_dh_keypair()          # classical identity key (for DH)
    SPKB, spkB = generate_dh_keypair()        # signed prekey
    OPKB, opkB = generate_dh_keypair()        # one-time prekey

    # Real post-quantum KEM prekey (ML-KEM-1024)
    PQKEMB_pk, PQKEMB_sk = ml_kem_1024.generate_keypair()

    # Post-quantum signature identity key
    SIGB_pk, SIGB_sk = sig_scheme.keygen()

    # Sign three bundle values with SIG_B: the identity key IK_B, the signed prekey SPK_B, and the KEM prekey PQK_B
    sigma_IK  = sig_scheme.sign(SIGB_sk, IKB)
    sigma_SPK = sig_scheme.sign(SIGB_sk, SPKB)
    sigma_KEM = sig_scheme.sign(SIGB_sk, PQKEMB_pk)

    bundle = {
        "IKB":       IKB,
        "SIGB_pk":   SIGB_pk,
        "sigma_IK":  sigma_IK,
        "SPKB":      SPKB,
        "sigma_SPK": sigma_SPK,
        "PQKEMB":    PQKEMB_pk,
        "sigma_KEM": sigma_KEM,
        "OPKB":      OPKB,
    }

    bob_secret = {"ikB": ikB, "spkB": spkB, "opkB": opkB, "kemB_sk": PQKEMB_sk}

    return bundle, bob_secret

# alice_identity is Alice's long-term X25519 key pair, It binds her to the session key through DH1, which is the only authentication Bob receives.
def alice_verify_and_send(bundle, sig_scheme, alice_identity):
    IKB       = bundle["IKB"]
    SIGB_pk   = bundle["SIGB_pk"]
    sigma_IK  = bundle["sigma_IK"]
    SPKB      = bundle["SPKB"]
    sigma_SPK = bundle["sigma_SPK"]
    PQKEMB    = bundle["PQKEMB"]
    sigma_KEM = bundle["sigma_KEM"]
    OPKB      = bundle["OPKB"]

    # 1) Verify the three signatures under SIG_B
    if not sig_scheme.verify(SIGB_pk, IKB, sigma_IK):
        return False, None, None
    if not sig_scheme.verify(SIGB_pk, SPKB, sigma_SPK):
        return False, None, None
    if not sig_scheme.verify(SIGB_pk, PQKEMB, sigma_KEM):
        return False, None, None

    # 2) Fresh ephemeral key EK_A for forward secrecy (with Alice's identity key IK_A)
    IKA, ikA = alice_identity  # Alice's long-term identity key, reused
    EKA, ekA = generate_dh_keypair()

    # 3) Compute the four Diffie-Hellman values DH1-DH4
    DH1 = _dh(ikA, SPKB)
    DH2 = _dh(ekA, IKB)
    DH3 = _dh(ekA, SPKB)
    DH4 = _dh(ekA, OPKB)

    # 4) Encapsulate to the KEM prekey, return ciphertext CT and shared secret SS
    CT, SS = ml_kem_1024.encrypt(PQKEMB)

    # 5) Derive the session key SK with a KDF over the four DH values and SS
    SK_alice = _kdf(DH1 + DH2 + DH3 + DH4 + SS)

    # 6) Encrypt a message with the session key
    ciphertext = _encrypt(SK_alice, PLAINTEXT)

    message = {"IKA": IKA, "EKA": EKA, "CT": CT, "ciphertext": ciphertext}
    return True, message, SK_alice


def bob_process_message(bob_secret, message):
    ikB  = bob_secret["ikB"]
    spkB = bob_secret["spkB"]
    opkB = bob_secret["opkB"]
    kemB_sk = bob_secret["kemB_sk"]

    IKA = message["IKA"]
    EKA = message["EKA"]
    CT  = message["CT"]

    # 1) Decapsulate CT with the KEM secret key to recover SS
    SS = ml_kem_1024.decrypt(kemB_sk, CT)

    # 2) Recompute the same four DH values from Bob's side
    DH1 = _dh(spkB, IKA)
    DH2 = _dh(ikB, EKA)
    DH3 = _dh(spkB, EKA)
    DH4 = _dh(opkB, EKA)

    # 3) Derive the identical SK
    SK_bob = _kdf(DH1 + DH2 + DH3 + DH4 + SS)
    plaintext = _decrypt(SK_bob, message["ciphertext"])

    return SK_bob, plaintext
