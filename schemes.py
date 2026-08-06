
# Classical crypto (for baseline + DH operations)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (Encoding, PublicFormat)

# Post-quantum signatures
from pqcrypto.sign import ml_dsa_65   # Dilithium3 (FIPS 204)
from pqcrypto.sign import falcon_512  # Falcon-512 (FIPS 206 draft)

# Key Generation
def generate_dh_keypair():
    #Generate an X25519 Diffie-Hellman key pair (used for SPK_B, EK_A, IK_B, OPK_B, etc.)
    sk = X25519PrivateKey.generate()
    pk = sk.public_key()
    pk_bytes = pk.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return pk_bytes, sk

# Signature Schemes
class Ed25519Scheme:
    name = "Ed25519 (baseline)"

    @staticmethod
    def keygen():
        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key()
        pk_bytes = pk.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return pk_bytes, sk

    @staticmethod
    def sign(sk, message):
        return sk.sign(message)

    @staticmethod
    def verify(pk_bytes, message, signature):
        pk = Ed25519PublicKey.from_public_bytes(pk_bytes)
        try:
            pk.verify(signature, message)
            return True
        except Exception:
            return False
        
    @staticmethod
    def sizes():
        # Ed25519 signature length is measured directly from a real signature
        pk, sk = Ed25519Scheme.keygen()
        sig = Ed25519Scheme.sign(sk, b"test")
        return {
            "public_key_size": len(pk),
            "signature_size": len(sig),
        }


class DilithiumScheme:
    name = "ML-DSA-65 (Dilithium3)"

    @staticmethod
    def keygen():
        pk, sk = ml_dsa_65.generate_keypair()
        return pk, sk

    @staticmethod
    def sign(sk, message):
        return ml_dsa_65.sign(sk, message)

    @staticmethod
    def verify(pk, message, signature):
        try:
            return ml_dsa_65.verify(pk, message, signature)
        except Exception:
            return False

    @staticmethod
    def sizes():
        # Constant size taken for Dilithium
        return {
            "public_key_size": ml_dsa_65.PUBLIC_KEY_SIZE,
            "signature_size": ml_dsa_65.SIGNATURE_SIZE,
        }


class FalconScheme:
    name = "Falcon-512"

    @staticmethod
    def keygen():
        pk, sk = falcon_512.generate_keypair()
        return pk, sk

    @staticmethod
    def sign(sk, message):
        return falcon_512.sign(sk, message)

    @staticmethod
    def verify(pk, message, signature):
        try:
            return falcon_512.verify(pk, message, signature)
        except Exception:
            return False


    @staticmethod
    def sizes():
        # Falcon signatures vary in length, so the library's constant is used
        return {
            "public_key_size": falcon_512.PUBLIC_KEY_SIZE,
            "signature_size": falcon_512.SIGNATURE_SIZE,
        }
