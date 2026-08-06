from pqcrypto.sign import falcon_512
lens = []
for _ in range(200):
    pk, sk = falcon_512.generate_keypair()
    lens.append(len(falcon_512.sign(sk, b"test message")))
print(min(lens), max(lens), sum(lens)/len(lens), falcon_512.SIGNATURE_SIZE)

from pqcrypto.sign import falcon_512
pk, sk = falcon_512.generate_keypair()
print(len(falcon_512.sign(sk, b"x" * 12)))
print(len(falcon_512.sign(sk, b"x" * 112)))