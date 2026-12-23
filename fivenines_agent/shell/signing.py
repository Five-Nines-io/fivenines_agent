"""The signatures of the machine's lasting key: 64 bytes, r || s."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# The number inside each signature is made from the key and the message (RFC 6979),
# never drawn: a machine copied while it runs has twice the same generator, and
# two signatures that share that number give the lasting key away.
ALGORITHM = ec.ECDSA(hashes.SHA256(), deterministic_signing=True)


def sign(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    r, s = decode_dss_signature(key.sign(message, ALGORITHM))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")
