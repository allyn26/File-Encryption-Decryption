#Must download cryptography library first

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def keyGen():

    # Generate a random 256-bit key for AES-GCM
    key = AESGCM.generate_key(bit_length=256)

    return key