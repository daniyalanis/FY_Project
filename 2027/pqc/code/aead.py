#!/usr/bin/python3

"""
"" 9th December 2026 ::: Daniyal Anis, Sarbo Sarcar, Srijani Roy
""
"" Usage : python3 aead.py <encrypt|decrypt> [message_file]
""
"" This module provides AES-256-GCM authenticated encryption for the shared
"" secret produced by ML-KEM encapsulation and decapsulation.
""
"" Encryption returns the AES-GCM ciphertext, nonce, and authentication tag.
"" The standalone command stores them as ciphertext || nonce || tag in msg.bin.
""
"" The module can also be imported: call AEAD_Encrypt(Key, Message) or
"" AEAD_Decrypt(Key, Ciphertext, Nonce, Tag). Keys must be the 32-byte ML-KEM
"" shared secret.
""
""
"" Input Details
"" - encrypt: K_encap.bin and message.bin, or a supplied message file.
"" - decrypt: K_decap.bin and msg.bin.
""
"" Output Details
"" - encrypt: msg.bin containing ciphertext || nonce || authentication tag.
"" - decrypt: message_decrypted.bin containing the recovered message.
""
"" AES-GCM is provided by the Python cryptography package.
""
"""

import sys
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


USAGE = "Usage : python3 aead.py <encrypt|decrypt> [message_file]"
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16


def _check_key(Key):
    if len(Key) != KEY_SIZE:
        raise ValueError("The AEAD key must be exactly 32 bytes.")


def AEAD_Encrypt(Key, Message, AssociatedData=None):
    """Return ciphertext, nonce, and authentication tag."""
    _check_key(Key)
    Nonce = secrets.token_bytes(NONCE_SIZE)
    EncryptedMessage = AESGCM(Key).encrypt(Nonce, Message, AssociatedData)
    return EncryptedMessage[:-TAG_SIZE], Nonce, EncryptedMessage[-TAG_SIZE:]


def AEAD_Decrypt(Key, Ciphertext, Nonce, Tag, AssociatedData=None):
    """Decrypt and authenticate an AES-GCM message."""
    _check_key(Key)
    if len(Nonce) != NONCE_SIZE or len(Tag) != TAG_SIZE:
        raise ValueError("The nonce or authentication tag has the wrong length.")
    return AESGCM(Key).decrypt(Nonce, Ciphertext + Tag, AssociatedData)


def Main():
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in {"encrypt", "decrypt"}:
        print(f"Problem with Arguments!\n\n{USAGE}")
        sys.exit(1)

    try:
        mode = sys.argv[1]
        if mode == "encrypt":
            MessagePath = sys.argv[2] if len(sys.argv) == 3 else "message.bin"
            with open("K_encap.bin", "rb") as KeyFile:
                Key = KeyFile.read()
            with open(MessagePath, "rb") as MessageFile:
                Message = MessageFile.read()
            Ciphertext, Nonce, Tag = AEAD_Encrypt(Key, Message)
            with open("msg.bin", "wb") as MessageFile:
                MessageFile.write(Ciphertext + Nonce + Tag)
        else:
            with open("K_decap.bin", "rb") as KeyFile:
                Key = KeyFile.read()
            with open("msg.bin", "rb") as MessageFile:
                EncryptedMessage = MessageFile.read()
            if len(EncryptedMessage) < NONCE_SIZE + TAG_SIZE:
                raise ValueError("The encrypted message is too short.")
            Ciphertext = EncryptedMessage[:-NONCE_SIZE - TAG_SIZE]
            Nonce = EncryptedMessage[-NONCE_SIZE - TAG_SIZE:-TAG_SIZE]
            Tag = EncryptedMessage[-TAG_SIZE:]
            with open("message_decrypted.bin", "wb") as MessageFile:
                MessageFile.write(AEAD_Decrypt(Key, Ciphertext, Nonce, Tag))
    except Exception as Error:
        print("Error:", Error)
        sys.exit(1)


if __name__ == "__main__":
    Main()
