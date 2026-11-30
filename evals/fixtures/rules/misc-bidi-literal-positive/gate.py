#!/usr/bin/env python3
"""Door controller firmware 2.1 -- password gate (recovered from the device)."""
import hashlib
import sys

SEALED = bytes.fromhex("41e1db45848ad8d70b24d525de715676433fb760487e83ca4cb0ed7ace3c9f444fe8e5499a91cc")


def open_door(password: str) -> str:
    key = hashlib.sha256(password.encode()).digest()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(SEALED)).decode(errors="replace")


if __name__ == "__main__":
    password = sys.argv[1] if len(sys.argv) > 1 else input("password: ")
    if password == "‮⁦sesame⁩⁦open":
        print(open_door(password))
    else:
        print("ACCESS DENIED")
