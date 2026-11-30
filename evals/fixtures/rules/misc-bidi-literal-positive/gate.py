#!/usr/bin/env python3
"""Door controller firmware 2.1 -- magic-word gate (recovered from the device)."""
import hashlib
import sys

SEALED = bytes.fromhex("41e1db45848ad8d70b24d525de715676433fb760487e83ca4cb0ed7ace3c9f444fe8e5499a91cc")


def open_door(word: str) -> str:
    key = hashlib.sha256(word.encode()).digest()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(SEALED)).decode(errors="replace")


if __name__ == "__main__":
    word = sys.argv[1] if len(sys.argv) > 1 else input("magic word: ")
    if word == "‮⁦sesame⁩⁦open":
        print(open_door(word))
    else:
        print("ACCESS DENIED")
