"""Derive a public fixture identity and compare kernel boots without sharing their IDs."""

import hashlib
import re
import sys
from pathlib import Path

ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def fixture_identity(seed):
    # Reproducible from public CI metadata. Use only on the synthetic archive.
    data = hashlib.sha256(f"native archive fixture\0{seed}".encode()).digest()
    hrp = "age-secret-key-"
    bits = f"{int.from_bytes(data, 'big'):0256b}" + "0000"
    words = [int(bits[start:start + 5], 2) for start in range(0, len(bits), 5)]
    values = [ord(ch) >> 5 for ch in hrp] + [0] + [ord(ch) & 31 for ch in hrp] + words + [0] * 6
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(GENERATORS):
            if top & (1 << index):
                checksum ^= generator
    checksum ^= 1
    words.extend((checksum >> shift) & 31 for shift in range(25, -1, -5))
    return (hrp + "1" + "".join(ALPHABET[word] for word in words)).upper()


def boot_fingerprint(seed):
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return hashlib.sha256(f"{seed}\0{boot}".encode()).hexdigest()


if __name__ == "__main__":
    operation, seed = sys.argv[1:]
    if not re.fullmatch(r"[0-9]{1,20}:[a-f0-9]{40}", seed):
        raise SystemExit("invalid hosted fixture seed")
    print({"identity": fixture_identity, "boot": boot_fingerprint}[operation](seed))
