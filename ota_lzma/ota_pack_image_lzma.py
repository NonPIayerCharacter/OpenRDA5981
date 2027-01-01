"""Package a raw RDA5981 application for the Ali bootloader."""
import argparse
import lzma
from pathlib import Path
import struct
import zlib


def pack_image(raw):
    if not 0 < len(raw) <= 0x95000 - 0x4000:
        raise ValueError("Invalid application length for the RDA5981 flash layout")

    # Preserve the vendor dictionary. LZMA-alone normally writes an unknown
    # length (all FF), which the Ali loader rejects with "Error: dec".
    filters = [{"id": lzma.FILTER_LZMA1, "preset": 6, "dict_size": 512 * 1024}]
    payload = bytearray(lzma.compress(raw, format=lzma.FORMAT_ALONE, filters=filters))
    struct.pack_into("<Q", payload, 5, len(raw))
    # The loader accepts 0x5D000 payload bytes, but the existing Mbed
    # uploader can overwrite LittleFS at 0xE0000 if the whole file is larger.
    if len(payload) + 36 > 0xE0000 - 0x95000:
        raise ValueError("OTA image would overlap the RDA5981 LittleFS partition")

    version = str(zlib.crc32(raw) ^ 0xFFFFFFFF).encode("ascii")
    header = struct.pack("<HBB24sII", 0xAEAE, 0, 0, version,
                         zlib.crc32(payload) ^ 0xFFFFFFFF, len(payload))
    return header + payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application", type=Path)
    parser.add_argument("ota", type=Path)
    args = parser.parse_args()
    args.ota.write_bytes(pack_image(args.application.read_bytes()))
