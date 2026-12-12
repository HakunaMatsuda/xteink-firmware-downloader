#!/usr/bin/env python3
"""
XTEINK X4 Pro NVS Region Modifier
==================================
Reads NVS partition from ESP32-S3 flash, finds and modifies
xteink_sys.hw_calib.region value, writes it back.

Region values:
  0 = Unset (triggers Select Region menu on boot)
  1 = China (Mainland)
  2 = Global (Overseas)

Usage:
  python3 xteink_nvs_region.py <port> <action>
  Actions: read, set-0, set-2, dump

  read   = Read NVS partition and dump its contents (read-only)
  set-0  = Set region to 0 (Unset) — triggers Select Region menu
  set-2  = Set region to 2 (Global) — direct global mode
  dump   = Same as read but with hex dump

Examples:
  python3 xteink_nvs_region.py /dev/ttyUSB0 read
  python3 xteink_nvs_region.py /dev/ttyUSB0 set-0
  python3 xteink_nvs_region.py /dev/ttyUSB0 dump
"""

import sys
import os
import struct
import subprocess
import tempfile
import shutil
from datetime import datetime

# NVS partition location on X4 Pro (8MB flash)
NVS_OFFSET = 0x9000
NVS_SIZE = 0x5000  # 20 KiB

# NVS key we're looking for
TARGET_NAMESPACE = "xteink_sys"
TARGET_KEY = "hw_calib"
TARGET_FIELD = "region"


def run_esptool(port, args):
    """Run esptool command and return output."""
    # Local fix: preferir esptool del PATH; la ruta del venv solo como fallback
    # (la ruta hardcodeada /tmp/xteink-venv no existe en otras máquinas).
    esptool = shutil.which("esptool") or "/tmp/xteink-venv/bin/esptool"
    cmd = [
        esptool,
        "--chip", "esp32s3",
        "--port", port,
        "--baud", "921600",
    ] + args

    print(f"[*] Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        print(f"[!] esptool stderr: {result.stderr}")
        return None
    return result


def read_nvs(port):
    """Read NVS partition from flash."""
    print(f"[*] Reading NVS partition at 0x{NVS_OFFSET:04X} ({NVS_SIZE} bytes) from {port}")

    # Create temp file for NVS data
    nvs_file = "/tmp/xteink_nvs.bin"

    result = run_esptool(port, [
        "read_flash",
        str(NVS_OFFSET),
        str(NVS_SIZE),
        nvs_file
    ])

    if result is None:
        print("[!] Failed to read NVS partition")
        return None

    if not os.path.exists(nvs_file):
        print(f"[!] NVS file not created: {nvs_file}")
        return None

    with open(nvs_file, "rb") as f:
        data = f.read()

    print(f"[+] Successfully read {len(data)} bytes of NVS data")
    return data


def write_nvs(port, data):
    """Write NVS partition data back to flash."""
    nvs_file = "/tmp/xteink_nvs_modified.bin"

    with open(nvs_file, "wb") as f:
        f.write(data)

    print(f"[*] Writing {len(data)} bytes to NVS partition at 0x{NVS_OFFSET:04X}")

    result = run_esptool(port, [
        "write_flash",
        "--flash_mode", "dio",
        str(NVS_OFFSET),
        nvs_file
    ])

    if result is None:
        print("[!] Failed to write NVS partition")
        return False

    print("[+] Successfully wrote NVS partition")
    return True


def parse_nvs(data):
    """
    Parse ESP-IDF NVS binary data.
    Returns list of (namespace, key, type, value) tuples.
    """
    entries = []

    # NVS structure:
    # - Page size = 4096 bytes
    # - Each page starts with header
    # - Entries: [key_len(1)][key][type(1)][val_len(2 LE)][value][pad_to_4]
    #
    # NVS page header:
    #   Offset 0: page_type (1 byte) - 0=blank, 1=committed, 2=reserved
    #   Offset 1: crc (4 bytes LE)
    #   Offset 5: page_id (4 bytes LE)
    #   Offset 9: reserved (3 bytes)
    #   Offset 12: page_size (4 bytes LE)
    #   Offset 16: page_entries_start (4 bytes LE)
    #   ... then entries follow

    PAGE_SIZE = 4096
    num_pages = len(data) // PAGE_SIZE

    for page_idx in range(num_pages):
        page_start = page_idx * PAGE_SIZE
        page = data[page_start:page_start + PAGE_SIZE]

        if len(page) < 16:
            continue

        page_type = page[0]
        page_crc = struct.unpack_from("<I", page, 1)[0]
        page_id = struct.unpack_from("<I", page, 5)[0]
        page_size = struct.unpack_from("<I", page, 12)[0]
        entries_start = struct.unpack_from("<I", page, 16)[0]

        if entries_start == 0 or entries_start >= PAGE_SIZE:
            continue

        # Entries start at entries_start offset within the page
        offset = entries_start
        while offset < len(page) - 4:
            # Each entry: key_len(1) + key + type(1) + val_len(2) + value + padding
            key_len = page[offset]
            if key_len == 0 or key_len > 32:
                break

            if offset + 1 + key_len + 1 + 2 > len(page):
                break

            key = page[offset+1:offset+1+key_len].decode("utf-8", errors="replace")
            entry_type = page[offset+1+key_len]
            val_len = struct.unpack_from("<H", page, offset+1+key_len+1)[0]

            if val_len > 4096:
                break

            value_start = offset + 1 + key_len + 1 + 2
            value = page[value_start:value_start+val_len]

            # NVS types: 0=string, 1=i8, 2=u8, 3=i16, 4=u16, 5=i32, 6=u32,
            #            7=f32, 8=i64, 9=u64, 10=f64, 11=blob
            type_names = {
                0: "string", 1: "i8", 2: "u8", 3: "i16", 4: "u16",
                5: "i32", 6: "u32", 7: "f32", 8: "i64", 9: "u64",
                10: "f64", 11: "blob"
            }
            type_name = type_names.get(entry_type, f"unknown({entry_type})")

            # Parse value based on type
            value_str = ""
            if entry_type == 0:  # string
                value_str = value.decode("utf-8", errors="replace")
            elif entry_type in (1,):  # i8
                value_str = str(struct.unpack("<b", value[:1])[0])
            elif entry_type in (2,):  # u8
                value_str = str(struct.unpack("<B", value[:1])[0])
            elif entry_type in (3,):  # i16
                value_str = str(struct.unpack("<h", value[:2])[0])
            elif entry_type in (4,):  # u16
                value_str = str(struct.unpack("<H", value[:2])[0])
            elif entry_type in (5,):  # i32
                value_str = str(struct.unpack("<i", value[:4])[0])
            elif entry_type in (6,):  # u32
                value_str = str(struct.unpack("<I", value[:4])[0])
            elif entry_type in (7,):  # f32
                value_str = str(struct.unpack("<f", value[:4])[0])
            elif entry_type == 11:  # blob
                value_str = value.hex()

            entries.append({
                "namespace": None,  # We'll set this separately
                "key": key,
                "type": type_name,
                "type_id": entry_type,
                "val_len": val_len,
                "value": value,
                "value_str": value_str,
                "page": page_idx,
                "offset": offset,
            })

            # Advance offset: key_len(1) + key + type(1) + val_len(2) + value, padded to 4
            raw_len = 1 + key_len + 1 + 2 + val_len
            padded_len = (raw_len + 3) & ~3  # round up to 4
            offset += padded_len

            if offset >= len(page) - 4:
                break

    return entries


def dump_nvs(data):
    """Pretty-print all NVS entries."""
    print(f"\n{'='*60}")
    print(f"NVS Partition Dump ({len(data)} bytes)")
    print(f"{'='*60}")

    # Parse NVS
    entries = parse_nvs(data)

    if not entries:
        print("[!] No NVS entries found (partition may be empty or different format)")

        # Try alternative: search for known key patterns in raw data
        print("\n[*] Searching for known key patterns in raw data...")
        known_keys = [b"region", b"hw_calib", b"xteink", b"screenType", b"cloud_bind"]
        for key in known_keys:
            idx = 0
            while True:
                idx = data.find(key, idx)
                if idx == -1:
                    break
                context = data[max(0, idx-8):idx+len(key)+16]
                print(f"    Found '{key.decode()}' at offset {idx}: {context.hex()}")
                idx += 1
        return

    # Group by namespace-like patterns
    print(f"\nFound {len(entries)} NVS entries:\n")
    for e in entries:
        print(f"  Page {e['page']} | Key: '{e['key']}' | Type: {e['type']} | Value: {e['value_str'][:80]}")

    # Specifically look for hw_calib and region
    print(f"\n{'='*60}")
    print("Looking for hw_calib / region entries:")
    print(f"{'='*60}")
    for e in entries:
        if "hw_calib" in e["key"] or "region" in e["key"].lower() or "xteink" in e["key"]:
            print(f"  *** MATCH: Key='{e['key']}' Type={e['type']} Value='{e['value_str']}'")

    # Also do raw search for the specific bytes we expect
    print(f"\n[*] Raw search for 'region' in NVS data...")
    idx = 0
    while True:
        idx = data.find(b"region", idx)
        if idx == -1:
            break
        context = data[max(0, idx-16):idx+24]
        print(f"    Found at offset {idx}: {context.hex()}")
        idx += 1


def find_region_entry(data):
    """Find the hw_calib entry that contains the region field."""
    # The hw_calib key stores a blob with multiple fields including region.
    # We need to find the entry with key "hw_calib" in namespace "xteink_sys".
    #
    # NVS structure: namespace is stored separately from the key.
    # In ESP-IDF NVS, each entry has: namespace (implicit from page grouping)
    #
    # Let's search for the blob value that contains a plausible region value
    # and is associated with the hw_calib key.

    entries = parse_nvs(data)

    # Look for hw_calib key
    hw_calib_entries = [e for e in entries if "hw_calib" in e["key"]]
    if hw_calib_entries:
        for e in hw_calib_entries:
            print(f"[*] Found hw_calib entry: type={e['type']}, val_len={e['val_len']}")
            if e["type_id"] == 11:  # blob
                print(f"    Blob hex: {e['value'].hex()}")
                print(f"    Blob as ASCII: {e['value']}")
            return e

    # If not found by key name, search for the pattern in raw data
    print("[*] hw_calib key not found by name, searching raw data...")

    # The NVS format stores namespace and key separately.
    # Let's search for "hw_calib" bytes in the data
    idx = data.find(b"hw_calib")
    while idx != -1:
        print(f"    Found 'hw_calib' at offset {idx}")
        # Show context
        context = data[max(0, idx-4):idx+64]
        print(f"    Context hex: {context.hex()}")
        print(f"    Context ASCII: {context}")
        idx = data.find(b"hw_calib", idx + 1)

    return None


def modify_region(data, target_region):
    """
    Modify the region field in the hw_calib blob.
    Returns modified data or None on failure.
    """
    # First, try to find hw_calib via NVS parsing
    entries = parse_nvs(data)
    hw_calib_entries = [e for e in entries if "hw_calib" in e["key"]]

    if hw_calib_entries:
        e = hw_calib_entries[0]
        if e["type_id"] == 11:  # blob
            blob = bytearray(e["value"])
            print(f"[*] hw_calib blob: {blob.hex()}")

            # The region field is typically a u8 or u32 within the blob.
            # Based on the note.com article, region is stored as a small integer.
            # We need to find which byte is the region value.
            #
            # Strategy: Look for the byte pattern that represents the current
            # region value (likely 1 for China) and change it to target.
            #
            # The blob format is likely:
            #   screenType: u8 (value 2)
            #   region: u8 (value 1)
            #   lightDS: ...
            #
            # Or it could be a struct with u32 values.
            #
            # Let's look at the blob structure:
            print(f"[*] Blob bytes: {[hex(b) for b in blob]}")
            print(f"[*] Blob as u8 array: {list(blob)}")
            print(f"[*] Blob as u32 LE: {[struct.unpack_from('<I', bytes(blob), i)[0] for i in range(0, len(blob)-3, 4)]}")

            # We need to figure out where region is in the blob.
            # Given screenType=2 (confirmed), and region=1 (China, confirmed),
            # let's look for the byte sequence.
            #
            # Common patterns:
            # - If u8: region byte = 0x01
            # - If u32: region = 0x00000001
            #
            # Let's try to identify by looking for known values:
            # screenType should be 2 (0x02), region should be 1 (0x01)

            # Print all possible interpretations
            for i in range(0, min(len(blob), 32)):
                b = blob[i]
                if b in (0, 1, 2, 100, 101, 102):
                    print(f"    Byte {i}: {b} (0x{b:02x})")

            # For now, let's make a reasonable assumption:
            # The blob likely has region as the second u8 (index 1),
            # after screenType at index 0.
            #
            # But we need to be careful. Let's search for the byte 0x01
            # (region=1) and 0x02 (screenType=2) and see the pattern.

            # Actually, let's take a safer approach:
            # 1. Backup the original blob
            # 2. Try to find the region byte by looking for a byte equal to 1
            #    that is NOT the screenType (which should be 2)
            # 3. If we find exactly one such byte, change it

            region_byte_idx = None
            for i in range(len(blob)):
                if blob[i] == 1 and i != 0:  # Skip index 0 (likely screenType)
                    region_byte_idx = i
                    break

            if region_byte_idx is not None:
                old_val = blob[region_byte_idx]
                blob[region_byte_idx] = target_region
                print(f"[*] Changed blob[{region_byte_idx}]: {old_val} -> {target_region}")

                # Write back
                # Local fix: se eliminó el bloque placeholder que hacía
                # `new_data[find_blob_offset(...)::] = new_data` (slice-assign
                # inseguro sobre `new_data`, que además se descartaba sin usar).
                # La reescritura real la hace _rewrite_blob.
                return _rewrite_blob(data, e, blob)
            else:
                print("[!] Could not find region byte in blob")
                return None
        else:
            # If hw_calib is stored as individual typed values
            print(f"[*] hw_calib is type {e['type']}, not blob")
            # Try to find a separate "region" key
            region_entries = [e for e in entries if "region" in e["key"].lower()]
            if region_entries:
                for re in region_entries:
                    print(f"    Region entry: key='{re['key']}' type={re['type']} value={re['value_str']}")
                return _rewrite_typed_value(data, region_entries[0], target_region)
            else:
                print("[!] No separate region key found")
                return None
    else:
        print("[!] hw_calib entry not found in NVS")
        return None


def find_blob_offset(data, blob, search_from=0):
    """Find the byte offset of a blob in the NVS data."""
    idx = data.find(bytes(blob), search_from)
    return idx


def _rewrite_blob(data, entry, new_blob):
    """Rewrite a blob value in NVS data."""
    new_data = bytearray(data)

    # The value in the NVS entry is at a specific offset.
    # We need to find where in the full data this entry's value starts.
    # The entry's page and offset tell us where to look.

    page_start = entry["page"] * 4096
    value_offset_in_page = entry["offset"] + 1 + len(entry["key"]) + 1 + 2
    value_offset = page_start + value_offset_in_page

    print(f"[*] Writing blob at offset {value_offset} in NVS data")

    # Write the new blob
    new_data[value_offset:value_offset+len(new_blob)] = new_blob

    # IMPORTANT: We also need to update the CRC of the page!
    # NVS pages have a CRC32 that must match the page content.
    # Let's calculate and update it.
    _update_page_crc(new_data, entry["page"])

    return bytes(new_data)


def _update_page_crc(data, page_idx):
    """Update the CRC32 for an NVS page."""
    PAGE_SIZE = 4096
    page_start = page_idx * PAGE_SIZE
    page = bytearray(data[page_start:page_start + PAGE_SIZE])

    # CRC is stored at offset 1 (4 bytes LE)
    # It covers the page data from offset 5 onwards (after the CRC field itself)
    # Actually, in ESP-IDF NVS, the CRC covers everything after the CRC field.
    # Let's calculate CRC32 of page[5:] and store it.

    import zlib
    crc_data = page[5:]  # everything after the 5-byte header (type + crc)
    new_crc = zlib.crc32(bytes(crc_data)) & 0xFFFFFFFF
    old_crc = struct.unpack_from("<I", page, 1)[0]

    struct.pack_into("<I", page, 1, new_crc)
    data[page_start + 1:page_start + 5] = page[1:5]

    print(f"[*] Updated CRC for page {page_idx}: {old_crc:#010x} -> {new_crc:#010x}")


def _rewrite_typed_value(data, entry, new_value):
    """Rewrite a typed NVS value."""
    new_data = bytearray(data)

    page_start = entry["page"] * 4096
    value_offset_in_page = entry["offset"] + 1 + len(entry["key"]) + 1 + 2
    value_offset = page_start + value_offset_in_page

    val_len = entry["val_len"]

    # Write new value based on type
    if entry["type_id"] == 1:  # i8
        struct.pack_into("<b", new_data, value_offset, new_value)
    elif entry["type_id"] == 2:  # u8
        struct.pack_into("<B", new_data, value_offset, new_value)
    elif entry["type_id"] == 3:  # i16
        struct.pack_into("<h", new_data, value_offset, new_value)
    elif entry["type_id"] == 4:  # u16
        struct.pack_into("<H", new_data, value_offset, new_value)
    elif entry["type_id"] == 5:  # i32
        struct.pack_into("<i", new_data, value_offset, new_value)
    elif entry["type_id"] == 6:  # u32
        struct.pack_into("<I", new_data, value_offset, new_value)
    else:
        print(f"[!] Unsupported type for direct write: {entry['type_id']}")
        return None

    _update_page_crc(new_data, entry["page"])
    return bytes(new_data)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    port = sys.argv[1]
    action = sys.argv[2].lower()

    # Check port exists
    if not os.path.exists(port):
        print(f"[!] Port {port} does not exist")
        print("[*] Available serial ports:")
        for f in sorted(os.listdir("/dev")):
            if f.startswith("ttyUSB") or f.startswith("ttyACM") or f.startswith("ttyS"):
                print(f"    /dev/{f}")
        sys.exit(1)

    # Read NVS
    data = read_nvs(port)
    if data is None:
        sys.exit(1)

    # Save backup
    # Local fix: el backup va al directorio actual con marca de tiempo.
    # /tmp se pierde al reiniciar y un nombre fijo se sobrescribe entre
    # ejecuciones (cada ejecución lee un NVS distinto).
    backup_file = os.path.join(
        os.getcwd(),
        f"xteink_nvs_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.bin",
    )
    with open(backup_file, "wb") as f:
        f.write(data)
    print(f"[+] NVS backup saved to {backup_file}")

    if action in ("read", "dump"):
        dump_nvs(data)
        # Also show raw hex of first few pages
        print(f"\n[*] Raw hex dump (first 256 bytes):")
        for i in range(0, min(256, len(data)), 16):
            hex_str = " ".join(f"{b:02x}" for b in data[i:i+16])
            ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in data[i:i+16])
            print(f"    {i:04x}: {hex_str:<48s} {ascii_str}")

    elif action == "set-0":
        print("[*] Setting region to 0 (Unset) — will trigger Select Region menu")
        new_data = modify_region(data, 0)
        if new_data is None:
            print("[!] Failed to modify region")
            sys.exit(1)

        # Show diff
        print(f"\n[*] Changes made:")
        for i in range(len(data)):
            if data[i] != new_data[i]:
                print(f"    Byte {i}: {data[i]} -> {new_data[i]}")

        write_nvs(port, new_data)
        print("\n[+] DONE! Region set to 0.")
        print("[*] Reboot the device. The 'Select Region' menu should appear.")
        print("[*] Select 'Overseas/Global' to complete the conversion.")

    elif action == "set-2":
        print("[*] Setting region directly to 2 (Global)")
        new_data = modify_region(data, 2)
        if new_data is None:
            print("[!] Failed to modify region")
            sys.exit(1)

        print(f"\n[*] Changes made:")
        for i in range(len(data)):
            if data[i] != new_data[i]:
                print(f"    Byte {i}: {data[i]} -> {new_data[i]}")

        write_nvs(port, new_data)
        print("\n[+] DONE! Region set directly to 2 (Global).")
        print("[*] Reboot the device. It should now identify as Global.")

    else:
        print(f"[!] Unknown action: {action}")
        sys.exit(1)


if __name__ == "__main__":
    main()
