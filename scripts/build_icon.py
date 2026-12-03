#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Builds Windows Multi-Resolution .ico, UI embedded PNG, and x86_64 COFF .syso resource object
from icon_hex_editor_agy.png so Go's linker embeds RT_ICON & RT_GROUP_ICON into HeX_Editor_agy.exe.
"""

import io
import os
import struct
from PIL import Image


def build_coff_syso(icon_blobs: list[tuple[int, bytes]]) -> bytes:
    """
    Constructs a valid Windows AMD64 COFF (.syso) object file containing a .rsrc section
    with RT_ICON (3) and RT_GROUP_ICON (14) resources and IMAGE_REL_AMD64_ADDR32NB relocations.
    """
    # Build RT_GROUP_ICON payload (GRPICONDIR + GRPICONDIRENTRY * N)
    # Using resource ID 1 for the group icon (loaded by Windows Explorer & Gio UI)
    grp_buf = bytearray()
    grp_buf += struct.pack("<HHH", 0, 1, len(icon_blobs))
    for idx, (dim, blob) in enumerate(icon_blobs, start=1):
        w_byte = 0 if dim >= 256 else dim
        h_byte = 0 if dim >= 256 else dim
        # GRPICONDIRENTRY (14 bytes): Width, Height, ColorCount, Reserved, Planes, BitCount, BytesInRes, ID
        grp_buf += struct.pack("<BBBBHHIH", w_byte, h_byte, 0, 0, 1, 32, len(blob), idx)

    num_icons = len(icon_blobs)

    # Resource Directory Layout inside .rsrc:
    # Level 1 (Root): 16-byte header + 2 entries (RT_ICON=3, RT_GROUP_ICON=14) -> 16 + 16 = 32 bytes (0x00..0x20)
    # Level 2 (RT_ICON IDs): 16-byte header + N entries (ID 1..N) -> 16 + 8*N bytes
    # Level 2 (RT_GROUP_ICON IDs): 16-byte header + 1 entry (ID 1) -> 24 bytes
    # Level 3 (Language 0x0409 for each of N+1 resources): (N+1) * (16 + 8) = (N+1) * 24 bytes
    # Data Entries (IMAGE_RESOURCE_DATA_ENTRY, 16 bytes each): (N+1) * 16 bytes
    off_root = 0
    off_l2_icons = 32
    off_l2_group = off_l2_icons + 16 + 8 * num_icons
    off_l3_base = off_l2_group + 24
    off_data_entries = off_l3_base + (num_icons + 1) * 24
    off_payloads_base = off_data_entries + (num_icons + 1) * 16
    # Align payload start to 8 bytes
    if off_payloads_base % 8 != 0:
        off_payloads_base += 8 - (off_payloads_base % 8)

    rsrc = bytearray(off_payloads_base)

    # 1. Root Directory (2 ID entries: Type 3 = RT_ICON, Type 14 = RT_GROUP_ICON)
    struct.pack_into("<IIHHHH", rsrc, off_root, 0, 0, 0, 0, 0, 2)
    struct.pack_into("<II", rsrc, off_root + 16, 3, 0x80000000 | off_l2_icons)
    struct.pack_into("<II", rsrc, off_root + 24, 14, 0x80000000 | off_l2_group)

    # 2. Level 2: RT_ICON directory (IDs 1..num_icons)
    struct.pack_into("<IIHHHH", rsrc, off_l2_icons, 0, 0, 0, 0, 0, num_icons)
    for i in range(num_icons):
        l3_off = off_l3_base + i * 24
        struct.pack_into("<II", rsrc, off_l2_icons + 16 + i * 8, i + 1, 0x80000000 | l3_off)

    # 3. Level 2: RT_GROUP_ICON directory (ID 1)
    struct.pack_into("<IIHHHH", rsrc, off_l2_group, 0, 0, 0, 0, 0, 1)
    l3_grp_off = off_l3_base + num_icons * 24
    struct.pack_into("<II", rsrc, off_l2_group + 16, 1, 0x80000000 | l3_grp_off)

    # 4. Level 3 (Language 0x0409) & IMAGE_RESOURCE_DATA_ENTRY + Payloads
    reloc_offsets: list[int] = []
    all_resources = [blob for _, blob in icon_blobs] + [bytes(grp_buf)]

    for i, payload in enumerate(all_resources):
        l3_off = off_l3_base + i * 24
        de_off = off_data_entries + i * 16
        struct.pack_into("<IIHHHH", rsrc, l3_off, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", rsrc, l3_off + 16, 0x0409, de_off)

        # Align current rsrc length to 8 bytes before appending payload
        while len(rsrc) % 8 != 0:
            rsrc.append(0)
        payload_off = len(rsrc)
        rsrc += payload

        # IMAGE_RESOURCE_DATA_ENTRY: OffsetToData, Size, CodePage, Reserved
        struct.pack_into("<IIII", rsrc, de_off, payload_off, len(payload), 0, 0)
        reloc_offsets.append(de_off)

    while len(rsrc) % 8 != 0:
        rsrc.append(0)

    # Build COFF Relocations (10 bytes each: VirtualAddress(4), SymbolTableIndex(4), Type(2))
    # IMAGE_REL_AMD64_ADDR32NB = 0x0003
    relocs = bytearray()
    for roff in reloc_offsets:
        relocs += struct.pack("<IIH", roff, 0, 0x0003)

    # COFF File Layout:
    # - File Header: 20 bytes
    # - Section Header (.rsrc): 40 bytes
    # - Section Data: len(rsrc) bytes
    # - Relocations: len(relocs) bytes
    # - Symbol Table (1 symbol = 18 bytes) + String Table (4 bytes = uint32(4))
    ptr_raw_data = 20 + 40
    ptr_relocs = ptr_raw_data + len(rsrc)
    ptr_symtab = ptr_relocs + len(relocs)

    coff_hdr = struct.pack(
        "<HHIIIHH",
        0x8664,         # Machine: IMAGE_FILE_MACHINE_AMD64
        1,              # NumberOfSections: 1
        0,              # TimeDateStamp
        ptr_symtab,     # PointerToSymbolTable
        1,              # NumberOfSymbols: 1 (.rsrc section symbol)
        0,              # SizeOfOptionalHeader
        0,              # Characteristics
    )

    # IMAGE_SCN_CNT_INITIALIZED_DATA (0x40) | IMAGE_SCN_MEM_READ (0x40000000)
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".rsrc\x00\x00\x00",
        0,              # VirtualSize
        0,              # VirtualAddress
        len(rsrc),      # SizeOfRawData
        ptr_raw_data,   # PointerToRawData
        ptr_relocs,     # PointerToRelocations
        0,              # PointerToLinenumbers
        len(reloc_offsets),
        0,              # NumberOfLinenumbers
        0x40000040,     # Characteristics
    )

    # 18-byte COFF Symbol for ".rsrc" (StorageClass = IMAGE_SYM_CLASS_STATIC = 3)
    sym_entry = struct.pack(
        "<8sIhHBB",
        b".rsrc\x00\x00\x00",
        0,              # Value
        1,              # SectionNumber (1-based)
        0,              # Type
        3,              # StorageClass (IMAGE_SYM_CLASS_STATIC)
        0,              # NumberOfAuxSymbols
    )
    str_tab = struct.pack("<I", 4)

    return coff_hdr + sec_hdr + bytes(rsrc) + bytes(relocs) + sym_entry + str_tab


def main() -> None:
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    src_png = os.path.join(root, "icon_hex_editor_agy.png")
    if not os.path.isfile(src_png):
        raise FileNotFoundError(f"Icon not found: {src_png}")

    img = Image.open(src_png).convert("RGBA")

    # 1. Save clean copies and multi-size .ico in assets/icons/
    icons_dir = os.path.join(root, "assets", "icons")
    os.makedirs(icons_dir, exist_ok=True)

    ico_path = os.path.join(icons_dir, "app_icon.ico")
    sizes = [16, 32, 48, 64, 256]
    img.save(ico_path, format="ICO", sizes=[(s, s) for s in sizes])

    # 2. Save 28x28 brand icon PNG in internal/ui/icon_brand.png for //go:embed in the top toolbar
    ui_icon_path = os.path.join(root, "internal", "ui", "icon_brand.png")
    brand_img = img.resize((28, 28), Image.Resampling.LANCZOS)
    brand_img.save(ui_icon_path, format="PNG")

    # 3. Build PNG-encoded icon frames for COFF .syso resource embedding
    icon_blobs: list[tuple[int, bytes]] = []
    for dim in (256, 64, 48, 32, 16):
        resized = img.resize((dim, dim), Image.Resampling.LANCZOS)
        bio = io.BytesIO()
        resized.save(bio, format="PNG")
        icon_blobs.append((dim, bio.getvalue()))

    syso_bytes = build_coff_syso(icon_blobs)
    syso_path = os.path.join(root, "cmd", "hex-editor-agy", "rsrc_windows_amd64.syso")
    with open(syso_path, "wb") as fp:
        fp.write(syso_bytes)

    print(f"Generated ICO:  {ico_path} ({os.path.getsize(ico_path)} bytes)")
    print(f"Generated PNG:  {ui_icon_path} ({os.path.getsize(ui_icon_path)} bytes)")
    print(f"Generated SYSO: {syso_path} ({len(syso_bytes)} bytes)")


if __name__ == "__main__":
    main()
