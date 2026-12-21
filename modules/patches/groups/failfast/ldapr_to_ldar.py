"""
ldapr_to_ldar.py - Rewrite ARMv8.3-A LDAPR* instructions in .text to native ARMv8.0-A LDAR*.

On ARMv8.0-A CPUs without FEAT_LRCPC (e.g. Snapdragon 680 / KHAJE), LDAPR/LDAPRB/LDAPRH
raise SIGILL. Even with liblse_compat.so preloaded, a thread that hits LDAPR while SIGILL
is blocked or on a constrained stack can be killed with exit code 132.

LDAR (Load-Acquire) is a strictly stronger memory-ordering equivalent with identical
size (bits 31:30), Rn (bits 9:5), and Rt (bits 4:0) encoding, so replacing LDAPR* with
LDAR* is semantically sound, eliminates those SIGILL traps completely, and works on any
core binary version without hardcoded offsets.
"""
import struct
from typing import Tuple, Dict, Any

import elf_scanner

LDAPR_MASK = 0x3FFFFC00
LDAPR_VAL = 0x38BFC000
LDAR_BASE = 0x08DFFC00


def _convert_ldapr_to_ldar(insn: int) -> int:
    sz_bits = insn & 0xC0000000
    rn_rt = insn & 0x000003FF
    return sz_bits | LDAR_BASE | rn_rt


def apply(
    data: bytearray,
    verify: bool = False,
    dry_run: bool = False,
    allow_missing: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    bases = elf_scanner.find_elf_headers(data)
    if not bases:
        return (allow_missing, {"name": "ldapr_to_ldar", "status": "no_elf_found", "count": 0})

    found = 0
    for base in bases:
        text_info = elf_scanner.get_text_section(data, base)
        if not text_info:
            continue
        start, size = text_info
        end = start + (size & ~3)
        for off in range(start, end, 4):
            insn = struct.unpack_from("<I", data, off)[0]
            if (insn & LDAPR_MASK) == LDAPR_VAL:
                found += 1
                if not verify and not dry_run:
                    struct.pack_into("<I", data, off, _convert_ldapr_to_ldar(insn))

    if verify:
        if found == 0:
            return (True, {"name": "ldapr_to_ldar", "status": "verified", "remaining": 0})
        return (False, {"name": "ldapr_to_ldar", "status": "unpatched_ldapr_found", "remaining": found})

    if found == 0:
        return (True, {"name": "ldapr_to_ldar", "status": "already_patched_or_none", "count": 0})

    status = "dry_run_patched" if dry_run else "patched"
    return (True, {"name": "ldapr_to_ldar", "status": status, "count": found})
