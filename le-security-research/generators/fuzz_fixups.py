#!/usr/bin/env python3
"""Targeted fuzzer for LE fixup record parsing.
Generates many variants that mutate specific fixup record fields."""
import struct
import os
import random

OUTDIR = os.path.dirname(os.path.abspath(__file__))
random.seed(12345)

def save(name, data):
    path = os.path.join(OUTDIR, name)
    with open(path, 'wb') as f:
        f.write(bytes(data))

def build_base_le_with_fixups():
    """Build a valid LE binary with a known fixup record layout.
    Returns (binary, fixup_record_offset, fixup_record_size, fpt_offset)."""
    pagesize = 0x1000
    objtab = 176
    objmap = objtab + 24
    fpagetab = objmap + 4
    frectab = fpagetab + 8
    impmod = frectab + 128
    impproc = impmod + 20
    restab = impproc + 20
    enttab = restab + 12
    datapage = 512

    h = bytearray(176)
    h[0:2] = b'LE'
    struct.pack_into('<H', h, 8, 2)
    struct.pack_into('<H', h, 10, 1)
    struct.pack_into('<I', h, 12, 1)
    struct.pack_into('<I', h, 16, 0x30)  # M_INTERNAL|M_EXTERNAL
    struct.pack_into('<I', h, 20, 1)     # mpages
    struct.pack_into('<I', h, 24, 1)     # startobj
    struct.pack_into('<I', h, 40, pagesize)
    struct.pack_into('<I', h, 44, pagesize)  # pageshift
    struct.pack_into('<I', h, 48, 256)       # fixupsize
    struct.pack_into('<I', h, 64, objtab)
    struct.pack_into('<I', h, 68, 1)
    struct.pack_into('<I', h, 72, objmap)
    struct.pack_into('<I', h, 88, restab)
    struct.pack_into('<I', h, 92, enttab)
    struct.pack_into('<I', h, 104, fpagetab)
    struct.pack_into('<I', h, 108, frectab)
    struct.pack_into('<I', h, 112, impmod)
    struct.pack_into('<I', h, 116, 2)   # impmodcnt
    struct.pack_into('<I', h, 120, impproc)
    struct.pack_into('<I', h, 128, datapage)

    obj = bytearray(24)
    struct.pack_into('<I', obj, 0, pagesize)
    struct.pack_into('<I', obj, 4, 0x10000)
    struct.pack_into('<I', obj, 8, 0x07)
    struct.pack_into('<I', obj, 12, 1)
    struct.pack_into('<I', obj, 16, 1)

    page_entry = struct.pack('>I', (1 << 8) | 0)

    # Fixup records
    recs = bytearray()
    # INTERNAL OFFSET32
    recs += bytes([0x07, 0x00])
    recs += struct.pack('<H', 0x10)
    recs += bytes([0x01])
    recs += struct.pack('<H', 0x100)
    # IMPORTORD OFFSET32
    recs += bytes([0x07, 0x01])
    recs += struct.pack('<H', 0x20)
    recs += bytes([0x01])
    recs += struct.pack('<H', 1)
    # IMPORTNAME OFFSET16
    recs += bytes([0x05, 0x02])
    recs += struct.pack('<H', 0x30)
    recs += bytes([0x01])
    recs += struct.pack('<H', 0)
    # INTERNAL with chain
    recs += bytes([0x05, 0x08])
    recs += struct.pack('<H', 0x40)
    recs += bytes([0x01])
    recs += struct.pack('<H', 0x200)
    # SELFOFFSET32 INTERNAL
    recs += bytes([0x08, 0x00])
    recs += struct.pack('<H', 0x50)
    recs += bytes([0x01])
    recs += struct.pack('<H', 0x300)
    # POINTER32 (16:16) IMPORTORD
    recs += bytes([0x03, 0x01])
    recs += struct.pack('<H', 0x60)
    recs += bytes([0x01])
    recs += struct.pack('<H', 2)
    # POINTER48 (16:32) IMPORTNAME
    recs += bytes([0x06, 0x02])
    recs += struct.pack('<H', 0x70)
    recs += bytes([0x01])
    recs += struct.pack('<H', 0)
    # SELECTOR16 INTERNALENTRY
    recs += bytes([0x02, 0x03])
    recs += struct.pack('<H', 0x80)
    recs += bytes([0x01])
    recs += struct.pack('<H', 0)
    # Source list INTERNAL
    recs += bytes([0x27, 0x00])
    recs += bytes([4])
    recs += bytes([0x01])
    recs += struct.pack('<H', 0x400)
    recs += struct.pack('<HHHH', 0x90, 0xA0, 0xB0, 0xC0)

    rec_len = len(recs)
    fpt = struct.pack('<II', 0, rec_len)

    imp_mod = bytes([6]) + b'mylib1' + bytes([6]) + b'mylib2'
    imp_proc = bytes([4]) + b'fn01' + bytes([4]) + b'fn02'
    rest = b'\x07TestMod\x00\x00'
    ent = b'\x00'

    data = bytearray(pagesize)
    # Chain entry at offset 0x40 -> terminates
    struct.pack_into('<I', data, 0x40, (0xFFF << 20) | 0x200)

    binary = bytearray(h) + obj + page_entry + fpt + recs
    binary += b'\x00' * (impmod - len(binary))
    binary += imp_mod
    binary += b'\x00' * (impproc - len(binary))
    binary += imp_proc
    binary += b'\x00' * (restab - len(binary))
    binary += rest
    binary += b'\x00' * (enttab - len(binary))
    binary += ent
    binary += b'\x00' * (datapage - len(binary))
    binary += data

    return bytes(binary), frectab, rec_len, fpagetab


def fuzz_fixup_fields():
    """Generate mutations targeting specific fixup record fields."""
    base, rec_off, rec_len, fpt_off = build_base_le_with_fixups()
    count = 0

    # Interesting byte values for each field position
    interesting_bytes = [0, 1, 0x7F, 0x80, 0xFE, 0xFF]
    interesting_u16 = [0, 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF]
    interesting_u32 = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF]

    # 1. Mutate source type field (all 9 types + invalid)
    for src_type in range(16):
        for target_type in range(4):
            m = bytearray(base)
            m[rec_off] = src_type
            m[rec_off + 1] = target_type
            save(f'fz_src{src_type:x}_tgt{target_type:x}.le', m)
            count += 1

    # 2. Mutate target flags (chain, additive, off32, add32, ord16, ord8)
    for tgt_flag in [0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x0C, 0x14, 0x18, 0x48, 0x58, 0xFC]:
        for src_type in [0x05, 0x07, 0x08]:
            m = bytearray(base)
            m[rec_off] = src_type
            m[rec_off + 1] = tgt_flag | (m[rec_off + 1] & 0x03)
            save(f'fz_sf{src_type:x}_tf{tgt_flag:02x}.le', m)
            count += 1

    # 3. Source offset edge values
    for soff in interesting_u16:
        m = bytearray(base)
        struct.pack_into('<H', m, rec_off + 2, soff)
        save(f'fz_soff_{soff:04x}.le', m)
        count += 1

    # 4. Object ordinal edge values
    for ord_val in [0, 2, 0x7F, 0xFF]:
        m = bytearray(base)
        m[rec_off + 4] = ord_val
        save(f'fz_ord_{ord_val:02x}.le', m)
        count += 1

    # 5. With F_TARGET_ORD16 flag, test large ordinals
    for ord16 in interesting_u16:
        m = bytearray(base)
        m[rec_off] = 0x07
        m[rec_off + 1] = 0x41  # IMPORTORD | F_TARGET_ORD16
        struct.pack_into('<H', m, rec_off + 2, 0x10)
        struct.pack_into('<H', m, rec_off + 4, 1)  # module ord
        struct.pack_into('<H', m, rec_off + 6, ord16)  # import ord
        save(f'fz_ord16_{ord16:04x}.le', m)
        count += 1

    # 6. Fixup page table mutations
    for fpt_val in interesting_u32:
        m = bytearray(base)
        struct.pack_into('<I', m, fpt_off, fpt_val)  # start offset
        save(f'fz_fpt_start_{fpt_val:08x}.le', m)
        count += 1

    for fpt_val in interesting_u32:
        m = bytearray(base)
        struct.pack_into('<I', m, fpt_off + 4, fpt_val)  # end offset
        save(f'fz_fpt_end_{fpt_val:08x}.le', m)
        count += 1

    # 7. Source list count edge cases
    m = bytearray(base)
    # Find the source list record and mutate its count
    # Source list starts at offset 55 in the record area (after 8 previous records)
    slist_off = rec_off + 55  # approximate - let me calculate
    # Actually let me find it by scanning for 0x27 byte
    for i in range(rec_off, rec_off + rec_len):
        if m[i] == 0x27:
            slist_off = i
            break
    for cnt in [0, 1, 128, 255]:
        m2 = bytearray(base)
        m2[slist_off + 2] = cnt
        save(f'fz_slist_cnt_{cnt}.le', m2)
        count += 1

    # 8. Chain cycles in data page
    chain_data_off = 512 + 0x40  # datapage + chain offset
    for chain_val in [0x00000000, (1 << 20), (0x40 << 20), 0xFFFFFFFF,
                      (0xFFF << 20) | 0xFFFFF]:
        m = bytearray(base)
        struct.pack_into('<I', m, chain_data_off, chain_val)
        save(f'fz_chain_{chain_val:08x}.le', m)
        count += 1

    # 9. Random mutations in fixup record area
    for i in range(50):
        m = bytearray(base)
        num_muts = random.randint(1, 8)
        for _ in range(num_muts):
            pos = random.randint(rec_off, rec_off + rec_len - 1)
            m[pos] = random.randint(0, 255)
        save(f'fz_rand_{i:03d}.le', m)
        count += 1

    # 10. Random mutations across the whole LE header area
    for i in range(30):
        m = bytearray(base)
        num_muts = random.randint(1, 6)
        for _ in range(num_muts):
            pos = random.randint(0, min(len(m) - 1, 511))
            m[pos] = random.randint(0, 255)
        save(f'fz_hdr_{i:03d}.le', m)
        count += 1

    print(f'Generated {count} fixup fuzzing variants')


if __name__ == '__main__':
    fuzz_fixup_fields()
