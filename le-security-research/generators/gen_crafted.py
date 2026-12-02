#!/usr/bin/env python3
"""Generate crafted LE/LX binaries targeting specific vulnerability patterns."""

import struct
import os

OUTDIR = os.path.dirname(os.path.abspath(__file__))

def le_header(**kw):
    """Build a 176-byte LE image header with defaults overridable by kw."""
    fields = {
        'magic': b'LE', 'border': 0, 'worder': 0, 'level': 0,
        'cpu': 2, 'os': 1, 'ver': 1, 'mflags': 0,
        'mpages': 1, 'startobj': 1, 'eip': 0, 'stackobj': 1,
        'esp': 0x1000, 'pagesize': 0x1000, 'pageshift': 0x1000,
        'fixupsize': 0, 'fixupsum': 0, 'ldrsize': 0, 'ldrsum': 0,
        'objtab': 176, 'objcnt': 1, 'objmap': 0, 'itermap': 0,
        'rsrctab': 0, 'rsrccnt': 0, 'restab': 0, 'enttab': 0,
        'dirtab': 0, 'dircnt': 0, 'fpagetab': 0, 'frectab': 0,
        'impmod': 0, 'impmodcnt': 0, 'impproc': 0, 'pagesum': 0,
        'datapage': 0, 'preload': 0, 'nrestab': 0, 'cbnrestab': 0,
        'nressum': 0, 'autodata': 0, 'debuginfo': 0, 'debuglen': 0,
        'instpreload': 0, 'instdemand': 0, 'heapsize': 0, 'stacksize': 0x1000,
    }
    fields.update(kw)
    f = fields
    h = bytearray(176)
    h[0:2] = f['magic']
    h[2] = f['border']
    h[3] = f['worder']
    struct.pack_into('<I', h, 4, f['level'])
    struct.pack_into('<H', h, 8, f['cpu'])
    struct.pack_into('<H', h, 10, f['os'])
    struct.pack_into('<I', h, 12, f['ver'])
    struct.pack_into('<I', h, 16, f['mflags'])
    struct.pack_into('<I', h, 20, f['mpages'])
    struct.pack_into('<I', h, 24, f['startobj'])
    struct.pack_into('<I', h, 28, f['eip'])
    struct.pack_into('<I', h, 32, f['stackobj'])
    struct.pack_into('<I', h, 36, f['esp'])
    struct.pack_into('<I', h, 40, f['pagesize'])
    struct.pack_into('<I', h, 44, f['pageshift'])
    struct.pack_into('<I', h, 48, f['fixupsize'])
    struct.pack_into('<I', h, 52, f['fixupsum'])
    struct.pack_into('<I', h, 56, f['ldrsize'])
    struct.pack_into('<I', h, 60, f['ldrsum'])
    struct.pack_into('<I', h, 64, f['objtab'])
    struct.pack_into('<I', h, 68, f['objcnt'])
    struct.pack_into('<I', h, 72, f['objmap'])
    struct.pack_into('<I', h, 76, f['itermap'])
    struct.pack_into('<I', h, 80, f['rsrctab'])
    struct.pack_into('<I', h, 84, f['rsrccnt'])
    struct.pack_into('<I', h, 88, f['restab'])
    struct.pack_into('<I', h, 92, f['enttab'])
    struct.pack_into('<I', h, 96, f['dirtab'])
    struct.pack_into('<I', h, 100, f['dircnt'])
    struct.pack_into('<I', h, 104, f['fpagetab'])
    struct.pack_into('<I', h, 108, f['frectab'])
    struct.pack_into('<I', h, 112, f['impmod'])
    struct.pack_into('<I', h, 116, f['impmodcnt'])
    struct.pack_into('<I', h, 120, f['impproc'])
    struct.pack_into('<I', h, 124, f['pagesum'])
    struct.pack_into('<I', h, 128, f['datapage'])
    struct.pack_into('<I', h, 132, f['preload'])
    struct.pack_into('<I', h, 136, f['nrestab'])
    struct.pack_into('<I', h, 140, f['cbnrestab'])
    struct.pack_into('<I', h, 144, f['nressum'])
    struct.pack_into('<I', h, 148, f['autodata'])
    struct.pack_into('<I', h, 152, f['debuginfo'])
    struct.pack_into('<I', h, 156, f['debuglen'])
    struct.pack_into('<I', h, 160, f['instpreload'])
    struct.pack_into('<I', h, 164, f['instdemand'])
    struct.pack_into('<I', h, 168, f['heapsize'])
    struct.pack_into('<I', h, 172, f['stacksize'])
    return h


def obj_entry(vsize=0x1000, reloc_base=0x10000, flags=0x07, page_idx=1, page_entries=1):
    o = bytearray(24)
    struct.pack_into('<I', o, 0, vsize)
    struct.pack_into('<I', o, 4, reloc_base)
    struct.pack_into('<I', o, 8, flags)
    struct.pack_into('<I', o, 12, page_idx)
    struct.pack_into('<I', o, 16, page_entries)
    return o


def le_page_entry(page_num, flags=0):
    """LE format: 3-byte big-endian page number + 1-byte flags."""
    return struct.pack('>I', (page_num << 8) | flags)


def lx_page_entry(offset, size, flags=0):
    """LX format: 4-byte offset + 2-byte size + 2-byte flags."""
    return struct.pack('<IHH', offset, size, flags)


def save(name, data):
    path = os.path.join(OUTDIR, name)
    with open(path, 'wb') as f:
        f.write(bytes(data))
    print(f'  wrote {path} ({len(data)} bytes)')


def gen_1_mz_le_overflow():
    """MZ-LE with headerOff near UT32_MAX to overflow enttab + headerOff."""
    # We place the MZ header at offset 0, with the LE offset pointer at 0x3c.
    # We want headerOff to be large. The LE header must actually be AT that offset
    # in the file for __init_header to read it. So we make headerOff = 0x100 (small
    # enough to fit in file) and set enttab = 0xFFFFFF00 so their sum wraps to 0.
    # This tests the ut32 overflow in __get_symbols_at: ut32 end = h->enttab + headerOff.
    mz_stub = bytearray(0x100)
    mz_stub[0:2] = b'MZ'
    struct.pack_into('<I', mz_stub, 0x3c, 0x100)  # headerOff = 0x100

    off_base = 0x100  # headerOff
    h = le_header(
        enttab=0xFFFFFF00,  # enttab + 0x100 = 0 (wraps ut32)
        restab=176 + 24 + 4,  # points to restab in-file
        objtab=176,
        objcnt=1,
        objmap=176 + 24,
        mpages=1,
        datapage=0x100 + 176 + 24 + 4 + 10,
        pagesize=0x1000,
        pageshift=0x1000,
        nrestab=0xFFFFFFF0,
        cbnrestab=0x20,
    )
    obj = obj_entry()
    page = le_page_entry(1)
    restab = b'\x04Test\x00\x00'
    data = b'\x90' * 0x100

    binary = mz_stub + h + obj + page + restab + data
    save('crafted_1_mz_overflow.le', binary)


def gen_2_fixup_chain_cycle():
    """LE with a fixup chain record pointing back to itself."""
    # Layout: header + obj + page_entry + fixup_page_table + fixup_records + data_page
    # The data page contains a self-referencing chain entry at offset 0.

    obj_off = 176
    page_off = obj_off + 24
    fpt_off = page_off + 4  # fixup page table
    frec_off = fpt_off + 8  # fixup records (2 entries for 1 page: start, end)
    data_off = frec_off + 20  # data page

    h = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        fpagetab=fpt_off,
        frectab=frec_off,
        fixupsize=fpt_off + 8 + 20 - fpt_off,  # cover fpt + records
        datapage=data_off,
        restab=data_off - 2,
        enttab=data_off - 1,
        impmod=data_off - 1,
        impmodcnt=0,
        impproc=data_off - 1,
    )

    obj = obj_entry(page_idx=1, page_entries=1)
    page = le_page_entry(1, flags=0)

    # Fixup page table: 2 ut32 entries (for page 0: start offset, page 1: end offset)
    fpt = struct.pack('<II', 0, 10)

    # Fixup record: OFFSET32 source with chain flag, INTERNAL target
    # source_flags = 0x07 (OFFSET32), target_flags = 0x08 (F_TARGET_CHAIN) | 0x00 (INTERNAL)
    # source offset = 0 (ut16), ordinal = 1 (ut8 since no F_TARGET_ORD16)
    # target offset = 0 (ut16 since no F_TARGET_OFF32)
    fixup = bytes([0x07, 0x08])  # source=OFFSET32, target=CHAIN|INTERNAL
    fixup += struct.pack('<H', 0)  # source offset = 0
    fixup += bytes([0x01])  # ordinal = 1 (object 1)
    fixup += struct.pack('<H', 0)  # target offset within object
    fixup += b'\x00' * 3  # padding

    # Data page: at offset 0, put a chain entry that points back to offset 0
    # chain: bits[19:0] = target offset, bits[31:20] = next source (12 bits)
    # To self-reference: next_source = 0, target = 0 => fixupinfo = 0x00000000
    chain_self = struct.pack('<I', 0x00000000)  # points back to offset 0
    data_page = chain_self + b'\x90' * (0x1000 - 4)

    binary = h + obj + page + fpt + fixup + data_page
    save('crafted_2_chain_cycle.le', binary)

    # Variant: chain that bounces between two offsets
    chain_a = struct.pack('<I', (4 << 20) | 0x100)   # next=4, target=0x100
    chain_b = struct.pack('<I', (0 << 20) | 0x200)   # next=0, target=0x200
    data_page2 = chain_a + chain_b + b'\x90' * (0x1000 - 8)
    fixup2 = bytes([0x07, 0x08])
    fixup2 += struct.pack('<H', 0)
    fixup2 += bytes([0x01])
    fixup2 += struct.pack('<H', 0)
    fixup2 += b'\x00' * 3
    binary2 = h + obj + page + fpt + fixup2 + data_page2
    save('crafted_2b_chain_bounce.le', binary2)

    # Variant: chain with 0xFFF sentinel right at start
    chain_term = struct.pack('<I', (0xFFF << 20) | 0)  # immediate terminator
    data_page3 = chain_term + b'\x90' * (0x1000 - 4)
    binary3 = h + obj + page + fpt + fixup + data_page3
    save('crafted_2c_chain_immediate_term.le', binary3)


def gen_3_entry_param_typing():
    """Entry table with parameter typing flag and max param count."""
    obj_off = 176
    page_off = obj_off + 24
    enttab_off = page_off + 4

    h = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        enttab=enttab_off,
        restab=enttab_off,  # empty restab
        datapage=enttab_off + 512,
    )
    obj = obj_entry()
    page = le_page_entry(1)

    # Entry bundle: count=10, type=ENTRY32|PARAM_TYPING (0x03|0x80=0x83), objnum=1
    bundle = bytes([10, 0x83]) + struct.pack('<H', 1)
    # Each ENTRY32 entry: flags(1) + offset(4) = 5 bytes
    # flags with max param count: 0xF8 | 0x01 (exported) = 0xF9
    # With param typing, each entry has (flags>>3)&0x1F = 31 extra ut16 param descriptors
    # So total per entry = 5 + 31*2 = 67 bytes
    entries = b''
    for i in range(10):
        entry = bytes([0xF9])  # flags: exported + 31 params
        entry += struct.pack('<I', i * 0x10)  # offset
        entry += b'\x00\x01' * 31  # 31 param type descriptors
        entries += entry

    # Terminator
    entries += b'\x00'

    data = b'\x90' * 0x1000

    binary = h + obj + page + bundle + entries + data
    save('crafted_3_param_typing.le', binary)

    # Variant: Mixed bundle types with param typing on some
    bundle2 = bytes([5, 0x81]) + struct.pack('<H', 1)  # ENTRY16 | PARAM_TYPING
    entries2 = b''
    for i in range(5):
        entry = bytes([0xF9])  # 31 params
        entry += struct.pack('<H', i * 0x10)  # 16-bit offset
        entry += b'\xAA\xBB' * 31
        entries2 += entry
    entries2 += b'\x00'

    binary2 = h + obj + page + bundle2 + entries2 + data
    save('crafted_3b_param_entry16.le', binary2)


def gen_4_resource_oob():
    """Resource table with out-of-bounds object references."""
    obj_off = 176
    page_off = obj_off + 24
    rsrc_off = page_off + 4

    # LE_resource_entry is packed: type_id(2) + name_id(2) + size(4) + object(2) + offset(4) = 14 bytes
    num_rsrc = 5

    h = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        rsrctab=rsrc_off,
        rsrccnt=num_rsrc,
        datapage=rsrc_off + num_rsrc * 14 + 64,
        restab=rsrc_off + num_rsrc * 14,
        enttab=rsrc_off + num_rsrc * 14 + 2,
    )
    obj = obj_entry()
    page = le_page_entry(1)

    rsrc_entries = bytearray()
    # Entry 0: valid resource in object 1
    rsrc_entries += struct.pack('<HHI', 1, 1, 0x100)  # type=POINTER, name=1, size=0x100
    rsrc_entries += struct.pack('<HI', 1, 0)  # object=1, offset=0

    # Entry 1: object = 0 (invalid, 1-based)
    rsrc_entries += struct.pack('<HHI', 2, 2, 0x50)
    rsrc_entries += struct.pack('<HI', 0, 0)

    # Entry 2: object = 2 (objcnt=1, so out of bounds)
    rsrc_entries += struct.pack('<HHI', 3, 3, 0x50)
    rsrc_entries += struct.pack('<HI', 2, 0)

    # Entry 3: offset + size overflow
    rsrc_entries += struct.pack('<HHI', 5, 4, 0xFFFFFFFF)
    rsrc_entries += struct.pack('<HI', 1, 0xFFFFFFFF)

    # Entry 4: object = 0xFFFF (massive out of bounds)
    rsrc_entries += struct.pack('<HHI', 9, 5, 0x10)
    rsrc_entries += struct.pack('<HI', 0xFFFF, 0)

    restab = b'\x00\x00'  # empty name
    enttab = b'\x00'
    data = b'\x90' * 0x1000

    binary = h + obj + page + bytes(rsrc_entries) + restab + enttab + b'\x00' * 61 + data
    save('crafted_4_resource_oob.le', binary)


def gen_5_nrestab_overflow():
    """Non-resident name table with nrestab+cbnrestab wrapping."""
    obj_off = 176
    page_off = obj_off + 24

    h = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        nrestab=0xFFFFFFF0,
        cbnrestab=0x20,  # sum wraps to 0x10
        restab=page_off + 4,
        enttab=page_off + 10,
        datapage=page_off + 4 + 64,
    )
    obj = obj_entry()
    page = le_page_entry(1)
    restab = b'\x04Test\x00\x00'
    enttab = b'\x00'
    data = b'\x90' * 0x1000

    binary = h + obj + page + restab + enttab + b'\x00' * 57 + data
    save('crafted_5_nrestab_wrap.le', binary)

    # Variant: nrestab points inside the file but cbnrestab is huge
    h2 = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        nrestab=0,
        cbnrestab=0xFFFFFFFF,
        restab=page_off + 4,
        enttab=page_off + 10,
        datapage=page_off + 4 + 64,
    )
    binary2 = h2 + obj + page + restab + enttab + b'\x00' * 57 + data
    save('crafted_5b_nrestab_huge_size.le', binary2)


def gen_6_lx_format():
    """LX format exercising 8-byte page table entries with pageshift."""
    obj_off = 176
    page_off = obj_off + 24
    fpt_off = page_off + 8  # 8-byte LX page entry

    h = le_header(
        magic=b'LX',
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=12,  # LX uses pageshift for offset calculation: offset << pageshift
        fpagetab=fpt_off,
        frectab=fpt_off + 8,
        fixupsize=16,
        datapage=fpt_off + 16 + 64,
        restab=fpt_off + 8,
        enttab=fpt_off + 14,
    )
    obj = obj_entry()
    # LX page entry: offset=0, size=0x1000, flags=0 (PAGE_LEGAL)
    page = lx_page_entry(0, 0x1000, 0)
    fpt = struct.pack('<II', 0, 0)
    restab = b'\x04Test\x00\x00'
    enttab = b'\x00'
    data = b'\x90' * 0x1000

    binary = h + obj + page + fpt + restab + enttab + b'\x00' * 49 + data
    save('crafted_6_lx_basic.le', binary)

    # LX with large pageshift to test overflow in offset << pageshift
    h2 = le_header(
        magic=b'LX',
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=63,  # shifting by 63 bits
        fpagetab=fpt_off,
        frectab=fpt_off + 8,
        fixupsize=16,
        datapage=fpt_off + 16 + 64,
        restab=fpt_off + 8,
        enttab=fpt_off + 14,
    )
    page2 = lx_page_entry(1, 0x1000, 0)  # offset=1, shifted by 63
    binary2 = h2 + obj + page2 + fpt + restab + enttab + b'\x00' * 49 + data
    save('crafted_6b_lx_huge_pageshift.le', binary2)

    # LX with PAGE_ITERATED and PAGE_COMPRESSED flags
    h3 = le_header(
        magic=b'LX',
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=2,
        pagesize=0x1000,
        pageshift=0,
        itermap=fpt_off + 16 + 64,  # iterated data follows
        datapage=fpt_off + 16 + 64,
        fpagetab=fpt_off,
        frectab=fpt_off + 12,
        fixupsize=20,
        restab=fpt_off + 12,
        enttab=fpt_off + 18,
    )
    obj3 = obj_entry(vsize=0x2000, page_idx=1, page_entries=2)
    page3a = lx_page_entry(0, 0x100, 1)  # PAGE_ITERATED
    page3b = lx_page_entry(0, 0x100, 5)  # PAGE_COMPRESSED
    fpt3 = struct.pack('<III', 0, 0, 0)
    restab3 = b'\x04Test\x00\x00'
    enttab3 = b'\x00'

    # Iterated data: reps(2) + len(2) + data(len)
    iter_data = struct.pack('<HH', 0xFFFF, 4) + b'\xAA\xBB\xCC\xDD'
    # Compressed data
    comp_data = bytes([0x10]) + b'\x90' * 4 + bytes([0, 0, 0])

    binary3 = h3 + obj3 + page3a + page3b + fpt3 + restab3 + enttab3 + b'\x00' * 45 + iter_data + comp_data + b'\x00' * 256
    save('crafted_6c_lx_iterated_compressed.le', binary3)


def gen_7_iterated_page():
    """LE iterated page with extreme iteration counts."""
    obj_off = 176
    page_off = obj_off + 24
    data_off = page_off + 4 + 64  # after page entry + padding

    h = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        itermap=data_off,
        datapage=data_off,
        restab=page_off + 4,
        enttab=page_off + 10,
    )
    obj = obj_entry()
    # Page entry with P_ITERATED flag (1)
    page = le_page_entry(1, flags=1)
    restab = b'\x04Test\x00\x00'
    enttab = b'\x00'

    # Iterated data records: iter_n(2) + data_size(2) + data(data_size)
    # Record 1: huge iteration count
    iter_rec = struct.pack('<HH', 0xFFFF, 2) + b'\xAA\xBB'
    # Record 2: data_size near page boundary
    iter_rec += struct.pack('<HH', 100, 0x100) + b'\xCC' * 0x100

    binary = h + obj + page + restab + enttab + b'\x00' * 53 + iter_rec + b'\x00' * 256
    save('crafted_7_iterated_huge.le', binary)

    # Variant: iter_n=0 (should terminate)
    iter_rec2 = struct.pack('<HH', 0, 4) + b'\xDD\xEE\xFF\x00'
    binary2 = h + obj + page + restab + enttab + b'\x00' * 53 + iter_rec2 + b'\x00' * 256
    save('crafted_7b_iterated_zero.le', binary2)

    # Variant: data_size=0 (potential division issues)
    iter_rec3 = struct.pack('<HH', 10, 0) + b'\x00' * 4
    binary3 = h + obj + page + restab + enttab + b'\x00' * 53 + iter_rec3 + b'\x00' * 256
    save('crafted_7c_iterated_zero_size.le', binary3)


def gen_8_impproc_oob():
    """Import procedure name with crafted large nameoff."""
    obj_off = 176
    page_off = obj_off + 24
    fpt_off = page_off + 4
    frec_off = fpt_off + 8
    impmod_off = frec_off + 20
    impproc_off = impmod_off + 10

    h = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        fpagetab=fpt_off,
        frectab=frec_off,
        fixupsize=fpt_off + 8 + 20 + 20 - fpt_off,
        impmod=impmod_off,
        impmodcnt=1,
        impproc=impproc_off,
        datapage=impproc_off + 20 + 64,
        restab=impproc_off + 10,
        enttab=impproc_off + 16,
    )
    obj = obj_entry()
    page = le_page_entry(1)

    # Fixup page table
    fpt = struct.pack('<II', 0, 10)

    # Fixup record: OFFSET32 source, IMPORTNAME target
    # source=0x07, target=0x02 (IMPORTNAME) | F_TARGET_OFF32 (0x10)
    # source offset=0, ordinal=1 (module 1), nameoff=0xFFFFFFFF
    fixup = bytes([0x07, 0x12])  # OFFSET32, IMPORTNAME|OFF32
    fixup += struct.pack('<H', 0)  # source offset
    fixup += bytes([0x01])  # ordinal (module 1)
    fixup += struct.pack('<I', 0xFFFFFFFF)  # nameoff = huge
    fixup += b'\x00'

    # Import module name table: 1 entry
    impmod = b'\x06mylib\x00'  # length-prefixed "mylib"
    # Actually radare2 format: length byte then chars
    impmod = bytes([5]) + b'mylib'

    # Import procedure name table
    impproc = bytes([4]) + b'func'

    restab = b'\x04Test\x00\x00'
    enttab = b'\x00'
    data = b'\x90' * 0x1000

    binary = h + obj + page + fpt + fixup + b'\x00' * 10 + impmod + impproc + restab + enttab + b'\x00' * 47 + data
    save('crafted_8_impproc_oob.le', binary)

    # Variant: IMPORTORD with large ordinal
    fixup2 = bytes([0x07, 0x11])  # OFFSET32, IMPORTORD|OFF32
    fixup2 += struct.pack('<H', 0)
    fixup2 += bytes([0x01])
    fixup2 += struct.pack('<I', 0xFFFFFFFF)  # ordinal = huge
    fixup2 += b'\x00'
    binary2 = h + obj + page + fpt + fixup2 + b'\x00' * 10 + impmod + impproc + restab + enttab + b'\x00' * 47 + data
    save('crafted_8b_importord_huge.le', binary2)


def gen_9_edge_cases():
    """Additional edge cases: zero objcnt, zero mpages, huge objcnt with zero pages."""
    # Zero objects
    h = le_header(objcnt=0, mpages=0, objtab=176, objmap=176)
    save('crafted_9a_zero_objects.le', h + b'\x00' * 64)

    # objcnt = 1 but page_tbl_idx = 0 (should trigger underflow check in rizin)
    obj_off = 176
    page_off = obj_off + 24
    h2 = le_header(objtab=obj_off, objcnt=1, objmap=page_off, mpages=1,
                   restab=page_off+4, enttab=page_off+10,
                   datapage=page_off+4+64, pagesize=0x1000, pageshift=0x1000)
    obj2 = obj_entry(page_idx=0, page_entries=1)  # page_tbl_idx = 0!
    page2 = le_page_entry(1)
    save('crafted_9b_page_idx_zero.le', h2 + obj2 + page2 + b'\x04Test\x00\x00' + b'\x00' + b'\x00' * 57 + b'\x90' * 256)

    # startobj beyond objcnt
    h3 = le_header(objtab=obj_off, objcnt=1, objmap=page_off, mpages=1,
                   startobj=0xFFFFFFFF,
                   restab=page_off+4, enttab=page_off+10,
                   datapage=page_off+4+64, pagesize=0x1000, pageshift=0x1000)
    obj3 = obj_entry()
    page3 = le_page_entry(1)
    save('crafted_9c_startobj_oob.le', h3 + obj3 + page3 + b'\x04Test\x00\x00' + b'\x00' + b'\x00' * 57 + b'\x90' * 256)

    # Multiple objects with overlapping page ranges
    obj_off4 = 176
    page_off4 = obj_off4 + 48  # 2 objects
    h4 = le_header(objtab=obj_off4, objcnt=2, objmap=page_off4, mpages=2,
                   restab=page_off4+8, enttab=page_off4+14,
                   datapage=page_off4+8+64, pagesize=0x1000, pageshift=0x1000)
    # Both objects claim page_tbl_idx=1
    obj4a = obj_entry(page_idx=1, page_entries=2, reloc_base=0x10000)
    obj4b = obj_entry(page_idx=1, page_entries=2, reloc_base=0x20000)
    pages4 = le_page_entry(1) + le_page_entry(2)
    save('crafted_9d_overlapping_pages.le', h4 + obj4a + obj4b + pages4 + b'\x04Test\x00\x00' + b'\x00' + b'\x00' * 57 + b'\x90' * 512)


def gen_10_fixup_source_list():
    """Fixup records with source lists and mixed target types."""
    obj_off = 176
    page_off = obj_off + 24
    fpt_off = page_off + 4
    frec_off = fpt_off + 8
    impmod_off = frec_off + 128
    impproc_off = impmod_off + 10

    h = le_header(
        objtab=obj_off,
        objcnt=1,
        objmap=page_off,
        mpages=1,
        pagesize=0x1000,
        pageshift=0x1000,
        fpagetab=fpt_off,
        frectab=frec_off,
        fixupsize=256,
        impmod=impmod_off,
        impmodcnt=1,
        impproc=impproc_off,
        datapage=impproc_off + 20 + 64,
        restab=impproc_off + 10,
        enttab=impproc_off + 16,
    )
    obj = obj_entry()
    page = le_page_entry(1)
    fpt = struct.pack('<II', 0, 100)  # records span 100 bytes

    records = bytearray()

    # Record 1: source list with 255 entries, INTERNAL target
    # source = F_SOURCE_LIST(0x20) | OFFSET32(0x07) = 0x27
    # target = INTERNAL(0x00)
    records += bytes([0x27, 0x00])  # source list + OFFSET32, INTERNAL
    records += bytes([255])  # source list count
    records += bytes([0x01])  # ordinal = object 1
    records += struct.pack('<H', 0)  # target offset
    records += struct.pack('<H', 0) * 255  # 255 source offsets

    # Record 2: source list, IMPORTORD target, F_TARGET_ADDITIVE
    records += bytes([0x27, 0x05])  # source list + OFFSET32, IMPORTORD|ADDITIVE
    records += bytes([3])  # 3 sources
    records += bytes([0x01])  # ordinal = module 1
    records += struct.pack('<H', 42)  # import ordinal
    records += struct.pack('<H', 0x1234)  # additive
    records += struct.pack('<H', 0) * 3

    impmod = bytes([5]) + b'mylib'
    impproc = bytes([4]) + b'func'
    restab = b'\x04Test\x00\x00'
    enttab = b'\x00'
    data = b'\x90' * 0x1000

    binary = h + obj + page + fpt + bytes(records) + b'\x00' * (128 - len(records)) + impmod + impproc + restab + enttab + b'\x00' * 47 + data
    save('crafted_10_source_list.le', binary)


if __name__ == '__main__':
    print('Generating crafted LE/LX binaries...')
    gen_1_mz_le_overflow()
    gen_2_fixup_chain_cycle()
    gen_3_entry_param_typing()
    gen_4_resource_oob()
    gen_5_nrestab_overflow()
    gen_6_lx_format()
    gen_7_iterated_page()
    gen_8_impproc_oob()
    gen_9_edge_cases()
    gen_10_fixup_source_list()
    print('Done.')
