#!/usr/bin/env python3
"""Generate LE/LX binaries that pass internal validation and reach deep code paths."""
import struct
import os

OUTDIR = os.path.dirname(os.path.abspath(__file__))

def save(name, data):
    path = os.path.join(OUTDIR, name)
    with open(path, 'wb') as f:
        f.write(bytes(data))
    print(f'  wrote {path} ({len(data)} bytes)')

class LEBuilder:
    """Build a valid LE binary with correct internal offsets."""
    def __init__(self, is_le=True):
        self.is_le = is_le
        self.sections = bytearray()
        self.cur_offset = 176  # after LE header

    def _le_header(self, **kw):
        h = bytearray(176)
        h[0:2] = b'LX' if not self.is_le else b'LE'
        struct.pack_into('<H', h, 8, kw.get('cpu', 2))
        struct.pack_into('<H', h, 10, kw.get('os', 1))
        struct.pack_into('<I', h, 12, kw.get('ver', 1))
        struct.pack_into('<I', h, 16, kw.get('mflags', 0))
        struct.pack_into('<I', h, 20, kw.get('mpages', 0))
        struct.pack_into('<I', h, 24, kw.get('startobj', 1))
        struct.pack_into('<I', h, 28, kw.get('eip', 0))
        struct.pack_into('<I', h, 32, kw.get('stackobj', 1))
        struct.pack_into('<I', h, 36, kw.get('esp', 0x1000))
        struct.pack_into('<I', h, 40, kw.get('pagesize', 0x1000))
        struct.pack_into('<I', h, 44, kw.get('pageshift', 0x1000 if self.is_le else 0))
        struct.pack_into('<I', h, 48, kw.get('fixupsize', 0))
        struct.pack_into('<I', h, 64, kw.get('objtab', 0))
        struct.pack_into('<I', h, 68, kw.get('objcnt', 0))
        struct.pack_into('<I', h, 72, kw.get('objmap', 0))
        struct.pack_into('<I', h, 76, kw.get('itermap', 0))
        struct.pack_into('<I', h, 80, kw.get('rsrctab', 0))
        struct.pack_into('<I', h, 84, kw.get('rsrccnt', 0))
        struct.pack_into('<I', h, 88, kw.get('restab', 0))
        struct.pack_into('<I', h, 92, kw.get('enttab', 0))
        struct.pack_into('<I', h, 104, kw.get('fpagetab', 0))
        struct.pack_into('<I', h, 108, kw.get('frectab', 0))
        struct.pack_into('<I', h, 112, kw.get('impmod', 0))
        struct.pack_into('<I', h, 116, kw.get('impmodcnt', 0))
        struct.pack_into('<I', h, 120, kw.get('impproc', 0))
        struct.pack_into('<I', h, 128, kw.get('datapage', 0))
        struct.pack_into('<I', h, 136, kw.get('nrestab', 0))
        struct.pack_into('<I', h, 140, kw.get('cbnrestab', 0))
        struct.pack_into('<I', h, 172, kw.get('stacksize', 0x1000))
        return h

    def obj_entry(self, vsize=0x1000, reloc_base=0x10000, flags=0x07, page_idx=1, page_entries=1):
        o = bytearray(24)
        struct.pack_into('<I', o, 0, vsize)
        struct.pack_into('<I', o, 4, reloc_base)
        struct.pack_into('<I', o, 8, flags)
        struct.pack_into('<I', o, 12, page_idx)
        struct.pack_into('<I', o, 16, page_entries)
        return o

    def le_page_entry(self, page_num, flags=0):
        """LE: 4 bytes big-endian, upper 24 bits = page num, lower 8 = flags."""
        return struct.pack('>I', (page_num << 8) | flags)

    def lx_page_entry(self, offset, size, flags=0):
        """LX: 4-byte offset + 2-byte size + 2-byte flags."""
        return struct.pack('<IHH', offset, size, flags)


def gen_valid_le_basic():
    """Minimal valid LE binary that passes all object_page checks."""
    pagesize = 0x1000
    # Layout (all offsets relative to file start, headerOff=0):
    objtab_off = 176          # object table
    objmap_off = 200          # page map (1 LE page entry = 4 bytes)
    restab_off = 204          # resident name table
    enttab_off = 212          # entry table (empty)
    datapage_off = 256        # data page (file-relative)

    obj = bytearray(24)
    struct.pack_into('<I', obj, 0, pagesize)      # vsize
    struct.pack_into('<I', obj, 4, 0x10000)        # reloc_base
    struct.pack_into('<I', obj, 8, 0x07)           # flags: RWX
    struct.pack_into('<I', obj, 12, 1)             # page_tbl_idx (1-based)
    struct.pack_into('<I', obj, 16, 1)             # page_tbl_entries

    # LE page entry: page_num=1, flags=P_LEGAL(0)
    page = struct.pack('>I', (1 << 8) | 0)

    restab = b'\x07TestMod\x00\x00'  # len-prefixed name + ordinal
    enttab = b'\x00'  # empty entry table

    data_page = b'\xCC' * pagesize

    h = bytearray(176)
    h[0:2] = b'LE'
    struct.pack_into('<H', h, 8, 2)        # cpu
    struct.pack_into('<H', h, 10, 1)       # os
    struct.pack_into('<I', h, 12, 1)       # ver
    struct.pack_into('<I', h, 20, 1)       # mpages
    struct.pack_into('<I', h, 24, 1)       # startobj
    struct.pack_into('<I', h, 40, pagesize) # pagesize
    struct.pack_into('<I', h, 44, pagesize) # pageshift (last page size for LE)
    struct.pack_into('<I', h, 64, objtab_off)  # objtab
    struct.pack_into('<I', h, 68, 1)           # objcnt
    struct.pack_into('<I', h, 72, objmap_off)  # objmap
    struct.pack_into('<I', h, 88, restab_off)  # restab
    struct.pack_into('<I', h, 92, enttab_off)  # enttab
    struct.pack_into('<I', h, 128, datapage_off)  # datapage

    binary = h + obj + page + restab + b'\x00' * (enttab_off - restab_off - len(restab)) + enttab
    # Pad to datapage offset
    binary += b'\x00' * (datapage_off - len(binary))
    binary += data_page

    save('valid_basic.le', binary)
    return binary


def gen_valid_le_with_fixups():
    """Valid LE with fixup records to exercise relocation code."""
    pagesize = 0x1000

    objtab_off = 176
    objmap_off = objtab_off + 24  # 1 object
    fpagetab_off = objmap_off + 4  # fixup page table
    frectab_off = fpagetab_off + 8  # 2 entries for 1 page
    impmod_off = frectab_off + 64   # import module names
    impproc_off = impmod_off + 16   # import procedure names
    restab_off = impproc_off + 16
    enttab_off = restab_off + 12
    datapage_off = ((enttab_off + 4 + 255) // 256) * 256  # align

    fixupsize = impproc_off + 16 - fpagetab_off  # covers fpagetab through impproc

    obj = bytearray(24)
    struct.pack_into('<I', obj, 0, pagesize)
    struct.pack_into('<I', obj, 4, 0x10000)
    struct.pack_into('<I', obj, 8, 0x07)
    struct.pack_into('<I', obj, 12, 1)
    struct.pack_into('<I', obj, 16, 1)

    page = struct.pack('>I', (1 << 8) | 0)

    # Fixup page table: 2 ut32 entries
    # Entry 0 = offset of first record (from frectab)
    # Entry 1 = offset past last record
    rec_data = bytearray()

    # Record 1: INTERNAL OFFSET32 fixup
    # source = OFFSET32 (0x07), target = INTERNAL (0x00)
    rec_data += bytes([0x07, 0x00])  # source, target flags
    rec_data += struct.pack('<H', 0x10)  # source offset in page
    rec_data += bytes([0x01])  # ordinal = object 1 (ut8)
    rec_data += struct.pack('<H', 0x100)  # target offset (ut16)

    # Record 2: IMPORTORD OFFSET32 fixup
    # source = OFFSET32 (0x07), target = IMPORTORD (0x01) | F_TARGET_OFF32 (0x10)
    rec_data += bytes([0x07, 0x11])
    rec_data += struct.pack('<H', 0x20)
    rec_data += bytes([0x01])  # module ordinal (ut8)
    rec_data += struct.pack('<H', 42)  # import ordinal
    rec_data += struct.pack('<I', 0)  # target offset (ut32 because F_TARGET_OFF32)

    # Record 3: IMPORTNAME OFFSET32 fixup
    # source = OFFSET32 (0x07), target = IMPORTNAME (0x02)
    rec_data += bytes([0x07, 0x02])
    rec_data += struct.pack('<H', 0x30)
    rec_data += bytes([0x01])  # module ordinal
    rec_data += struct.pack('<H', 0)  # name offset into impproc table

    # Record 4: INTERNAL OFFSET16 fixup with chain flag
    # source = OFFSET16 (0x05), target = INTERNAL (0x00) | F_TARGET_CHAIN (0x08)
    rec_data += bytes([0x05, 0x08])
    rec_data += struct.pack('<H', 0x40)
    rec_data += bytes([0x01])
    rec_data += struct.pack('<H', 0x200)

    # Record 5: source list with INTERNAL target
    # source = F_SOURCE_LIST (0x20) | OFFSET32 (0x07) = 0x27, target = INTERNAL
    rec_data += bytes([0x27, 0x00])
    rec_data += bytes([3])  # source count
    rec_data += bytes([0x01])  # ordinal
    rec_data += struct.pack('<H', 0x300)  # target offset
    rec_data += struct.pack('<HHH', 0x50, 0x60, 0x70)  # 3 source offsets

    fpt = struct.pack('<II', 0, len(rec_data))

    # Import module name table
    impmod = bytes([6]) + b'mylib1' + bytes([6]) + b'mylib2'

    # Import procedure name table
    impproc = bytes([8]) + b'myfunc01'

    restab = b'\x07TestMod\x00\x00'
    enttab = b'\x00'

    # Build data page with chain entry at offset 0x40
    data_page = bytearray(pagesize)
    # Chain entry at 0x40: next_source(12 bits) | target_offset(20 bits)
    # 0xFFF terminates the chain, target = 0x200
    struct.pack_into('<I', data_page, 0x40, (0xFFF << 20) | 0x200)

    h = bytearray(176)
    h[0:2] = b'LE'
    struct.pack_into('<H', h, 8, 2)
    struct.pack_into('<H', h, 10, 1)
    struct.pack_into('<I', h, 12, 1)
    struct.pack_into('<I', h, 16, 0x30)  # mflags: M_EXTERNAL_FIXUP | M_INTERNAL_FIXUP
    struct.pack_into('<I', h, 20, 1)
    struct.pack_into('<I', h, 24, 1)
    struct.pack_into('<I', h, 40, pagesize)
    struct.pack_into('<I', h, 44, pagesize)
    struct.pack_into('<I', h, 48, fixupsize)
    struct.pack_into('<I', h, 64, objtab_off)
    struct.pack_into('<I', h, 68, 1)
    struct.pack_into('<I', h, 72, objmap_off)
    struct.pack_into('<I', h, 88, restab_off)
    struct.pack_into('<I', h, 92, enttab_off)
    struct.pack_into('<I', h, 104, fpagetab_off)
    struct.pack_into('<I', h, 108, frectab_off)
    struct.pack_into('<I', h, 112, impmod_off)
    struct.pack_into('<I', h, 116, 2)  # impmodcnt
    struct.pack_into('<I', h, 120, impproc_off)
    struct.pack_into('<I', h, 128, datapage_off)

    binary = bytearray(h)
    binary += obj
    binary += page
    binary += fpt
    binary += rec_data
    # Pad to impmod_off
    binary += b'\x00' * (impmod_off - len(binary))
    binary += impmod
    # Pad to impproc_off
    binary += b'\x00' * (impproc_off - len(binary))
    binary += impproc
    # Pad to restab_off
    binary += b'\x00' * (restab_off - len(binary))
    binary += restab
    # Pad to enttab_off
    binary += b'\x00' * (enttab_off - len(binary))
    binary += enttab
    # Pad to datapage_off
    binary += b'\x00' * (datapage_off - len(binary))
    binary += data_page

    save('valid_fixups.le', binary)
    return binary


def gen_valid_le_entries():
    """Valid LE with entry table bundles."""
    pagesize = 0x1000

    objtab_off = 176
    objmap_off = objtab_off + 24
    enttab_off = objmap_off + 4
    restab_off = enttab_off + 100
    datapage_off = ((restab_off + 16 + 255) // 256) * 256

    obj = bytearray(24)
    struct.pack_into('<I', obj, 0, pagesize)
    struct.pack_into('<I', obj, 4, 0x10000)
    struct.pack_into('<I', obj, 8, 0x07)
    struct.pack_into('<I', obj, 12, 1)
    struct.pack_into('<I', obj, 16, 1)

    page = struct.pack('>I', (1 << 8) | 0)

    # Entry table:
    entries = bytearray()

    # Bundle 1: 3 ENTRY32 entries in object 1
    entries += bytes([3, 0x03])  # count=3, type=ENTRY32
    entries += struct.pack('<H', 1)  # objnum=1
    for i in range(3):
        entries += bytes([0x01])  # flags: exported
        entries += struct.pack('<I', i * 0x100)  # offset

    # Bundle 2: 2 ENTRY16 entries in object 1
    entries += bytes([2, 0x01])  # count=2, type=ENTRY16
    entries += struct.pack('<H', 1)
    for i in range(2):
        entries += bytes([0x01])
        entries += struct.pack('<H', i * 0x50)

    # Bundle 3: ENTRY32 with PARAM_TYPING
    entries += bytes([1, 0x83])  # count=1, type=ENTRY32|PARAM_TYPING(0x80)
    entries += struct.pack('<H', 1)
    entries += bytes([0x19])  # flags: exported + 3 params ((3<<3)|1)
    entries += struct.pack('<I', 0x400)
    entries += struct.pack('<HHH', 0x0001, 0x0002, 0x0003)  # 3 param types

    # Bundle 4: FORWARDER entry
    entries += bytes([1, 0x04])  # count=1, type=FORWARDER
    entries += struct.pack('<H', 0)  # objnum unused for forwarder
    entries += bytes([0x01])  # flags: import by ordinal
    entries += struct.pack('<H', 1)  # import module ordinal
    entries += struct.pack('<I', 42)  # import ordinal

    # Terminator
    entries += b'\x00'

    restab = b'\x07TestMod\x00\x00'

    h = bytearray(176)
    h[0:2] = b'LE'
    struct.pack_into('<H', h, 8, 2)
    struct.pack_into('<H', h, 10, 1)
    struct.pack_into('<I', h, 12, 1)
    struct.pack_into('<I', h, 20, 1)
    struct.pack_into('<I', h, 24, 1)
    struct.pack_into('<I', h, 40, pagesize)
    struct.pack_into('<I', h, 44, pagesize)
    struct.pack_into('<I', h, 64, objtab_off)
    struct.pack_into('<I', h, 68, 1)
    struct.pack_into('<I', h, 72, objmap_off)
    struct.pack_into('<I', h, 88, restab_off)
    struct.pack_into('<I', h, 92, enttab_off)
    struct.pack_into('<I', h, 128, datapage_off)

    binary = bytearray(h) + obj + page + entries
    binary += b'\x00' * (restab_off - len(binary))
    binary += restab
    binary += b'\x00' * (datapage_off - len(binary))
    binary += b'\xCC' * pagesize

    save('valid_entries.le', binary)
    return binary


def gen_valid_le_resources():
    """Valid LE with resource table."""
    pagesize = 0x1000

    objtab_off = 176
    objmap_off = objtab_off + 24
    rsrctab_off = objmap_off + 4
    # LE_resource_entry: packed type(2)+name(2)+size(4)+object(2)+offset(4) = 14 bytes
    num_rsrc = 3
    restab_off = rsrctab_off + num_rsrc * 14
    enttab_off = restab_off + 12
    datapage_off = ((enttab_off + 4 + 255) // 256) * 256

    obj = bytearray(24)
    struct.pack_into('<I', obj, 0, pagesize)
    struct.pack_into('<I', obj, 4, 0x10000)
    struct.pack_into('<I', obj, 8, 0x0F)  # R|W|X|RESOURCE
    struct.pack_into('<I', obj, 12, 1)
    struct.pack_into('<I', obj, 16, 1)

    page = struct.pack('>I', (1 << 8) | 0)

    # Resource entries
    rsrc = bytearray()
    # Valid resource in object 1
    rsrc += struct.pack('<HHI', 1, 1, 0x100)  # type=POINTER, name=1, size=256
    rsrc += struct.pack('<HI', 1, 0)            # object=1, offset=0
    # Another valid resource
    rsrc += struct.pack('<HHI', 9, 2, 0x50)    # type=RCDATA, name=2, size=80
    rsrc += struct.pack('<HI', 1, 0x200)         # object=1, offset=0x200
    # Resource with object=0 (invalid, 1-based)
    rsrc += struct.pack('<HHI', 2, 3, 0x10)
    rsrc += struct.pack('<HI', 0, 0)

    restab = b'\x07TestMod\x00\x00'
    enttab = b'\x00'

    h = bytearray(176)
    h[0:2] = b'LE'
    struct.pack_into('<H', h, 8, 2)
    struct.pack_into('<H', h, 10, 1)
    struct.pack_into('<I', h, 12, 1)
    struct.pack_into('<I', h, 20, 1)
    struct.pack_into('<I', h, 24, 1)
    struct.pack_into('<I', h, 40, pagesize)
    struct.pack_into('<I', h, 44, pagesize)
    struct.pack_into('<I', h, 64, objtab_off)
    struct.pack_into('<I', h, 68, 1)
    struct.pack_into('<I', h, 72, objmap_off)
    struct.pack_into('<I', h, 80, rsrctab_off)
    struct.pack_into('<I', h, 84, num_rsrc)
    struct.pack_into('<I', h, 88, restab_off)
    struct.pack_into('<I', h, 92, enttab_off)
    struct.pack_into('<I', h, 128, datapage_off)

    binary = bytearray(h) + obj + page + bytes(rsrc) + restab
    binary += b'\x00' * (enttab_off - len(binary))
    binary += enttab
    binary += b'\x00' * (datapage_off - len(binary))
    binary += b'\xCC' * pagesize

    save('valid_resources.le', binary)
    return binary


def gen_valid_lx_basic():
    """Valid LX binary with correct 8-byte page table entries."""
    pagesize = 0x1000

    objtab_off = 176
    objmap_off = objtab_off + 24
    restab_off = objmap_off + 8  # LX page entry = 8 bytes
    enttab_off = restab_off + 12
    datapage_off = ((enttab_off + 4 + 255) // 256) * 256

    obj = bytearray(24)
    struct.pack_into('<I', obj, 0, pagesize)
    struct.pack_into('<I', obj, 4, 0x10000)
    struct.pack_into('<I', obj, 8, 0x07)
    struct.pack_into('<I', obj, 12, 1)
    struct.pack_into('<I', obj, 16, 1)

    # LX page entry: offset(4) + size(2) + flags(2)
    # offset * (1 << pageshift) = byte offset from datapage
    # With pageshift=0, offset is direct byte offset
    page = struct.pack('<IHH', 0, pagesize, 0)  # PAGE_LEGAL

    restab = b'\x07TestMod\x00\x00'
    enttab = b'\x00'

    h = bytearray(176)
    h[0:2] = b'LX'
    struct.pack_into('<H', h, 8, 2)
    struct.pack_into('<H', h, 10, 1)
    struct.pack_into('<I', h, 12, 1)
    struct.pack_into('<I', h, 20, 1)
    struct.pack_into('<I', h, 24, 1)
    struct.pack_into('<I', h, 40, pagesize)
    struct.pack_into('<I', h, 44, 0)  # pageshift=0 for LX
    struct.pack_into('<I', h, 64, objtab_off)
    struct.pack_into('<I', h, 68, 1)
    struct.pack_into('<I', h, 72, objmap_off)
    struct.pack_into('<I', h, 88, restab_off)
    struct.pack_into('<I', h, 92, enttab_off)
    struct.pack_into('<I', h, 128, datapage_off)

    binary = bytearray(h) + obj + page + restab
    binary += b'\x00' * (enttab_off - len(binary))
    binary += enttab
    binary += b'\x00' * (datapage_off - len(binary))
    binary += b'\xCC' * pagesize

    save('valid_lx_basic.le', binary)
    return binary


def gen_valid_le_multi_obj():
    """Valid LE with multiple objects and pages."""
    pagesize = 0x1000

    objtab_off = 176
    objmap_off = objtab_off + 48  # 2 objects × 24 bytes
    # 3 total pages
    restab_off = objmap_off + 12  # 3 × 4 bytes
    enttab_off = restab_off + 12
    datapage_off = ((enttab_off + 4 + 255) // 256) * 256

    obj1 = bytearray(24)
    struct.pack_into('<I', obj1, 0, 2 * pagesize)  # 2 pages
    struct.pack_into('<I', obj1, 4, 0x10000)
    struct.pack_into('<I', obj1, 8, 0x07)
    struct.pack_into('<I', obj1, 12, 1)  # starts at page 1
    struct.pack_into('<I', obj1, 16, 2)  # 2 pages

    obj2 = bytearray(24)
    struct.pack_into('<I', obj2, 0, pagesize)
    struct.pack_into('<I', obj2, 4, 0x20000)
    struct.pack_into('<I', obj2, 8, 0x01)  # R only
    struct.pack_into('<I', obj2, 12, 3)  # starts at page 3
    struct.pack_into('<I', obj2, 16, 1)

    pages = b''
    pages += struct.pack('>I', (1 << 8) | 0)  # page 1: legal
    pages += struct.pack('>I', (2 << 8) | 0)  # page 2: legal
    pages += struct.pack('>I', (3 << 8) | 0)  # page 3: legal

    restab = b'\x07TestMod\x00\x00'
    enttab = b'\x00'

    h = bytearray(176)
    h[0:2] = b'LE'
    struct.pack_into('<H', h, 8, 2)
    struct.pack_into('<H', h, 10, 1)
    struct.pack_into('<I', h, 12, 1)
    struct.pack_into('<I', h, 20, 3)  # 3 pages
    struct.pack_into('<I', h, 24, 1)
    struct.pack_into('<I', h, 40, pagesize)
    struct.pack_into('<I', h, 44, pagesize)
    struct.pack_into('<I', h, 64, objtab_off)
    struct.pack_into('<I', h, 68, 2)  # 2 objects
    struct.pack_into('<I', h, 72, objmap_off)
    struct.pack_into('<I', h, 88, restab_off)
    struct.pack_into('<I', h, 92, enttab_off)
    struct.pack_into('<I', h, 128, datapage_off)

    binary = bytearray(h) + obj1 + obj2 + pages + restab
    binary += b'\x00' * (enttab_off - len(binary))
    binary += enttab
    binary += b'\x00' * (datapage_off - len(binary))
    binary += b'\xCC' * pagesize * 3  # 3 data pages

    save('valid_multi_obj.le', binary)
    return binary


def gen_valid_mz_le():
    """MZ-LE binary with MZ stub header."""
    pagesize = 0x1000
    mz_stub = bytearray(0x80)
    mz_stub[0:2] = b'MZ'
    header_off = 0x80
    struct.pack_into('<I', mz_stub, 0x3c, header_off)

    objtab_off = 176
    objmap_off = objtab_off + 24
    restab_off = objmap_off + 4
    enttab_off = restab_off + 12
    datapage_off = header_off + ((enttab_off + 4 + 255) // 256) * 256

    obj = bytearray(24)
    struct.pack_into('<I', obj, 0, pagesize)
    struct.pack_into('<I', obj, 4, 0x10000)
    struct.pack_into('<I', obj, 8, 0x07)
    struct.pack_into('<I', obj, 12, 1)
    struct.pack_into('<I', obj, 16, 1)

    page = struct.pack('>I', (1 << 8) | 0)
    restab = b'\x07TestMod\x00\x00'
    enttab = b'\x00'

    h = bytearray(176)
    h[0:2] = b'LE'
    struct.pack_into('<H', h, 8, 2)
    struct.pack_into('<H', h, 10, 1)
    struct.pack_into('<I', h, 12, 1)
    struct.pack_into('<I', h, 20, 1)
    struct.pack_into('<I', h, 24, 1)
    struct.pack_into('<I', h, 40, pagesize)
    struct.pack_into('<I', h, 44, pagesize)
    struct.pack_into('<I', h, 64, objtab_off)
    struct.pack_into('<I', h, 68, 1)
    struct.pack_into('<I', h, 72, objmap_off)
    struct.pack_into('<I', h, 88, restab_off)
    struct.pack_into('<I', h, 92, enttab_off)
    struct.pack_into('<I', h, 128, datapage_off)  # file-relative

    le_data = bytearray(h) + obj + page + restab
    le_data += b'\x00' * (enttab_off - len(le_data))
    le_data += enttab

    binary = bytearray(mz_stub) + le_data
    binary += b'\x00' * (datapage_off - len(binary))
    binary += b'\xCC' * pagesize

    save('valid_mz_le.le', binary)
    return binary


def mutate_binary(data, name_prefix, num_variants=20):
    """Create mutant variants by flipping bytes in the LE header fields."""
    import random
    random.seed(42)  # reproducible

    for i in range(num_variants):
        mutant = bytearray(data)
        # Pick 1-4 random positions in the header area to mutate
        num_mutations = random.randint(1, 4)
        for _ in range(num_mutations):
            pos = random.randint(0, min(len(mutant) - 1, 300))
            mutant[pos] = random.randint(0, 255)
        save(f'{name_prefix}_mut{i:02d}.le', mutant)


if __name__ == '__main__':
    print('Generating valid LE/LX binaries...')
    basic = gen_valid_le_basic()
    fixups = gen_valid_le_with_fixups()
    entries = gen_valid_le_entries()
    resources = gen_valid_le_resources()
    lx = gen_valid_lx_basic()
    multi = gen_valid_le_multi_obj()
    mz = gen_valid_mz_le()

    print('\nGenerating mutations of valid binaries...')
    mutate_binary(basic, 'mut_basic', 15)
    mutate_binary(fixups, 'mut_fixup', 15)
    mutate_binary(entries, 'mut_entry', 15)
    mutate_binary(lx, 'mut_lx', 15)

    print('\nDone.')
