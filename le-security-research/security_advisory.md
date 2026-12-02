# Security Advisory: Vulnerabilities in Rizin LE/LX Binary Format Loader

## Overview

| Property | Value |
|---|---|
| **Affected Software** | Rizin (rizinorg/rizin) |
| **Affected Component** | `librz/bin/format/le/le.c` - LE/LX (Linear Executable) format loader |
| **Not Affected** | radare2 (radareorg/radare2) - independently verified clean |
| **Discovery Method** | Targeted manual code review + ASAN/UBSAN-instrumented testing with crafted binaries |
| **Testing Commit** | rizin `dev` branch, HEAD at time of analysis |
| **Disclosure** | Private, via GitHub Security Advisory (coordinated disclosure) |

---

## Finding 1: Heap-Buffer-Overflow Write in LX Compressed Page Decompression

| Property | Value |
|---|---|
| **Severity** | HIGH |
| **CWE** | CWE-787 (Out-of-bounds Write) |
| **CVSS 3.1** | 7.8 (AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H) |
| **Function** | `le_unpack_compressed()` |
| **File** | `librz/bin/format/le/le.c` |
| **Lines** | 916-920 (DUP macro), triggered at lines 952, 960, 973 |

### Description

The `le_unpack_compressed()` function decompresses LX PAGE_COMPRESSED pages using a custom LZ-style algorithm. The decompressor uses two inline macros:

- `COPY(N)` - copies N bytes from source to output. **Properly validates:** `CHECK((N) <= out_size)`
- `DUP(backstep, N)` - duplicates N bytes from already-written output. **Missing validation:** does NOT check `N <= out_size`

The DUP macro only validates that `backstep` is within already-written data (`out_size_total - out_size >= backstep`), but does not verify that the number of bytes to write (`N`) fits in the remaining output buffer. When `N > out_size`, the for loop decrements the unsigned `out_size` below zero (wrapping to `0xFFFFFFFF`), causing writes past the heap-allocated buffer boundary.

### Vulnerable Code

```c
// line 916-920
#define DUP(backstep, N) \
    CHECK(out_size_total - out_size >= backstep); \  // validates backstep only
    for (ut32 i = (N); i; i--, out++, out_size--) { \
        *out = *(out - backstep); \                   // writes past buffer when N > out_size
    }
```

Three record types invoke DUP without prior output bounds checks:

- **Type 1** (line 952): `DUP(bof, b2)` where b2 = 3-10
- **Type 2** (line 960): `DUP(bof, b1)` where b1 = 3-6
- **Type 3** (line 973): `DUP(bof, b2)` where b2 = 0-63

### Proof of Concept

Two minimal PoC binaries are provided:

1. **`poc_compressed_heap_overflow_type2.le`** (228 bytes) - Triggers via type 2 record
   - Fills 62 of 64 output bytes with type 0 memset, then type 2 DUP writes 6 bytes into 2 remaining bytes
   - Overflow: 4 bytes past 64-byte heap buffer

2. **`poc_compressed_heap_overflow_type3.le`** (230 bytes) - Triggers via type 3 record
   - Fills 63 of 64 output bytes, then type 3 DUP writes 32 bytes into 1 remaining byte
   - Overflow: up to 31 bytes past 64-byte heap buffer

### ASAN Output (type 2 PoC)

```
==6206==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x506000025140
WRITE of size 1 at 0x506000025140 thread T0
    #0 le_unpack_compressed ../librz/bin/format/le/le.c:960
    #1 le_create_maps ../librz/bin/format/le/le.c:1127
    #2 rz_bin_le_load_buffer ../librz/bin/format/le/le.c:1563

0x506000025140 is located 0 bytes after 64-byte region [0x506000025100,0x506000025140)
SUMMARY: AddressSanitizer: heap-buffer-overflow le.c:960 in le_unpack_compressed
```

### Impact

An attacker who can cause rizin or rz-bin to open a crafted LX binary can corrupt heap memory adjacent to the decompression buffer. The attacker controls:
- The overflow size (up to 63 bytes for type 3)
- The written values (via the backstep reference into attacker-controlled decompressed data)

This can overwrite adjacent heap metadata or objects, potentially leading to arbitrary code execution.

### Recommended Fix

Add output bounds check to the DUP macro:

```c
#define DUP(backstep, N) \
    CHECK(out_size_total - out_size >= (backstep)); \
    CHECK((N) <= out_size); \  /* ADD THIS LINE */ \
    for (ut32 i = (N); i; i--, out++, out_size--) { \
        *out = *(out - (backstep)); \
    }
```

### radare2 Status

Not affected. radare2 does not implement compressed page decompression (`le.c:555`: "TODO: Compressed page"; line 612 logs warning and skips).

---

## Finding 2: Undefined Behavior via Unchecked Shift Exponent in LX Page Loading

| Property | Value |
|---|---|
| **Severity** | MEDIUM |
| **CWE** | CWE-190 (Integer Overflow or Wraparound) |
| **CVSS 3.1** | 5.5 (AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H) |
| **Function** | `le_load_pages()` |
| **File** | `librz/bin/format/le/le.c` |
| **Line** | 782 |

### Description

When loading LX format page table entries, the page offset is left-shifted by `h->pageshift` without validating that `pageshift < 32`:

```c
// line 782
ut32 off = page_offset << h->pageshift;
```

When `h->pageshift >= 32`, this is undefined behavior per the C standard (shifting a 32-bit value by >= 32 bits). In practice, different compilers and optimization levels produce unpredictable results: the shift may produce zero, the original value, or any other value. This can lead to incorrect page address computation and subsequent out-of-bounds reads.

### Proof of Concept

A crafted LX binary with `pageshift` set to a large value (e.g., `0x6F000000`) triggers UBSAN:

```
librz/bin/format/le/le.c:782:27: runtime error: shift exponent 1862270976
is too large for 32-bit type 'unsigned int'
```

### radare2 Status

Not affected. radare2 validates pageshift bounds at `le.c:142-145`:
```c
if (h->pageshift > 63) {
    R_LOG_ERROR ("Invalid page shift");
    return false;
}
```
And uses 64-bit arithmetic for the shift (`(ut64)(page_num - 1) * h->pagesize`).

### Recommended Fix

Add validation before the shift:

```c
if (h->pageshift >= 32) {
    RZ_LOG_WARN("LE: invalid LX pageshift %u.\n", h->pageshift);
    goto fail_cleanup;
}
ut32 off = page_offset << h->pageshift;
```

---

## Finding 3: sizeof Mismatch in Page Table Allocation (Latent Bug)

| Property | Value |
|---|---|
| **Severity** | LOW (correctness / latent) |
| **CWE** | CWE-131 (Incorrect Calculation of Buffer Size) |
| **Function** | `le_load_pages()` |
| **File** | `librz/bin/format/le/le.c` |
| **Line** | 751 |

### Description

The page table is allocated using the wrong sizeof:

```c
// line 751
CHECK(le_pages = calloc(h->mpages, sizeof(LE_header)));
```

Should be:
```c
CHECK(le_pages = calloc(h->mpages, sizeof(LE_page)));
```

`sizeof(LE_header)` = 176 bytes vs `sizeof(LE_page)` ~= 40 bytes. This over-allocates approximately 4.4x the required memory. While wasteful, the over-allocation currently **masks Finding 4** (off-by-one write).

### Recommended Fix

Change `sizeof(LE_header)` to `sizeof(LE_page)`. **Must be fixed together with Finding 4** to avoid introducing a heap-buffer-overflow.

---

## Finding 4: Off-by-One Write in Page vsize Adjustment (Latent Bug)

| Property | Value |
|---|---|
| **Severity** | LOW (currently masked) → HIGH if Finding 3 is fixed alone |
| **CWE** | CWE-193 (Off-by-One Error) |
| **Function** | `le_load_pages()` |
| **File** | `librz/bin/format/le/le.c` |
| **Lines** | 822-826 |

### Description

After the for loop at line 810:
```c
for (ut32 i = 0; i < obj->page_tbl_entries; i++, page++) {
```

The `page` pointer points one past the last page entry of the current object. The subsequent code at lines 823-826:
```c
if (voff > obj->virtual_size) {
    ut32 extra = voff - obj->virtual_size;
    if (extra < h->pagesize) {
        page->vsize -= extra;  // writes to wrong element!
    }
```

Writes to `page[obj->page_tbl_entries]` (one past the last page of this object), which is either:
- The first page of the **next** object (corrupting it), or
- One past the last allocated page entry (heap overflow)

Currently masked by Finding 3: the 4x over-allocation from `sizeof(LE_header)` provides sufficient padding that the off-by-one write stays within the allocated buffer. **If Finding 3 is corrected without fixing this, it becomes an exploitable heap-buffer-overflow write.**

### Recommended Fix

Adjust the pointer before the vsize correction:
```c
if (voff > obj->virtual_size) {
    ut32 extra = voff - obj->virtual_size;
    if (extra < h->pagesize) {
        page[-1].vsize -= extra;  // correct: last page of this object
    }
```

Or equivalently, restructure to use `le_pages[(obj->page_tbl_idx - 1) + obj->page_tbl_entries - 1]`.

---

## Methodology

1. **Build & Instrumentation**: Both radare2 and rizin built with ASAN+UBSAN (radare2 via `sys/sanitize.sh`, rizin via GCC with `-fsanitize=address,undefined`)
2. **Seed Generation**: 280+ crafted LE/LX binaries covering edge cases in headers, page tables, fixup records, compressed pages, iterated pages
3. **Targeted Fuzzing**: Mutation fuzzing of fixup records (217 variants) and compressed page data against both tools
4. **Manual Code Review**: Line-by-line comparison of LE/LX loader code in both forks, focusing on bounds checks, integer arithmetic, loop termination, and memory allocation
5. **Differential Testing**: Each finding verified against both radare2 and rizin to attribute correctly

## Deduplication

- No existing OSS-Fuzz coverage found for rizin's LE/LX binary format loader
- rizin's fuzz infrastructure only covers assembler disassembly (`test/fuzz/scripts/fuzz_rz_asm.py`)
- No matching bug reports found in rizin GitHub issues for these specific code paths
- These findings are believed to be novel

## PoC Files

| Filename | Size | Finding | Trigger |
|---|---|---|---|
| `poc_compressed_heap_overflow_type2.le` | 228 B | #1 | Type 2 DUP overflow (4 bytes) |
| `poc_compressed_heap_overflow_type3.le` | 230 B | #1 | Type 3 DUP overflow (31 bytes) |
| `crafted_6b_lx_huge_pageshift.le` | varies | #2 | UBSAN shift exponent |
