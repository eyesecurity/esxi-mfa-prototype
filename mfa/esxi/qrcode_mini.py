"""Minimal pure-Python QR encoder — byte mode, ECC level M, versions 1..10.

Vendored because ESXi ships Python 3.11 but no `qrcode` module, and the installer
has to render a scannable code on the host itself.

Scope is deliberately narrow: an otpauth:// URI is ~90-150 bytes, which fits in
version 6-10 at ECC level M. Byte mode only, level M only. Anything that does not
fit version 10 raises rather than silently truncating.

Correctness matters more than features here — an unscannable QR is a support call,
and a subtly wrong one is worse than an obvious failure. The output is verified
against a real decoder in mfa/tests/test_qr_decodes.sh.
"""

# --- GF(256) for Reed-Solomon, primitive polynomial 0x11D ---------------------

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(n):
    """Generator polynomial for n error-correction codewords."""
    g = [1]
    for i in range(n):
        g2 = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            g2[j] ^= _mul(c, 1)
            g2[j + 1] ^= _mul(c, _EXP[i])
        g = g2
    return g


def _rs_encode(data, n):
    """n error-correction codewords for `data`."""
    gen = _rs_generator(n)
    rem = [0] * n
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        for i, g in enumerate(gen[1:]):
            rem[i] ^= _mul(g, factor)
    return rem


# --- version tables, ECC level M ---------------------------------------------
# version -> (ecc codewords per block, [(block count, data codewords per block)])
_M_BLOCKS = {
    1: (10, [(1, 16)]),
    2: (16, [(1, 28)]),
    3: (26, [(1, 44)]),
    4: (18, [(2, 32)]),
    5: (24, [(2, 43)]),
    6: (16, [(4, 27)]),
    7: (18, [(4, 31)]),
    8: (22, [(2, 38), (2, 39)]),
    9: (22, [(3, 36), (2, 37)]),
    10: (26, [(4, 43), (1, 44)]),
}

# version -> row/col centres of the alignment patterns
_ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}

# 18-bit BCH version information, required for version >= 7
_VERSION_INFO = {7: 0x07C94, 8: 0x085BC, 9: 0x09A99, 10: 0x0A4D3}

# 15-bit format information for ECC level M, indexed by mask 0..7
_FORMAT_M = [0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0]


def _data_capacity_bytes(version):
    ecc_per_block, groups = _M_BLOCKS[version]
    data_cw = sum(count * dcw for count, dcw in groups)
    header_bits = 4 + (8 if version < 10 else 16)
    return data_cw - (header_bits + 7) // 8


def _choose_version(nbytes):
    for v in range(1, 11):
        if nbytes <= _data_capacity_bytes(v):
            return v
    raise ValueError(
        "payload of %d bytes exceeds version 10 at ECC level M (max %d); "
        "shorten the otpauth URI" % (nbytes, _data_capacity_bytes(10))
    )


# --- bit stream --------------------------------------------------------------

class _Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, length):
        for i in range(length - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def __len__(self):
        return len(self.bits)


def _encode_data(payload, version):
    ecc_per_block, groups = _M_BLOCKS[version]
    total_data_cw = sum(count * dcw for count, dcw in groups)

    bs = _Bits()
    bs.put(0b0100, 4)                                  # byte mode
    bs.put(len(payload), 8 if version < 10 else 16)    # character count
    for byte in payload:
        bs.put(byte, 8)

    # terminator, then pad to a byte boundary
    remaining = total_data_cw * 8 - len(bs)
    bs.put(0, min(4, remaining))
    if len(bs) % 8:
        bs.put(0, 8 - (len(bs) % 8))

    codewords = bytearray()
    for i in range(0, len(bs), 8):
        byte = 0
        for b in bs.bits[i:i + 8]:
            byte = (byte << 1) | b
        codewords.append(byte)

    # pad codewords alternate 0xEC / 0x11
    pad = [0xEC, 0x11]
    while len(codewords) < total_data_cw:
        codewords.append(pad[(len(codewords) - total_data_cw) % 2])

    # split into blocks, compute ECC per block
    blocks, eccs, pos = [], [], 0
    for count, dcw in groups:
        for _ in range(count):
            block = bytes(codewords[pos:pos + dcw])
            pos += dcw
            blocks.append(block)
            eccs.append(_rs_encode(block, ecc_per_block))

    # interleave data, then interleave ECC — required from version 4 upward and
    # harmless below it
    out = bytearray()
    maxlen = max(len(b) for b in blocks)
    for i in range(maxlen):
        for b in blocks:
            if i < len(b):
                out.append(b[i])
    for i in range(ecc_per_block):
        for e in eccs:
            out.append(e[i])
    return out


# --- matrix construction -----------------------------------------------------

def _new_matrix(size):
    return [[None] * size for _ in range(size)]


def _place_function_patterns(m, version):
    size = len(m)

    def finder(r0, c0):
        for r in range(-1, 8):
            for c in range(-1, 8):
                rr, cc = r0 + r, c0 + c
                if not (0 <= rr < size and 0 <= cc < size):
                    continue
                on = (0 <= r <= 6 and c in (0, 6)) or (0 <= c <= 6 and r in (0, 6)) \
                    or (2 <= r <= 4 and 2 <= c <= 4)
                m[rr][cc] = 1 if on else 0

    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)

    # timing patterns
    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        m[6][i] = bit
        m[i][6] = bit

    # alignment patterns
    centres = _ALIGN[version]
    for r in centres:
        for c in centres:
            if (r < 8 and c < 8) or (r < 8 and c > size - 9) or (r > size - 9 and c < 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    m[r + dr][c + dc] = 1 if max(abs(dr), abs(dc)) != 1 else 0

    # dark module
    m[size - 8][8] = 1

    # reserve format information areas
    for i in range(9):
        if m[8][i] is None:
            m[8][i] = 0
        if m[i][8] is None:
            m[i][8] = 0
    for i in range(8):
        if m[8][size - 1 - i] is None:
            m[8][size - 1 - i] = 0
        if m[size - 1 - i][8] is None:
            m[size - 1 - i][8] = 0

    # reserve version information areas
    if version >= 7:
        for i in range(6):
            for j in range(3):
                m[size - 11 + j][i] = 0
                m[i][size - 11 + j] = 0


def _reserved(m_template, r, c):
    return m_template[r][c] is not None


def _place_data(m, template, data):
    size = len(m)
    bitstream = []
    for byte in data:
        for i in range(7, -1, -1):
            bitstream.append((byte >> i) & 1)
    idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:          # skip the vertical timing column
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for c in (col, col - 1):
                if _reserved(template, row, c):
                    continue
                m[row][c] = bitstream[idx] if idx < len(bitstream) else 0
                idx += 1
        upward = not upward
        col -= 2


_MASKS = [
    lambda i, j: (i + j) % 2 == 0,
    lambda i, j: i % 2 == 0,
    lambda i, j: j % 3 == 0,
    lambda i, j: (i + j) % 3 == 0,
    lambda i, j: ((i // 2) + (j // 3)) % 2 == 0,
    lambda i, j: ((i * j) % 2) + ((i * j) % 3) == 0,
    lambda i, j: (((i * j) % 2) + ((i * j) % 3)) % 2 == 0,
    lambda i, j: (((i + j) % 2) + ((i * j) % 3)) % 2 == 0,
]


def _penalty(m):
    size = len(m)
    score = 0

    # rule 1: runs of five or more same-coloured modules in a row or column
    for line in list(m) + [[m[r][c] for r in range(size)] for c in range(size)]:
        run, prev = 1, line[0]
        for v in line[1:]:
            if v == prev:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run, prev = 1, v
        if run >= 5:
            score += 3 + (run - 5)

    # rule 2: 2x2 blocks of the same colour
    for r in range(size - 1):
        for c in range(size - 1):
            if m[r][c] == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1]:
                score += 3

    # rule 3: finder-like 1:1:3:1:1 patterns with a 4-module light margin
    pat_a = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    pat_b = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
    for line in list(m) + [[m[r][c] for r in range(size)] for c in range(size)]:
        for i in range(size - 10):
            seg = line[i:i + 11]
            if seg == pat_a or seg == pat_b:
                score += 40

    # rule 4: deviation from 50% dark
    dark = sum(sum(1 for v in row if v) for row in m)
    ratio = dark * 100 // (size * size)
    score += 10 * (abs(ratio - 50) // 5)
    return score


def _apply_format_and_version(m, version, mask):
    size = len(m)
    fmt = _FORMAT_M[mask]
    for i in range(15):
        bit = (fmt >> i) & 1
        # copy 1
        if i < 6:
            m[8][i] = bit
        elif i == 6:
            m[8][7] = bit
        elif i == 7:
            m[8][8] = bit
        elif i == 8:
            m[7][8] = bit
        else:
            m[14 - i][8] = bit
        # copy 2
        if i < 8:
            m[8][size - 1 - i] = bit
        else:
            m[size - 15 + i][8] = bit
    m[size - 8][8] = 1

    if version >= 7:
        vi = _VERSION_INFO[version]
        for i in range(18):
            bit = (vi >> i) & 1
            m[size - 11 + i % 3][i // 3] = bit
            m[i // 3][size - 11 + i % 3] = bit


def encode(text):
    """Return the QR matrix for `text` as a list of rows of 0/1."""
    payload = text.encode("utf-8")
    version = _choose_version(len(payload))
    size = version * 4 + 17
    data = _encode_data(payload, version)

    template = _new_matrix(size)
    _place_function_patterns(template, version)

    best = None
    for mask in range(8):
        m = [row[:] for row in template]
        _place_data(m, template, data)
        for r in range(size):
            for c in range(size):
                if not _reserved(template, r, c) and _MASKS[mask](r, c):
                    m[r][c] ^= 1
        _apply_format_and_version(m, version, mask)
        p = _penalty(m)
        if best is None or p < best[0]:
            best = (p, m)
    return best[1]


# --- terminal rendering ------------------------------------------------------

def render(matrix, quiet=4, ascii_only=False):
    """Render to a string. Two cells per module keeps the aspect ratio square.

    Explicit ANSI background colours rather than block glyphs: a scanner needs
    real contrast, and '█' on an unknown terminal theme can come out inverted,
    which most phone cameras will refuse to read.
    """
    if ascii_only:
        dark, light = "##", "  "
        out = []
        width = len(matrix) + quiet * 2
        for _ in range(quiet):
            out.append(light * width)
        for row in matrix:
            out.append(light * quiet + "".join(dark if v else light for v in row) + light * quiet)
        for _ in range(quiet):
            out.append(light * width)
        return "\n".join(out)

    W, B, R = "\033[47m", "\033[40m", "\033[0m"
    out = []
    width = len(matrix) + quiet * 2
    blank = W + "  " * width + R
    for _ in range(quiet):
        out.append(blank)
    for row in matrix:
        line = [W + "  " * quiet + R]
        for v in row:
            line.append((B if v else W) + "  " + R)
        line.append(W + "  " * quiet + R)
        out.append("".join(line))
    for _ in range(quiet):
        out.append(blank)
    return "\n".join(out)
