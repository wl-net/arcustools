"""Read ZigBee install codes from photos of their labels.

An install code label's QR code holds "Z:<EUI-64>$I:<install code>", often with
more fields after a $ or %. The hub's hubzigbee:PairingInstallCode takes that text
as it is, or the EUI-64 and install code on their own. This reads the label the way
the hub does (ZBLinkKeys), so a code that passes here passes there.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

# Install codes are 6, 8, 12 or 16 bytes followed by a 2 byte CRC
INSTALL_CODE_SIZES = (8, 10, 14, 18)

_LABEL_EUI = re.compile(r"\bZ:([0-9A-F]{16})(?![0-9A-F])", re.IGNORECASE)
_LABEL_CODE = re.compile(r"\bI:([0-9A-F]+)", re.IGNORECASE)
_HEX_SEPARATORS = re.compile(r"[\s:-]")

_C0_NAMES = ("NUL SOH STX ETX EOT ENQ ACK BEL BS HT LF VT FF CR SO SI "
             "DLE DC1 DC2 DC3 DC4 NAK SYN ETB CAN EM SUB ESC FS GS RS US").split()
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@dataclass(frozen=True)
class InstallCode:
    eui64: str | None  # 16 hex digits, or None if the barcode only has the install code
    code: str          # hex, CRC included
    text: str          # the barcode's text, from printable()


def crc16(data: bytes) -> int:
    """CRC-16/X-25, which the ZigBee spec appends to an install code."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return ~crc & 0xFFFF


def check_install_code(code: bytes) -> None:
    """Raise ValueError if code, CRC included, is the wrong size or its CRC doesn't match."""
    if len(code) not in INSTALL_CODE_SIZES:
        raise ValueError(f"an install code is 8, 10, 14 or 18 bytes with its CRC, not {len(code)}")
    if crc16(code[:-2]) != int.from_bytes(code[-2:], "little"):
        raise ValueError("the install code's CRC doesn't match")


def printable(text: str) -> str:
    """text with control characters shown by name, e.g. <GS>.

    Labels separate fields with GS, which a terminal wouldn't show, and a barcode
    could hold escape sequences. The hub reads the result the same as the original,
    since the names keep the fields apart.
    """
    def name(m):
        c = ord(m.group())
        return f"<{_C0_NAMES[c]}>" if c < 0x20 else "<DEL>" if c == 0x7F else f"<U+{c:04X}>"
    return _CONTROL.sub(name, text)


def parse_label(text: str) -> InstallCode:
    """Read the EUI-64 and install code from a barcode's text.

    Takes a label's "Z:<EUI-64>$I:<install code>", with or without more fields, or
    an install code on its own as hex. Raises ValueError if it's neither, or the
    install code's size or CRC is wrong.
    """
    eui = _LABEL_EUI.search(text)
    field = _LABEL_CODE.search(text)
    if field:
        try:
            code = bytes.fromhex(field.group(1))
        except ValueError:
            raise ValueError("the install code isn't whole bytes of hex") from None
        check_install_code(code)
    elif eui:
        raise ValueError("the label has an EUI-64 but no install code")
    else:
        # Bare hex that fails is more likely another barcode, like a UPC, than a bad code
        try:
            code = bytes.fromhex(_HEX_SEPARATORS.sub("", text))
            check_install_code(code)
        except ValueError:
            raise ValueError("not an install code") from None
    return InstallCode(eui.group(1).upper() if eui else None, code.hex().upper(), printable(text))


def read_barcodes(path: Path) -> list[str]:
    """Decode the barcodes in the image at path, returning the text of each.

    Raises ImportError without zxing-cpp and Pillow, and ValueError if path can't
    be read as an image.
    """
    import zxingcpp

    image = _open_image(path)
    # Plain gives the text as encoded; the default, HRI, rewrites it for people to read
    return [b.text for b in zxingcpp.read_barcodes(image, text_mode=zxingcpp.TextMode.Plain)]


def _open_image(path: Path):
    from PIL import Image, UnidentifiedImageError

    try:
        return _load_grey(Image, path)
    except UnidentifiedImageError:
        pass
    except OSError as e:
        raise ValueError(f"Can't read {path}: {e.strerror or e}") from e

    # Pillow can't read HEIC, the iPhone camera's format, but macOS can convert it
    if sys.platform == "darwin" and shutil.which("sips"):
        with tempfile.TemporaryDirectory() as tmp:
            png = Path(tmp) / "image.png"
            converted = subprocess.run(["sips", "-s", "format", "png", str(path), "--out", str(png)],
                                       capture_output=True)
            if converted.returncode == 0 and png.exists():
                return _load_grey(Image, png)
    raise ValueError(f"{path} isn't an image this can read; try a JPEG or PNG")


def _load_grey(Image, path: Path):
    with Image.open(path) as image:
        return image.convert("L")
