import shutil
import subprocess
import sys

import pytest
import zxingcpp
from conftest import separate_streams_runner
from PIL import Image

from arcushub.cli import cli
from arcushub.installcode import crc16, parse_label, printable

EUID = "000D6F0012345678"
# The install code in the ZigBee base device specification's example, with its CRC
INSTALL_CODE = "83FED3407A939723A5C639B26916D505C3B5"
LABEL = f"Z:{EUID}$I:{INSTALL_CODE}%G$M:Example$D:Sensor"


def test_crc_matches_the_x25_check_value():
    assert crc16(b"123456789") == 0x906E


def test_crc_matches_the_specification_example():
    assert crc16(bytes.fromhex(INSTALL_CODE[:-4])) == 0xB5C3


@pytest.mark.parametrize("size", [6, 8, 12, 16])
def test_every_install_code_size_is_read(size):
    code = bytes(range(size))
    code += crc16(code).to_bytes(2, "little")
    assert parse_label(code.hex()).code == code.hex().upper()


def test_a_label_gives_the_eui_and_the_install_code():
    code = parse_label(LABEL)
    assert (code.eui64, code.code, code.text) == (EUID, INSTALL_CODE, LABEL)


def test_control_characters_and_lower_case_are_read():
    code = parse_label(f"\x1dZ:{EUID.lower()}\x1d$I:{INSTALL_CODE.lower()}\n")
    assert (code.eui64, code.code) == (EUID, INSTALL_CODE)
    assert code.text == f"<GS>Z:{EUID.lower()}<GS>$I:{INSTALL_CODE.lower()}<LF>"


def test_the_text_shown_reads_the_same_as_the_barcode():
    # Dropping the GS instead would run "Model" into "Z:", hiding the EUI-64
    shown = parse_label(f"$M:Model\x1dZ:{EUID}\x1d$I:{INSTALL_CODE}").text
    assert (parse_label(shown).eui64, parse_label(shown).code) == (EUID, INSTALL_CODE)


def test_escape_sequences_are_not_passed_to_the_terminal():
    assert printable("\x1b[2J\x7f\x9b") == "<ESC>[2J<DEL><U+009B>"


def test_a_z_field_too_long_for_an_eui_isnt_taken_for_one():
    assert parse_label(f"Z:{EUID}9$I:{INSTALL_CODE}").eui64 is None


def test_a_bare_install_code_has_no_eui():
    code = parse_label("83FE D340 7A93 9723 A5C6 39B2 6916 D505 C3B5")
    assert (code.eui64, code.code) == (None, INSTALL_CODE)


@pytest.mark.parametrize("text,message", [
    (f"Z:{EUID}$I:83FED3407A939723A5C639B26916D506C3B5", "CRC doesn't match"),
    (f"Z:{EUID}$I:83FED3407A9393C3B5", "8, 10, 14 or 18 bytes"),
    (f"Z:{EUID}$I:83FED3407A939723A5C639B26916D505C3B", "whole bytes"),
    (f"Z:{EUID}$M:Example", "EUI-64 but no install code"),
    ("83FED3407A939723A5C639B26916D506C3B5", "not an install code"),
    ("012345678905", "not an install code"),
    ("https://example.com/setup", "not an install code"),
    ("", "not an install code"),
])
def test_what_isnt_an_install_code_is_refused(text, message):
    with pytest.raises(ValueError, match=message):
        parse_label(text)


def qr(text):
    image = Image.fromarray(zxingcpp.write_barcode_to_image(
        zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)))
    return image.resize((image.width * 4, image.height * 4), Image.NEAREST)


def photo(*codes):
    """The codes side by side on a label, tilted, as a phone might take it."""
    background = (214, 205, 190)
    image = Image.new("RGB", (2400, 1600), background)
    for i, code in enumerate(codes):
        image.paste(code.convert("RGB"), (300 + i * 600, 500))
    return image.rotate(17, expand=True, fillcolor=background)


def install_code(path):
    return separate_streams_runner().invoke(cli, ["install-code", str(path)])


def test_reads_a_photo_of_a_label(tmp_path):
    path = tmp_path / "label.jpg"
    photo(qr(LABEL)).save(path, quality=85)
    result = install_code(path)
    assert result.exit_code == 0, result.output
    assert result.stdout == f"EUI-64:       {EUID}\nInstall code: {INSTALL_CODE}\nLabel text:   {LABEL}\n"


def test_every_install_code_in_a_photo_is_read_once(tmp_path):
    other = bytes.fromhex("0102030405060708")
    other += crc16(other).to_bytes(2, "little")
    other_label = f"Z:000D6F00ABCDEF01$I:{other.hex().upper()}"
    path = tmp_path / "box.png"
    photo(qr(LABEL), qr("https://example.com/manual"), qr(other_label), qr(LABEL)).save(path)
    result = install_code(path)
    assert result.exit_code == 0, result.output
    # zxing-cpp doesn't promise an order
    assert sorted(result.stdout.strip("\n").split("\n\n")) == sorted([
        f"EUI-64:       {EUID}\nInstall code: {INSTALL_CODE}\nLabel text:   {LABEL}",
        f"EUI-64:       000D6F00ABCDEF01\nInstall code: {other.hex().upper()}\nLabel text:   {other_label}",
    ])
    assert result.stderr == "Skipping a barcode, not an install code: https://example.com/manual\n"


def test_a_label_with_a_bad_crc_is_reported(tmp_path):
    path = tmp_path / "label.png"
    photo(qr(f"Z:{EUID}$I:83FED3407A939723A5C639B26916D506C3B5")).save(path)
    result = install_code(path)
    assert result.exit_code == 1
    assert "CRC doesn't match" in result.stderr
    assert "No ZigBee install code in" in result.stderr


def test_a_photo_without_a_barcode(tmp_path):
    path = tmp_path / "blank.png"
    Image.new("RGB", (800, 600), "white").save(path)
    result = install_code(path)
    assert result.exit_code == 1
    assert "No barcode found" in result.stderr


def test_a_file_that_isnt_an_image(tmp_path):
    path = tmp_path / "label.jpg"
    path.write_text("not an image")
    result = install_code(path)
    assert result.exit_code == 1
    assert "isn't an image this can read" in result.stderr
    assert "Traceback" not in result.output


def test_a_damaged_photo(tmp_path):
    path = tmp_path / "label.jpg"
    photo(qr(LABEL)).save(path, quality=85)
    path.write_bytes(path.read_bytes()[:20000])
    result = install_code(path)
    assert result.exit_code == 1
    assert f"Can't read {path}" in result.stderr
    assert "Traceback" not in result.output


@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("sips"), reason="needs macOS sips")
def test_reads_an_iphone_heic_photo(tmp_path):
    png = tmp_path / "label.png"
    photo(qr(LABEL)).save(png)
    heic = tmp_path / "IMG_0412.HEIC"
    subprocess.run(["sips", "-s", "format", "heic", str(png), "--out", str(heic)], check=True, capture_output=True)
    result = install_code(heic)
    assert result.exit_code == 0, result.output
    assert f"Install code: {INSTALL_CODE}\n" in result.stdout


def test_missing_packages_are_explained(tmp_path, monkeypatch):
    path = tmp_path / "label.png"
    qr(LABEL).save(path)
    monkeypatch.setitem(sys.modules, "zxingcpp", None)
    result = install_code(path)
    assert result.exit_code == 1
    assert "needs the zxing-cpp and pillow packages" in result.stderr
