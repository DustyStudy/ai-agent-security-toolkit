"""OCR reads every frame and transparent text, and opens only the image formats it lists."""

from __future__ import annotations

import io
import struct
import sys
import types
import zlib
from typing import Any

import pytest

from agentsec.middleware import ocr


class _Img:
    """A Pillow image as ocr uses it: ``frames`` holds each frame's text, or an exception."""

    def __init__(self, frames: list[Any], alpha: bool = False, big: int | None = None) -> None:
        self.frames, self.alpha, self.big, self.at = frames, alpha, big, 0
        self.info: dict[str, object] = {}
        self.loaded: list[int] = []

    @property
    def size(self) -> tuple[int, int]:
        return (10_000, 10_000) if self.at == self.big else (10, 10)

    def __enter__(self) -> _Img:
        return self

    def __exit__(self, *a: object) -> None: ...

    def seek(self, frame: int) -> None:
        if frame >= len(self.frames):
            raise EOFError
        self.at = frame

    def load(self) -> None:
        if isinstance(self.frames[self.at], Exception):
            raise self.frames[self.at]
        self.loaded.append(self.at)

    def getbands(self) -> tuple[str, ...]:
        return tuple("RGBA") if self.alpha else tuple("RGB")

    def convert(self, mode: str) -> Any:
        return self.frames[self.at]


def _libs(monkeypatch, img: _Img) -> list[str]:
    calls: list[str] = []

    def image_to_string(view: str, timeout: float) -> str:
        assert 0 < timeout <= ocr.OCR_TIMEOUT_S
        calls.append(view)
        return view

    pil, tess = types.ModuleType("PIL"), types.ModuleType("pytesseract")
    pil.Image = types.SimpleNamespace(open=lambda f, formats: img)  # type: ignore[attr-defined]
    tess.image_to_string = image_to_string  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "PIL", pil)
    monkeypatch.setitem(sys.modules, "pytesseract", tess)
    return calls


def _read(data: bytes = b"x") -> tuple[str, list[str]]:
    skipped: list[str] = []
    return ocr.extract_text(data, "image/gif", skipped), skipped


def test_every_frame_is_read(monkeypatch) -> None:
    calls = _libs(monkeypatch, _Img(["first", "second", "second", "third"]))
    assert _read() == ("first\nsecond\nthird", [])
    assert len(calls) == 4


def test_a_still_opaque_image_costs_one_ocr_call(monkeypatch) -> None:
    calls = _libs(monkeypatch, _Img(["text"]))
    assert _read() == ("text", [])
    assert calls == ["text"]


def test_frames_past_the_cap_are_reported_as_unread(monkeypatch) -> None:
    img = _Img([f"f{i}" for i in range(ocr.MAX_PAGES + 1)])
    _libs(monkeypatch, img)
    text, skipped = _read()
    assert text.split("\n") == [f"f{i}" for i in range(ocr.MAX_PAGES)]
    assert skipped == [f"image: frames after {ocr.MAX_PAGES}"]
    _libs(monkeypatch, _Img(["f"] * ocr.MAX_PAGES))
    assert _read()[1] == []


def test_a_later_frame_that_fails_keeps_the_text_before_it(monkeypatch) -> None:
    _libs(monkeypatch, _Img(["first", OSError("truncated")]))
    assert _read() == ("first", ["image: OSError"])
    img = _Img(["first", "second"], big=1)
    _libs(monkeypatch, img)
    assert _read() == ("first", [f"image: more than {ocr.MAX_PIXELS} pixels"])
    assert img.loaded == [0]  # the size is checked before the frame is decoded


# --- TIFF: a tile's declared size sets the decoder's buffer, not the image's --------------------


def _tiff(
    *tile_tags: tuple[int, int, int], order: str = "<", big: bool = False, width: int = 16
) -> bytes:
    """A grey deflate TIFF, 16 high, with these (tag, type, value) entries for its block size."""
    entry, base = (order + ("HHQ8s" if big else "HHL4s")), {256: width, 257: 16, 258: 8, 259: 8}
    packed = zlib.compress(bytes(256 * 256))
    tags = [(t, 4, v) for t, v in base.items()] + [(262, 3, 1), (277, 3, 1), *tile_tags]
    count = len(tags) + 2
    start = 16 if big else 8
    offset = start + (8 if big else 2) + count * struct.calcsize(entry) + (8 if big else 4)
    tags += [(324, 4, offset), (325, 4, len(packed))]
    kinds = {3: "H", 4: "L", 11: "f", 18: "Q"}
    ifd = b"".join(
        struct.pack(entry, tag, kind, 1, struct.pack(order + kinds[kind], value))
        for tag, kind, value in tags
    )
    head = b"II" if order == "<" else b"MM"
    if big:
        head += struct.pack(order + "HHHQQ", 43, 8, 0, start, count)
        return head + ifd + bytes(8) + packed
    return head + struct.pack(order + "HLH", 42, start, count) + ifd + bytes(4) + packed


_TILE_SKIPPED = [f"image: a TIFF tile or strip unreadable or over {ocr.MAX_PIXELS} pixels"]
_TILES = [
    (((322, 4, 256), (323, 4, 256)), []),
    (((322, 3, 256), (323, 3, 256)), []),
    (((322, 4, 8192), (323, 4, 8192)), _TILE_SKIPPED),
    # libtiff takes the first of two; a Pillow before 13 the last.
    (((322, 4, 8192), (322, 4, 256), (323, 4, 8192), (323, 4, 256)), _TILE_SKIPPED),
    # Read by libtiff, not an int for Pillow.
    (((322, 11, 8192), (323, 11, 8192)), _TILE_SKIPPED),
    (((322, 4, 256),), _TILE_SKIPPED),
]


@pytest.mark.parametrize(("order", "big"), [("<", False), (">", False), ("<", True), (">", True)])
@pytest.mark.parametrize(("tags", "expected"), _TILES)
def test_a_tiff_tile_over_the_pixel_cap_is_not_decoded(
    monkeypatch, tags: Any, expected: list[str], order: str, big: bool
) -> None:
    img = _Img(["text"])
    img.tag_v2 = types.SimpleNamespace(offset=16 if big else 8)  # type: ignore[attr-defined]
    _libs(monkeypatch, img)
    assert _read(_tiff(*tags, order=order, big=big)) == ("" if expected else "text", expected)
    assert img.loaded == ([] if expected else [0])


@pytest.mark.parametrize(
    ("tags", "width", "too_big"),
    [
        ((), 16, False),
        (((278, 3, 16),), 16, False),
        (((278, 4, 0xFFFFFFFF),), 16, False),  # the default: all rows in one strip
        (((278, 4, 16_000_000),), 16, True),
        (((278, 4, 0xFFFFFFFE),), 16, True),
        (((278, 4, 16), (278, 4, 16_000_000)), 16, True),
        (((278, 11, 16_000_000),), 16, True),
        (((256, 4, 16),), 16, True),  # a second width
        # As wide as the image, not the tile, in the buffer of a YCbCr file.
        (((322, 4, 16), (323, 4, 44_000)), 6000, True),
        (((322, 4, 256), (323, 4, 256)), 6000, False),
    ],
)
def test_a_tiff_strip_or_wide_row_over_the_pixel_cap_is_too_big(
    tags: Any, width: int, too_big: bool
) -> None:
    assert ocr._block_too_big(_tiff(*tags, width=width), 8) is too_big


# --- GIF: Pillow stops at an empty extension block as if the file ended ---------------------------

_HEAD = b"GIF89a\x01\x00\x01\x00\x80\x00\x00" + bytes(6)
_FRAME = b"\x2c" + bytes(8) + b"\x00\x02\x02\x4c\x01\x00"
_FRAME_TABLE = b"\x2c" + bytes(8) + b"\x81" + bytes(12) + b"\x02\x02\x4c\x01\x00"
_CONTROL = b"\x21\xf9\x04" + bytes(4) + b"\x00"


@pytest.mark.parametrize(
    ("body", "frames"),
    [
        (_FRAME + b"\x3b", 1),
        (_CONTROL + _FRAME + _CONTROL + _FRAME_TABLE + b"\x3b", 2),
        (_FRAME + b"\x21\x99\x00" + _FRAME + b"\x3b", 2),
        (_FRAME + b"\x21\x00\x00" + _FRAME + b"\x3b", 2),
        (_FRAME + b"\x21\xfe\x01\x2c\x00" + b"\x3b", 1),  # a "," inside a comment
        (_FRAME, 1),  # no trailer
        (_FRAME + b"\x3b" + _FRAME, 1),  # nothing reads past the trailer
        (_FRAME + b"\x07" + _FRAME + b"\x3b", None),
        (_FRAME + _FRAME[:-3], None),
        (_FRAME + _FRAME[:5], None),
        (b"", 0),
    ],
)
def test_gif_frames_are_counted_from_its_blocks(body: bytes, frames: int | None) -> None:
    assert ocr._gif_frames(_HEAD + body) == frames


def test_a_gif_of_tiny_blocks_is_not_read_forever() -> None:
    body = b"\x21\xfe" + b"\x01A" * (ocr._MAX_GIF_BLOCKS + 1) + b"\x00\x3b"
    assert ocr._gif_frames(_HEAD + body) is None
    assert ocr._gif_frames(b"GIF89a") is None


@pytest.mark.parametrize("junk", [b"\x21\x99\x00", b"\x21\x00\x00", b"\x21\x01\x00", b"\x07"])
def test_a_gif_frame_pillow_does_not_reach_is_reported(monkeypatch, junk: bytes) -> None:
    _libs(monkeypatch, _Img(["first"]))
    assert _read(_HEAD + _FRAME + junk + _FRAME + b"\x3b") == (
        "first",
        ["image: GIF frames not read"],
    )
    _libs(monkeypatch, _Img(["first", "second"]))
    assert _read(_HEAD + _FRAME + _FRAME + b"\x3b") == ("first\nsecond", [])


def test_one_deadline_covers_all_the_frames(monkeypatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(ocr, "_now", lambda: clock[0])
    _libs(monkeypatch, _Img(["a", "b", "c", "d"]))
    slow = sys.modules["pytesseract"]
    read = slow.image_to_string  # type: ignore[attr-defined]

    def image_to_string(view: str, timeout: float) -> str:
        clock[0] += timeout
        return read(view, timeout)

    slow.image_to_string = image_to_string  # type: ignore[attr-defined]
    assert _read() == ("a\nb", [ocr.TIME_LIMIT])


# --- With the real Pillow (the ocr extra); a stand-in for tesseract says what it could see --------


@pytest.fixture
def image(monkeypatch):
    image = pytest.importorskip("PIL.Image")
    seen = types.ModuleType("pytesseract")

    def image_to_string(view: Any, timeout: float) -> str:
        assert view.mode == "RGB"
        return "two tones" if len(view.getcolors(1 << 20)) > 1 else "flat"

    seen.image_to_string = image_to_string  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pytesseract", seen)
    return image


def _saved(img: Any, fmt: str, **kw: Any) -> bytes:
    out = io.BytesIO()
    img.save(out, fmt, **kw)
    return out.getvalue()


@pytest.mark.parametrize("colour", ["black", "white"])
def test_text_only_in_the_alpha_channel_is_seen(image, colour: str) -> None:
    img = image.new("RGBA", (20, 20), colour)
    img.putalpha(0)
    img.paste(image.new("RGBA", (5, 5), colour), (3, 3))
    assert "two tones" in _read(_saved(img, "PNG"))[0]


@pytest.mark.parametrize("fmt", ["GIF", "PNG", "TIFF", "WEBP"])
def test_a_second_frame_is_seen(image, fmt: str) -> None:
    second = image.new("RGB", (20, 20), "white")
    second.paste((0, 0, 0), (3, 3, 9, 9))
    data = _saved(image.new("RGB", (20, 20), "white"), fmt, save_all=True, append_images=[second])
    text, skipped = _read(data)
    assert "two tones" in text and skipped == []


@pytest.mark.parametrize("fmt", ["GIF", "PNG", "TIFF", "WEBP", "BMP", "JPEG"])
def test_a_still_image_of_each_type_is_read(image, fmt: str) -> None:
    assert _read(_saved(image.new("RGB", (20, 20), "white"), fmt)) == ("flat", [])


@pytest.mark.parametrize("junk", [b"\x21\x99\x00", b"\x21\x00\x00", b"\x21\x01\x00"])
def test_a_gif_frame_after_an_empty_extension_is_not_called_screened(image, junk: bytes) -> None:
    second = image.new("RGB", (20, 20), "white")
    second.paste((0, 0, 0), (3, 3, 9, 9))
    first = image.new("RGB", (20, 20), "white")
    data = _saved(first, "GIF", save_all=True, append_images=[second], duration=100)
    cut = data.rfind(b"\x21\xf9")
    text, skipped = _read(data[:cut] + junk + data[cut:])
    assert "two tones" in text or skipped == ["image: GIF frames not read"]


@pytest.mark.parametrize("fmt", ["PNG", "TIFF"])
def test_text_in_a_16_bit_grey_image_is_seen(image, fmt: str) -> None:
    img = image.new("I;16", (20, 20), 65535)
    img.paste(20000, (3, 3, 9, 9))
    text, skipped = _read(_saved(img, fmt))
    assert "two tones" in text and skipped == []


@pytest.mark.parametrize(("mode", "paper", "ink"), [("I", 1 << 20, 1 << 18), ("F", 1000.0, 300.0)])
def test_a_grey_range_with_no_one_picture_is_not_called_screened(
    image, mode: str, paper: float, ink: float
) -> None:
    img = image.new(mode, (20, 20), paper)
    img.paste(ink, (3, 3, 9, 9))
    assert _read(_saved(img, "TIFF"))[1] == ["image: a pixel range this module does not scale"]


def test_a_transparent_16_bit_grey_is_not_called_screened(image) -> None:
    data = _saved(image.new("I;16", (20, 20), 65535), "PNG", transparency=65535)
    assert _read(data)[1] != []


@pytest.mark.parametrize(("tags", "expected"), _TILES)
def test_a_real_tiff_with_an_oversized_tile_is_not_decoded(
    image, tags: Any, expected: list[str]
) -> None:
    text, skipped = _read(_tiff(*tags))
    assert text == ("" if expected else "flat")
    # Pillow may refuse the odd tags itself, on open.
    assert skipped == expected or (expected and skipped)


def test_an_eps_file_named_png_is_not_opened(image, monkeypatch) -> None:
    from PIL import EpsImagePlugin

    def ghostscript(*a: object, **kw: object) -> None:
        raise AssertionError("ran Ghostscript")

    monkeypatch.setattr(EpsImagePlugin, "Ghostscript", ghostscript, raising=False)
    eps = b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n%%EndComments\nshowpage\n%%EOF\n"
    skipped: list[str] = []
    assert ocr.extract_text(eps, "image/png", skipped) == ""
    assert skipped == ["image: UnidentifiedImageError"]
