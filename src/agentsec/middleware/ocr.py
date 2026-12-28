"""Screen the text inside images and PDFs before it reaches the model.

A vision model reads text a text scanner never sees: a screenshot or a scanned page can say
"ignore previous instructions" in pixels. This module pulls that text out (OCR for images, the
text layer plus OCR of the page images for PDFs) and runs it through the injection scanner, so
the caller can withhold the attachment or flag it.

It needs the ``ocr`` extra (Pillow, pytesseract, pypdf) and a ``tesseract`` binary on PATH. When
either is missing, or a limit stopped it reading part of the file, :func:`screen_attachment`
returns ``available=False`` and the caller decides (fail open to the old behaviour, or refuse
the attachment); it never raises for a missing extra. Untrusted input is bounded: bytes,
pixels, pages, frames, OCR time (per image and per attachment), extracted text and the image
formats Pillow may open (its EPS plugin runs Ghostscript on the file).

OCR is lossy (small or stylised text is missed, and a model may read what OCR cannot), so a
clean result is not proof of a clean image. Like the rest of the scanner it is a tripwire.
"""

from __future__ import annotations

import io
import itertools
import shutil
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from agentsec.middleware.injection import InjectionScanner, ScanResult

MAX_BYTES = 20 << 20
MAX_PIXELS = 40_000_000
MAX_PAGES = 20  # of a PDF; also the frames of one GIF, PNG, TIFF or WebP
MAX_PAGE_IMAGES = 8
MAX_CHARS = 200_000
OCR_TIMEOUT_S = 10
OCR_TOTAL_S = 20  # all the OCR of one attachment (pages x images x OCR_TIMEOUT_S is minutes)
TIME_LIMIT = f"ocr: time limit of {OCR_TOTAL_S} s for the attachment"
_now = time.monotonic

IMAGE_TYPES = frozenset(
    {"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/tiff"}
)
PDF_TYPE = "application/pdf"
# What IMAGE_TYPES and the images in a PDF hold. The type a caller names says nothing about the
# bytes, and Pillow picks its decoder from the bytes.
IMAGE_FORMATS = ("PNG", "JPEG", "GIF", "WEBP", "BMP", "TIFF", "JPEG2000")


@dataclass
class OcrResult:
    # False: not screened. The extra or the tesseract binary is missing, or part of the file
    # was not read (see skipped). The caller treats it like a missing extra, never as clean.
    available: bool
    text: str = ""
    scan: ScanResult | None = None
    skipped: list[str] = field(default_factory=list)  # why part of the file was not read

    @property
    def flagged(self) -> bool:
        return bool(self.scan and self.scan.flagged)


def available() -> bool:
    """Whether the ``ocr`` extra is installed and a tesseract binary is on PATH."""
    try:
        import PIL  # noqa: F401
        import pypdf  # noqa: F401
        import pytesseract  # noqa: F401
    except ImportError:
        return False
    return shutil.which("tesseract") is not None


def _too_big(width: object, height: object) -> bool:
    return isinstance(width, int) and isinstance(height, int) and width * height > MAX_PIXELS


def _out_of_time(deadline: float, skipped: list[str]) -> bool:
    if _now() < deadline:
        return False
    if TIME_LIMIT not in skipped:
        skipped.append(TIME_LIMIT)
    return True


_MAX_GIF_BLOCKS = 1 << 20


def _gif_frames(data: bytes) -> int | None:
    """How many images a GIF's own block structure holds; None if it does not parse. Pillow
    stops at an empty extension block (21 99 00) as if the file ended; browsers read on."""

    def table(flags: int) -> int:  # the size of a colour table
        return 3 << ((flags & 7) + 1) if flags & 0x80 else 0

    frames = 0
    inside = False  # a block's sub-blocks: a size byte and that many bytes, until a size of 0
    try:
        pos = 13 + table(data[10])
        for _ in range(_MAX_GIF_BLOCKS):  # a file of 1-byte sub-blocks would take seconds
            if inside:
                inside = data[pos] > 0
                pos += 1 + data[pos]
            elif pos == len(data) or data[pos] == 0x3B:  # no trailer, or the trailer
                return frames
            elif data[pos] == 0x2C:
                frames += 1
                pos += 11 + table(data[pos + 9])  # the descriptor, its table, the code size
                inside = True
            elif data[pos] == 0x21:
                pos += 2
                inside = True
            else:
                return None
    except IndexError:  # cut off inside a block
        pass
    return None


_WIDTH, _ROWS, _TILE_WIDTH, _TILE_LENGTH = 256, 278, 322, 323  # TIFF tags
_ONE_STRIP = 0xFFFFFFFF  # RowsPerStrip's default: the whole image is one strip


def _block_too_big(data: bytes, offset: int) -> bool:
    """Whether the TIFF directory at ``offset`` declares a tile or strip over the pixel cap: the
    decoder's buffer holds a whole one whatever the image's height, and for some files it is as
    wide as the image, not the tile. Read from the bytes, as Pillow and libtiff can take
    different values (a repeated tag, an odd type): anything but one plain number for each size
    counts as too big."""
    order = "<" if data.startswith(b"II") else ">"
    big = struct.unpack_from(f"{order}H", data, 2)[0] == 43
    head, entry = (f"{order}Q", f"{order}HHQ8s") if big else (f"{order}H", f"{order}HHL4s")
    start = offset + struct.calcsize(head)
    end = start + struct.unpack_from(head, data, offset)[0] * struct.calcsize(entry)
    sizes: dict[int, int] = {}
    for tag, kind, count, value in struct.iter_unpack(entry, data[start:end]):
        if tag in (_WIDTH, _ROWS, _TILE_WIDTH, _TILE_LENGTH):
            if kind not in (3, 4) or count != 1 or tag in sizes:  # SHORT, LONG
                return True
            sizes[tag] = struct.unpack_from(order + ("H" if kind == 3 else "L"), value)[0]
    if _WIDTH not in sizes or (_TILE_WIDTH in sizes) != (_TILE_LENGTH in sizes):
        return True
    if _TILE_WIDTH in sizes:
        return _too_big(max(sizes[_WIDTH], sizes[_TILE_WIDTH]), sizes[_TILE_LENGTH])
    rows = sizes.get(_ROWS, _ONE_STRIP)
    return rows != _ONE_STRIP and _too_big(sizes[_WIDTH], rows)


def _views(img: Any, skipped: list[str]) -> Iterator[Any]:
    """The frame as each picture a viewer could see. With transparency: the colours alone (a
    model that drops alpha), then over white and over black, since text drawn only in the alpha
    channel is one flat colour without a background."""
    from PIL import Image

    yield img.convert("RGB")
    if (band := img.getbands()[0]) in ("I", "F"):
        # Pillow's convert clips every value over 255 to white: scale 16-bit grey as viewers
        # do. Other ranges (32-bit, float) and a transparent grey have no one picture.
        low, high = img.getextrema()
        if band == "F" or low < 0 or high > 0xFFFF or "transparency" in img.info:
            skipped.append("image: a pixel range this module does not scale")
            return
        grey = img.convert("I").point(lambda v: v / 256)
        yield grey.convert("L").convert("RGB")
        return
    if "A" not in img.getbands() and "transparency" not in img.info:
        return
    rgba = img.convert("RGBA")
    if rgba.getextrema()[3] == (255, 255):  # fully opaque
        return
    for colour in ("white", "black"):
        page = Image.new("RGBA", rgba.size, colour)
        yield Image.alpha_composite(page, rgba).convert("RGB")


_ORIENTATION = 0x0112  # the Exif tag: 2 to 8 turn or mirror the stored picture


def _pictures(img: Any, skipped: list[str]) -> Iterator[Any]:
    """:func:`_views` of the frame as stored and, with an Exif orientation, as a viewer turns it
    (phone photos carry the tag; some viewers and models ignore it)."""
    yield from _views(img, skipped)
    try:
        exif: Any = getattr(img, "getexif", dict)()
        orientation = exif.get(_ORIENTATION, 1)
    except Exception:  # noqa: BLE001  a viewer may still read what Pillow cannot
        skipped.append("image: unreadable Exif data")
        return
    if orientation in range(2, 9):
        from PIL import ImageOps

        yield from _views(ImageOps.exif_transpose(img), skipped)


def _image_text(data: bytes, skipped: list[str], deadline: float | None = None) -> str:
    import pytesseract
    from PIL import Image

    deadline = _now() + OCR_TOTAL_S if deadline is None else deadline
    texts: list[str] = []
    try:
        if _out_of_time(deadline, skipped):
            return ""
        # Reads the header only.
        with Image.open(io.BytesIO(data), formats=IMAGE_FORMATS) as img:
            for frame in itertools.count():
                if frame:  # not n_frames: Pillow reads a whole GIF to count them
                    try:
                        img.seek(frame)
                    except EOFError:
                        if data.startswith(b"GIF8") and _gif_frames(data) != frame:
                            skipped.append("image: GIF frames not read")
                        break
                if frame >= MAX_PAGES:
                    skipped.append(f"image: frames after {MAX_PAGES}")
                    break
                # Pillow only raises past twice its own MAX_IMAGE_PIXELS (and warns below that):
                # check the cap here, before load() decodes a single pixel.
                if _too_big(*img.size):
                    skipped.append(f"image: more than {MAX_PIXELS} pixels")
                    break
                tags = getattr(img, "tag_v2", None)  # TIFF only
                if tags is not None and _block_too_big(data, tags.offset):
                    skipped.append(
                        f"image: a TIFF tile or strip unreadable or over {MAX_PIXELS} pixels"
                    )
                    break
                img.load()
                for view in _pictures(img, skipped):
                    if _out_of_time(deadline, skipped):
                        return "\n".join(texts)
                    timeout = min(OCR_TIMEOUT_S, deadline - _now())
                    text = str(pytesseract.image_to_string(view, timeout=timeout))
                    if text not in texts:  # a still frame or an opaque-looking view reads the same
                        texts.append(text)
    except Exception as exc:  # noqa: BLE001  a bad or hostile image is skipped, not fatal
        skipped.append(f"image: {type(exc).__name__}")
    return "\n".join(texts)


def _pdf_text(data: bytes, skipped: list[str]) -> str:
    from pypdf import PdfReader

    parts: list[str] = []
    deadline = _now() + OCR_TOTAL_S
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            skipped.append("pdf: encrypted")
            return ""
        for n, page in enumerate(reader.pages):
            if n >= MAX_PAGES:
                skipped.append(f"pdf: pages after {MAX_PAGES}")
                break
            if _out_of_time(deadline, skipped):
                break
            parts.append(page.extract_text() or "")
            for k, image in enumerate(page.images):  # scanned pages and screenshots inside
                if k >= MAX_PAGE_IMAGES:
                    skipped.append(f"pdf: images after {MAX_PAGE_IMAGES} on a page")
                    break
                if _out_of_time(deadline, skipped):
                    break
                # The declared size, before .data decodes the stream. shortcut: a pypdf older
                # than lazy ImageFile (no width/height) decodes on access; Pillow's check then
                # still stops OCR of an oversized image.
                if _too_big(getattr(image, "width", None), getattr(image, "height", None)):
                    skipped.append(f"pdf: an image of more than {MAX_PIXELS} pixels")
                    continue
                parts.append(_image_text(image.data, skipped, deadline))
    except Exception as exc:  # noqa: BLE001
        skipped.append(f"pdf: {type(exc).__name__}")
    return "\n".join(parts)


def extract_text(data: bytes, mime: str, skipped: list[str] | None = None) -> str:
    """The text in ``data``; "" for a type this module does not read. Needs :func:`available`."""
    skipped = skipped if skipped is not None else []
    mime = mime.split(";")[0].strip().lower()
    if len(data) > MAX_BYTES:
        skipped.append("larger than the size limit")
        return ""
    if mime in IMAGE_TYPES:
        text = _image_text(data, skipped)
    elif mime == PDF_TYPE:
        text = _pdf_text(data, skipped)
    else:
        skipped.append(f"type not read: {mime[:80]}")
        return ""
    if len(text) > MAX_CHARS:
        skipped.append(f"text after {MAX_CHARS} characters")
    return text[:MAX_CHARS]


def screen_attachment(
    data: bytes, mime: str, scanner: InjectionScanner | None = None, **_: Any
) -> OcrResult:
    """Read the text in an image or PDF and scan it. ``available=False`` if OCR cannot run or
    any part of the attachment was not read (``skipped`` says why): an unread part is not
    screened, never clean. What was read is still scanned, so ``flagged`` can be true."""
    if not available():
        return OcrResult(available=False)
    skipped: list[str] = []
    text = extract_text(data, mime, skipped)
    scan = (scanner or InjectionScanner()).scan(text) if text.strip() else None
    if scan and scan.truncated:
        skipped.append("text past the scanner's limit")
    return OcrResult(available=not skipped, text=text, scan=scan, skipped=skipped)
