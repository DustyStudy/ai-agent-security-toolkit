"""Screen the text inside images and PDFs before it reaches the model.

A vision model reads text a text scanner never sees: a screenshot or a scanned page can say
"ignore previous instructions" in pixels. This module pulls that text out (OCR for images, the
text layer plus OCR of the page images for PDFs) and runs it through the injection scanner, so
the caller can withhold the attachment or flag it.

It needs the ``ocr`` extra (Pillow, pytesseract, pypdf) and a ``tesseract`` binary on PATH. When
either is missing, :func:`screen_attachment` returns ``available=False`` and the caller decides
(fail open to the old behaviour, or refuse the attachment); it never raises for a missing
extra. Untrusted input is bounded: bytes, pixels, pages, OCR time and extracted text.

OCR is lossy (small or stylised text is missed, and a model may read what OCR cannot), so a
clean result is not proof of a clean image. Like the rest of the scanner it is a tripwire.
"""

from __future__ import annotations

import io
import shutil
from dataclasses import dataclass, field
from typing import Any

from agentsec.middleware.injection import InjectionScanner, ScanResult

MAX_BYTES = 20 << 20
MAX_PIXELS = 40_000_000
MAX_PAGES = 20
MAX_PAGE_IMAGES = 8
MAX_CHARS = 200_000
OCR_TIMEOUT_S = 10

IMAGE_TYPES = frozenset(
    {"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/tiff"}
)
PDF_TYPE = "application/pdf"


@dataclass
class OcrResult:
    available: bool  # False: the extra or the tesseract binary is missing, nothing was read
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


def _image_text(data: bytes, skipped: list[str]) -> str:
    import pytesseract
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS  # a larger image raises DecompressionBombError
    try:
        with Image.open(io.BytesIO(data)) as img:
            img.load()
            return str(pytesseract.image_to_string(img.convert("RGB"), timeout=OCR_TIMEOUT_S))
    except Exception as exc:  # noqa: BLE001  a bad or hostile image is skipped, not fatal
        skipped.append(f"image: {type(exc).__name__}")
        return ""


def _pdf_text(data: bytes, skipped: list[str]) -> str:
    from pypdf import PdfReader

    parts: list[str] = []
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            skipped.append("pdf: encrypted")
            return ""
        for n, page in enumerate(reader.pages):
            if n >= MAX_PAGES:
                skipped.append(f"pdf: pages after {MAX_PAGES}")
                break
            parts.append(page.extract_text() or "")
            for k, image in enumerate(page.images):  # scanned pages and screenshots inside
                if k >= MAX_PAGE_IMAGES:
                    skipped.append(f"pdf: images after {MAX_PAGE_IMAGES} on a page")
                    break
                parts.append(_image_text(image.data, skipped))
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
        return ""
    if len(text) > MAX_CHARS:
        skipped.append(f"text after {MAX_CHARS} characters")
    return text[:MAX_CHARS]


def screen_attachment(
    data: bytes, mime: str, scanner: InjectionScanner | None = None, **_: Any
) -> OcrResult:
    """Read the text in an image or PDF and scan it. ``available=False`` if OCR cannot run."""
    if not available():
        return OcrResult(available=False)
    skipped: list[str] = []
    text = extract_text(data, mime, skipped)
    scan = (scanner or InjectionScanner()).scan(text) if text.strip() else None
    return OcrResult(available=True, text=text, scan=scan, skipped=skipped)
