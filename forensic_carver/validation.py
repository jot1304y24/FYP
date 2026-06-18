from __future__ import annotations

from io import BytesIO

from PIL import Image, UnidentifiedImageError

from .entropy import LOW_ENTROPY_THRESHOLD
from .models import ValidationStatus


def validate_image(image_bytes: bytes) -> tuple[ValidationStatus, str]:
    if not image_bytes:
        return ValidationStatus.INVALID, "empty candidate"

    try:
        with Image.open(BytesIO(image_bytes)) as image:
            image.verify()
    except UnidentifiedImageError:
        return ValidationStatus.INVALID, "not a decodable image"
    except Exception as exc:
        return ValidationStatus.CORRUPTED, f"image decoder reported corruption: {exc}"

    try:
        with Image.open(BytesIO(image_bytes)) as image:
            image.load()
    except Exception as exc:
        return ValidationStatus.CORRUPTED, f"image loads partially: {exc}"

    return ValidationStatus.VALID, "validated by Pillow"


def confidence_for(status: ValidationStatus, has_footer: bool, entropy_score: float = 8.0) -> int:
    if status is ValidationStatus.VALID and has_footer:
        return 100 if entropy_score >= LOW_ENTROPY_THRESHOLD else 85
    if status is ValidationStatus.CORRUPTED and has_footer:
        return 70 if entropy_score >= LOW_ENTROPY_THRESHOLD else 55
    if status is ValidationStatus.CORRUPTED:
        return 60 if entropy_score >= LOW_ENTROPY_THRESHOLD else 45
    return 30
