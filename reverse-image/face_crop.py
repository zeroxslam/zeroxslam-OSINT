#!/usr/bin/env python3
"""Find the biggest face in a photo and write a crop of it.

Usage:  python3 face_crop.py <input image> <output crop path>

Prints one JSON object on stdout:
  {"found": true, "faces": 1, "box": [x, y, w, h], "crop": "/tmp/...jpg", "source": [w, h]}
  {"found": false, "faces": 0}

Exit code is 0 whenever the check ran (face or not). A missing OpenCV is
reported as {"found": false, "error": "no-cv2"} so the caller can search the
whole photo and say why.

Why this exists: reverse image search matches whatever is in the frame. A
campaign photo of a person returns sunglasses, jackets and shop pages, because
the engine locks onto the product in the picture. Cropping to the face first
gives the engines the one thing that identifies the person.
"""
import json
import os
import sys

MARGIN = 0.55  # grow the box by this fraction of its size on every side
CASCADES = (
    "haarcascade_frontalface_alt2.xml",
    "haarcascade_frontalface_default.xml",
    "haarcascade_profileface.xml",
)


def detect(cv2, gray, cascade_dir, width, height):
    """Every cascade votes; the biggest box wins. Faces fill a lot of a portrait
    and only a little of a wide shot, so the frame is scaled to ~1200 px first:
    full resolution is slow and half resolution misses small faces."""
    scale = min(1.0, 1200.0 / max(width, height))
    frame = cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA) if scale < 1.0 else gray
    boxes = []
    for name in CASCADES:
        path = os.path.join(cascade_dir, name)
        if not os.path.exists(path):
            continue
        cascade = cv2.CascadeClassifier(path)
        if cascade.empty():
            continue
        found = cascade.detectMultiScale(frame, scaleFactor=1.05, minNeighbors=4,
                                         minSize=(max(24, int(60 * scale)),) * 2)
        for (x, y, w, h) in found:
            boxes.append((int(x / scale), int(y / scale), int(w / scale), int(h / scale)))
    return boxes


def main():
    if len(sys.argv) < 3:
        print(json.dumps({"found": False, "faces": 0, "error": "usage"}))
        return 0
    src, out = sys.argv[1], sys.argv[2]
    try:
        import cv2
    except Exception:
        print(json.dumps({"found": False, "faces": 0, "error": "no-cv2"}))
        return 0

    img = cv2.imread(src)
    if img is None:
        print(json.dumps({"found": False, "faces": 0, "error": "unreadable"}))
        return 0

    height, width = img.shape[:2]
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    cascade_dir = getattr(getattr(cv2, "data", None), "haarcascades", "") or ""
    boxes = detect(cv2, gray, cascade_dir, width, height)

    if not boxes:
        print(json.dumps({"found": False, "faces": 0, "source": [width, height]}))
        return 0

    boxes.sort(key=lambda b: b[2] * b[3], reverse=True)
    x, y, w, h = boxes[0]
    mx, my = int(w * MARGIN), int(h * MARGIN)
    x0, y0 = max(0, x - mx), max(0, y - my)
    x1, y1 = min(width, x + w + mx), min(height, y + h + my)
    crop = img[y0:y1, x0:x1]
    if crop.size == 0:
        print(json.dumps({"found": False, "faces": 0, "source": [width, height]}))
        return 0
    ok = cv2.imwrite(out, crop, [int(cv2.IMWRITE_JPEG_QUALITY), 92])
    if not ok:
        print(json.dumps({"found": False, "faces": 0, "error": "write-failed"}))
        return 0
    print(json.dumps({
        "found": True,
        "faces": len(boxes),
        "box": [x0, y0, x1 - x0, y1 - y0],
        "face_box": [int(x), int(y), int(w), int(h)],
        "crop": out,
        "source": [width, height],
        "crop_size": [x1 - x0, y1 - y0],
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
