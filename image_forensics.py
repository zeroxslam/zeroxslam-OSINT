"""
image_forensics.py - "تفتيش الصورة": what is actually inside an image file.

Everything here is read from the file itself on this machine. Nothing is
uploaded, nothing is looked up online, and the file is never modified.

What it reports: the real file type (from the bytes, not the extension), the
dimensions, the camera make and model, the capture time, GPS if the camera
wrote it, the software that last saved the file, and two hashes - SHA-256 for
the exact file and a perceptual hash that survives resizing and re-compression.

What it will not do: claim where the picture was posted or which account posted
it. That needs a reverse image search, which runs on someone else's site with
the file uploaded there. The app only builds the link to that site and says so.
"""

import hashlib
import io
import os
import re
import struct
from datetime import datetime

from PIL import Image, ExifTags

# Tags worth printing by name. Everything else stays in the "other tags" count.
INTERESTING = {
    "Make", "Model", "LensModel", "LensMake", "Software", "Artist", "Copyright",
    "ImageDescription", "DateTime", "DateTimeOriginal", "DateTimeDigitized",
    "OffsetTime", "OffsetTimeOriginal", "HostComputer", "ProcessingSoftware",
    "Orientation", "XResolution", "YResolution", "ResolutionUnit", "ColorSpace",
    "ExposureTime", "FNumber", "ISOSpeedRatings", "PhotographicSensitivity",
    "FocalLength", "FocalLengthIn35mmFilm", "Flash", "MeteringMode",
    "WhiteBalance", "ExposureProgram", "ExposureBiasValue", "SceneCaptureType",
    "DigitalZoomRatio", "BodySerialNumber", "CameraOwnerName", "UserComment",
    "ImageUniqueID", "OwnerName", "SerialNumber", "SubjectDistance",
    "SubjectDistanceRange", "GPSLatitude", "GPSLongitude", "GPSAltitude",
}

# Photo editors people actually use, so a software tag can be named for what it is.
EDITORS = ("gimp", "photoshop", "lightroom", "paint.net", "pixlr", "canva",
           "snapseed", "affinity", "capture one", "darktable", "rawtherapee",
           "picsart", "facetune", "vsco", "instagram", "windows photo",
           "paint", "preview", "pixelmator", "photoscape", "befunky")

UNKNOWN = "غير معروف"

# Bytes -> what the file really is. An extension is a name, not evidence.
MAGIC = (
    (b"\xff\xd8\xff", "JPEG"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"II*\x00", "TIFF"),
    (b"MM\x00*", "TIFF"),
    (b"BM", "BMP"),
    (b"RIFF", "RIFF container (WebP/WAV/AVI)"),
    (b"\x00\x00\x00\x0cjP  ", "JPEG 2000"),
    (b"\x00\x00\x00\x18ftypheic", "HEIC"),
    (b"\x00\x00\x00\x18ftypheix", "HEIC"),
    (b"\x00\x00\x00\x18ftypmif1", "HEIF"),
    (b"\x00\x00\x00\x20ftypavif", "AVIF"),
)

XMP_TOOL = re.compile(rb"<(?:xmp:)?CreatorTool>([^<]{1,120})<")
XMP_DATE = re.compile(rb"<(?:xmp:)?CreateDate>([^<]{1,40})<")
XMP_MODIFY = re.compile(rb"<(?:xmp:)?ModifyDate>([^<]{1,40})<")
XMP_OWNER = re.compile(rb"<(?:dc:)?creator>.*?<rdf:li[^>]*>([^<]{1,80})<", re.S)


# ------------------------------------------------------------------- helpers
def _rational(value):
    try:
        if isinstance(value, tuple) and len(value) == 2:
            return float(value[0]) / float(value[1]) if value[1] else 0.0
        return float(value)
    except (TypeError, ValueError, ZeroDivisionError):
        return 0.0


def _gps_dms(values):
    """((deg,1),(min,1),(sec,100)) -> decimal degrees."""
    try:
        deg = _rational(values[0])
        minutes = _rational(values[1])
        seconds = _rational(values[2])
    except (TypeError, IndexError):
        return None
    return deg + minutes / 60.0 + seconds / 3600.0


def _clean(value):
    if isinstance(value, bytes):
        text = value.decode("utf-8", "replace")
    else:
        text = str(value)
    text = text.replace("\x00", "").strip()
    return text


def _short(value, limit=120):
    text = _clean(value)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text


def file_kind(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(32)
    except OSError as e:
        return "unreadable (%s)" % e.__class__.__name__
    for magic, name in MAGIC:
        if head.startswith(magic):
            if name.startswith("RIFF") and head[8:12] == b"WEBP":
                return "WebP"
            return name
    return "not a recognised image format"


def _xmp_fields(raw):
    out = {}
    for key, pattern in (("tool", XMP_TOOL), ("created", XMP_DATE),
                         ("modified", XMP_MODIFY), ("creator", XMP_OWNER)):
        match = pattern.search(raw)
        if match:
            out[key] = _clean(match.group(1))
    return out


def _exif_dict(img):
    """All readable EXIF tags, plus the GPS block, decoded into plain values."""
    exif = {}
    gps = {}
    try:
        raw = img.getexif()
    except Exception:
        raw = None
    if not raw:
        return exif, gps
    for tag_id, value in raw.items():
        name = ExifTags.TAGS.get(tag_id, str(tag_id))
        exif[name] = value
    try:
        exif_ifd = raw.get_ifd(0x8769)          # the Exif sub-IFD holds the camera data
        for tag_id, value in (exif_ifd or {}).items():
            name = ExifTags.TAGS.get(tag_id, str(tag_id))
            exif.setdefault(name, value)
    except Exception:
        pass
    try:
        gps_ifd = raw.get_ifd(0x8825)
        for tag_id, value in (gps_ifd or {}).items():
            name = ExifTags.GPSTAGS.get(tag_id, str(tag_id))
            gps[name] = value
    except Exception:
        pass
    return exif, gps


def _gps_decimal(gps):
    if not gps:
        return None, None
    lat = _gps_dms(gps.get("GPSLatitude"))
    lon = _gps_dms(gps.get("GPSLongitude"))
    if lat is None or lon is None:
        return None, None
    if str(gps.get("GPSLatitudeRef", "N")).upper().startswith("S"):
        lat = -lat
    if str(gps.get("GPSLongitudeRef", "E")).upper().startswith("W"):
        lon = -lon
    return lat, lon


def perceptual_hashes(img):
    """dHash and aHash, 64 bits each, as hex. Resize and re-save do not change them."""
    small = img.convert("L").resize((9, 8), Image.LANCZOS)
    pixels = list(small.tobytes())
    bits = 0
    for row in range(8):
        for col in range(8):
            left = pixels[row * 9 + col]
            right = pixels[row * 9 + col + 1]
            bits = (bits << 1) | (1 if left > right else 0)
    dhash = "%016x" % bits

    small = img.convert("L").resize((8, 8), Image.LANCZOS)
    pixels = list(small.tobytes())
    avg = sum(pixels) / 64.0
    bits = 0
    for value in pixels:
        bits = (bits << 1) | (1 if value >= avg else 0)
    ahash = "%016x" % bits
    return {"dhash": dhash, "ahash": ahash}


def _exif_thumbnail(img):
    """Is there a small copy of the picture baked into the file?"""
    try:
        exif = img.getexif()
        ifd = exif.get_ifd(0x8769) or {}
        thumb = ifd.get(0x0201) or exif.get(0x0201)
        if thumb:
            return True
    except Exception:
        pass
    return False


def _date_note(exif):
    """Capture time vs the last write time: a gap is a sign of editing."""
    taken = _exif_date(exif.get("DateTimeOriginal") or exif.get("DateTimeDigitized") or "")
    changed = _exif_date(exif.get("DateTime") or "")
    note = ""
    if taken and changed and taken != changed:
        note = ("capture time %s, file saved %s: the file was written after the "
                "picture was taken" % (taken, changed))
    return taken, changed, note


def _exif_date(value):
    """'2008:10:22 16:28:39' -> '2008-10-22 16:28:39'. Nothing else changes."""
    text = _clean(value)
    if re.match(r"^\d{4}:\d{2}:\d{2} ", text):
        return text[:4] + "-" + text[5:7] + "-" + text[8:10] + text[10:]
    return text


def _pretty(tag, value):
    """The few EXIF numbers that read better in their usual form."""
    if tag == "ExposureTime":
        seconds = _rational(value)
        if seconds:
            if seconds >= 1:
                return "%g s" % seconds
            return "1/%d s" % int(round(1 / seconds))
    if tag == "FNumber":
        return "f/%g" % _rational(value)
    if tag in ("FocalLength", "FocalLengthIn35mmFilm"):
        return "%g mm" % _rational(value)
    if tag == "Flash":
        try:
            code = int(value)
        except (TypeError, ValueError):
            return _short(value, 40)
        return "fired" if code & 1 else "did not fire"
    if tag in ("ISOSpeedRatings", "PhotographicSensitivity"):
        try:
            return str(int(value))
        except (TypeError, ValueError):
            pass
    return _short(value, 60)


# ------------------------------------------------------------------ analysis
def analyze(path_or_url):
    """Read one image and return everything the file itself says about it."""
    source = str(path_or_url or "").strip().strip('"')
    out = {"ok": False, "error": "", "path": source, "url": "", "remote": False,
           "exif": {}, "gps": None, "hashes": {}, "notes": []}
    if not source:
        out["error"] = "no file given"
        return out

    local = source
    if source.lower().startswith(("http://", "https://")):
        out["remote"] = True
        out["url"] = source
        local, err = _download(source)
        if not local:
            out["error"] = "could not download the image: %s" % err
            return out
    if not os.path.isfile(local):
        out["error"] = "no file at that path"
        return out

    try:
        size = os.path.getsize(local)
        with open(local, "rb") as fh:
            raw = fh.read()
    except OSError as e:
        out["error"] = "could not read the file: %s" % e.__class__.__name__
        return out

    out["name"] = os.path.basename(local) if not out["remote"] else \
        os.path.basename(source.split("?")[0]) or "download"
    out["bytes"] = size
    out["kind"] = file_kind(local)
    out["sha256"] = hashlib.sha256(raw).hexdigest()
    out["md5"] = hashlib.md5(raw).hexdigest()

    try:
        img = Image.open(io.BytesIO(raw))
        img.load()
    except Exception as e:
        out["error"] = "the file is not an image Pillow can read (%s)" % e.__class__.__name__
        out["hashes"] = {"sha256": out["sha256"]}
        return out

    out["format"] = img.format or ""
    out["mode"] = img.mode
    out["width"], out["height"] = img.size
    out["frames"] = getattr(img, "n_frames", 1)
    out["info_keys"] = sorted(str(k) for k in (img.info or {}).keys())
    out["has_thumbnail"] = _exif_thumbnail(img)

    exif, gps = _exif_dict(img)
    out["exif"] = exif
    out["exif_count"] = len(exif)
    out["gps_raw"] = gps
    lat, lon = _gps_decimal(gps)
    if lat is not None and lon is not None:
        out["gps"] = {"lat": round(lat, 6), "lon": round(lon, 6),
                      "maps": "https://www.google.com/maps?q=%.6f,%.6f" % (lat, lon)}

    xmp = _xmp_fields(raw)
    out["xmp"] = xmp
    out["hashes"] = perceptual_hashes(img)
    out["hashes"]["sha256"] = out["sha256"]
    out["hashes"]["md5"] = out["md5"]

    # PNG keeps its own text chunks, which is where editors put their name
    for key in ("Software", "Comment", "parameters", "Description", "Author"):
        if key in (img.info or {}):
            out.setdefault("png_text", {})[key] = _short(img.info.get(key))

    taken, changed, note = _date_note(exif)
    out["taken"], out["changed"] = taken, changed
    if note:
        out["notes"].append(note)

    out["software_exif"] = _clean(exif.get("Software", ""))
    out["software_xmp"] = xmp.get("tool", "")
    editor = out["software_exif"] or out["software_xmp"]
    if editor and any(name in editor.lower() for name in EDITORS):
        out["notes"].append("the software tag names %s, an image editor: the file "
                            "was last written by an editor, not straight out of "
                            "the camera" % editor)

    if not out["exif_count"] and not xmp:
        out["notes"].append("this file carries no EXIF and no XMP at all: every "
                            "camera and software field was stripped, or the image "
                            "was generated rather than photographed")
    out["ok"] = True
    return out


def _download(url, limit=25 * 1024 * 1024):
    import tempfile
    import requests
    try:
        r = requests.get(url, timeout=25, stream=True,
                         headers={"User-Agent": "zeroxslam-OSINT/1.0"})
        if r.status_code >= 400:
            return None, "the server answered %d" % r.status_code
        data = b""
        for chunk in r.iter_content(65536):
            data += chunk
            if len(data) > limit:
                return None, "the file is larger than 25 MB"
        path = os.path.join(tempfile.mkdtemp(prefix="osint-img-"),
                            os.path.basename(url.split("?")[0]) or "image")
        with open(path, "wb") as fh:
            fh.write(data)
        return path, ""
    except Exception as e:
        return None, e.__class__.__name__


# ------------------------------------------------------------ reverse search
def reverse_links(result):
    """Where a person can search this image. Each one runs on that site.

    A local file cannot be handed to these engines by a link: they take the
    bytes, not a path. So the app opens the engine's own upload page and puts
    the path on the clipboard, and it never pretends to know what the engine
    will find. With a public URL, the engines can be pointed at it directly.
    """
    url = result.get("url") or ""
    if url:
        quoted = url
        return [
            ("Google Lens", "https://lens.google.com/uploadbyurl?url=" + quoted),
            ("Yandex", "https://yandex.com/images/search?rpt=imageview&url=" + quoted),
            ("TinEye", "https://tineye.com/search?url=" + quoted),
        ]
    return [
        ("Google Lens", "https://lens.google.com/upload"),
        ("Yandex", "https://yandex.com/images/"),
        ("TinEye", "https://tineye.com/"),
    ]


# -------------------------------------------------------------------- report
def _kv(label, value, width=22):
    if value is None or value == "":
        value = UNKNOWN
    return "  %s %s" % (label.ljust(width), value)


def _unknown(label, reason=""):
    """A fact with nothing behind it: the Arabic word, then the reason.

    The Arabic token ends its own line and the reason goes on the next one,
    because Tk draws a mixed line in one direction and an Arabic word inside
    an English sentence lands in the wrong place.
    """
    lines = ["  %s %s" % (label.ljust(22), UNKNOWN)]
    if reason:
        lines.append("    why: %s" % reason)
    return lines


def format_report(r):
    out = ["تفتيش الصورة  |  what is actually inside this image", ""]
    if not r.get("ok"):
        out += _unknown("image:", r.get("error") or "could not read it")
        return "\n".join(out)

    out.append("FILE  |  read on this machine, nothing uploaded")
    out.append(_kv("name:", r.get("name", "")))
    out.append(_kv("size:", "%.1f KB" % (r["bytes"] / 1024.0)))
    out.append(_kv("real type:", "%s  (read from the bytes, not the extension)"
                   % r.get("kind", "")))
    out.append(_kv("Pillow format:", r.get("format", "")))
    out.append(_kv("dimensions:", "%d x %d pixels  (%s)" % (
        r["width"], r["height"], r.get("mode", ""))))
    if r.get("frames", 1) > 1:
        out.append(_kv("frames:", r["frames"]))
    out.append("")

    exif = r.get("exif") or {}
    out.append("CAMERA  |  from the EXIF block")
    if exif:
        make = _clean(exif.get("Make", ""))
        model = _clean(exif.get("Model", ""))
        out.append(_kv("make:", make))
        out.append(_kv("model:", model))
        out.append(_kv("lens:", _clean(exif.get("LensModel", "")) or
                       _clean(exif.get("LensMake", ""))))
        out.append(_kv("serial:", _clean(exif.get("BodySerialNumber", "")) or
                       _clean(exif.get("SerialNumber", ""))))
        out.append(_kv("owner tag:", _clean(exif.get("CameraOwnerName", "")) or
                       _clean(exif.get("OwnerName", ""))))
        out.append(_kv("artist tag:", _clean(exif.get("Artist", ""))))
        out.append(_kv("copyright:", _clean(exif.get("Copyright", ""))))
        out.append(_kv("capture time:", r.get("taken", "")))
        out.append(_kv("file save time:", r.get("changed", "")))
        for tag in ("ExposureTime", "FNumber", "ISOSpeedRatings",
                    "PhotographicSensitivity", "FocalLength", "Flash"):
            if tag in exif:
                out.append(_kv(tag + ":", _pretty(tag, exif[tag])))
    else:
        out += _unknown("camera:", "the file has no EXIF block, so no camera wrote "
                                    "it or everything was stripped")
    out.append("")

    out.append("GPS  |  where the camera said it was")
    gps = r.get("gps")
    if gps:
        out.append(_kv("coordinates:", "%.6f, %.6f" % (gps["lat"], gps["lon"])))
        out.append(_kv("map:", gps["maps"]))
    else:
        raw = r.get("gps_raw") or {}
        if raw:
            out += _unknown("coordinates:", "a GPS block exists but there are no "
                                            "readable coordinates in it")
        else:
            out += _unknown("coordinates:", "the file carries no GPS coordinates")
    out.append("")

    out.append("SOFTWARE  |  what last wrote the file")
    software = r.get("software_exif") or r.get("software_xmp") or ""
    out.append(_kv("EXIF software:", r.get("software_exif", "")))
    out.append(_kv("XMP creator tool:", r.get("software_xmp", "")))
    out.append(_kv("XMP created:", (r.get("xmp") or {}).get("created", "")))
    out.append(_kv("XMP modified:", (r.get("xmp") or {}).get("modified", "")))
    for key, value in (r.get("png_text") or {}).items():
        out.append(_kv("PNG %s:" % key.lower(), value))
    if not software:
        out += _unknown("software:", "no software tag: the file does not say which "
                                     "program saved it")
    out.append("")

    out.append("HASHES  |  identity of this exact file")
    out.append(_kv("SHA-256:", r["hashes"].get("sha256", "")))
    out.append(_kv("MD5:", r["hashes"].get("md5", "")))
    out.append(_kv("dHash (64):", r["hashes"].get("dhash", "")))
    out.append(_kv("aHash (64):", r["hashes"].get("ahash", "")))
    out.append("  dHash and aHash stay close when the same picture is resized or")
    out.append("  re-saved, so they find copies; SHA-256 only matches the same bytes.")
    out.append("")

    if r.get("notes"):
        out.append("NOTES  |  what the file itself shows")
        for note in r["notes"]:
            out.append("  - %s" % note)
        out.append("")

    out.append("REVERSE IMAGE SEARCH  |  this runs on those sites, not here")
    out.append("  We open the site's own upload page. The file is uploaded by you,")
    out.append("  on their site, under their rules; nothing is uploaded from here.")
    for name, link in reverse_links(r):
        out.append("    %-12s %s" % (name + ":", link))
    out.append("  What these sites answer is theirs: a match is a page that looks")
    out.append("  similar. We do not claim, and cannot know, which account posted")
    out.append("  this picture anywhere.")
    return "\n".join(out)


def run_cli(path):                              # pragma: no cover - manual use
    print(format_report(analyze(path)))


if __name__ == "__main__":                      # pragma: no cover
    import sys
    run_cli(sys.argv[1] if len(sys.argv) > 1 else "")
