"""Safe static inspection of Android APK archives (manifest, permissions, certs, URLs)."""

import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Set, Tuple

from app.security.file_guards import safe_read_zip_member

HIGH_RISK_PERMISSIONS = {
    "android.permission.READ_SMS": "Can read incoming SMS messages including banking OTPs.",
    "android.permission.RECEIVE_SMS": "Can intercept incoming SMS messages silently.",
    "android.permission.SEND_SMS": "Can send SMS messages without user consent (premium/worm risk).",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Accessibility access can observe screens and tap buttons automatically.",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Can prompt or stage installation of additional APK payloads.",
    "android.permission.SYSTEM_ALERT_WINDOW": "Can draw overlays above banking or login screens.",
    "android.permission.BIND_DEVICE_ADMIN": "Device admin privileges make uninstallation difficult.",
    "android.permission.READ_CONTACTS": "Can harvest the user's contact list.",
    "android.permission.READ_CALL_LOG": "Can read incoming and outgoing call logs.",
    "android.permission.RECORD_AUDIO": "Can record microphone audio.",
    "android.permission.QUERY_ALL_PACKAGES": "Can enumerate all installed apps (including banking apps).",
    "android.permission.PROCESS_OUTGOING_CALLS": "Can monitor or redirect outgoing calls.",
}

URL_BYTES_RE = re.compile(rb"https?://[A-Za-z0-9.\-_:/?=&%#+~]{6,180}")


def _parse_axml_strings(data: bytes) -> List[str]:
    """Safely extract string pool entries and XML tags/attributes from binary AndroidManifest.xml."""
    if len(data) < 28:
        return []
    chunk_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != 0x0003:  # RES_XML_TYPE
        return []

    pos = header_size
    if pos + 28 > len(data):
        return []

    sp_type, sp_header_size, sp_size = struct.unpack_from("<HHI", data, pos)
    if sp_type != 0x0001 or pos + sp_size > len(data):  # RES_STRING_POOL_TYPE
        return []

    string_count, _, flags, strings_start, _ = struct.unpack_from("<5I", data, pos + 8)
    is_utf8 = bool(flags & (1 << 8))
    offsets_start = pos + sp_header_size
    pool_data_start = pos + strings_start

    strings: List[str] = []
    max_strings = min(string_count, 5000)
    for idx in range(max_strings):
        off_pos = offsets_start + idx * 4
        if off_pos + 4 > len(data):
            break
        rel_off = struct.unpack_from("<I", data, off_pos)[0]
        str_pos = pool_data_start + rel_off
        if str_pos >= len(data):
            strings.append("")
            continue
        try:
            if is_utf8:
                # UTF-16 length then UTF-8 byte length (1 or 2 bytes each)
                p = str_pos
                if data[p] & 0x80:
                    p += 2
                else:
                    p += 1
                if p >= len(data):
                    strings.append("")
                    continue
                if data[p] & 0x80:
                    if p + 1 >= len(data):
                        strings.append("")
                        continue
                    byte_len = ((data[p] & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    byte_len = data[p]
                    p += 1
                raw = data[p : min(p + byte_len, len(data))]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                if str_pos + 2 > len(data):
                    strings.append("")
                    continue
                char_len = struct.unpack_from("<H", data, str_pos)[0]
                p = str_pos + 2
                if char_len & 0x8000:
                    if p + 2 > len(data):
                        strings.append("")
                        continue
                    char_len = ((char_len & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                    p += 2
                raw = data[p : min(p + char_len * 2, len(data))]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings


def _extract_manifest_from_axml(data: bytes) -> Dict[str, Any]:
    """Parse package metadata, permissions, and components from AXML binary manifest."""
    strings = _parse_axml_strings(data)
    permissions: Set[str] = set()
    components: List[str] = []
    package_name = None
    version_name = None
    version_code = None

    # Walk XML start-element chunks safely after string pool
    chunk_type, header_size, _ = struct.unpack_from("<HHI", data, 0)
    pos = header_size
    while pos + 8 <= len(data):
        c_type, c_hdr, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > len(data):
            break
        if c_type == 0x0102 and pos + 36 <= len(data):  # RES_XML_START_ELEMENT_TYPE
            _, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<iiHHH", data, pos + 16
            )
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            attrs_base = pos + 16 + attr_start
            attr_map: Dict[str, str] = {}
            for a in range(min(attr_count, 50)):
                a_off = attrs_base + a * attr_size
                if a_off + 20 > pos + c_size:
                    break
                _, a_name_idx, raw_val_idx, _, _, data_type, raw_data = struct.unpack_from(
                    "<iiiHBBI", data, a_off
                )
                a_name = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else ""
                if 0 <= raw_val_idx < len(strings):
                    a_val = strings[raw_val_idx]
                elif data_type == 0x03 and 0 <= raw_data < len(strings):
                    a_val = strings[raw_data]
                else:
                    a_val = str(raw_data)
                if a_name:
                    attr_map[a_name] = a_val

            if tag_name == "manifest":
                package_name = attr_map.get("package") or package_name
                version_name = attr_map.get("versionName") or version_name
                version_code = attr_map.get("versionCode") or version_code
            elif tag_name in ("uses-permission", "uses-permission-sdk-23"):
                perm = attr_map.get("name")
                if perm:
                    permissions.add(perm)
            elif tag_name in ("activity", "service", "receiver"):
                cname = attr_map.get("name")
                if cname:
                    components.append(f"{tag_name}:{cname}")
        pos += c_size

    # Fallback scan of string pool for any android.permission.* strings missed by attributes
    for s in strings:
        if s.startswith("android.permission."):
            permissions.add(s)

    return {
        "package_name": package_name,
        "version_name": version_name,
        "version_code": version_code,
        "permissions": sorted(permissions),
        "components": components[:50],
    }


def _extract_manifest_from_plain_xml(data: bytes) -> Dict[str, Any]:
    """Parse plain-text AndroidManifest.xml if encountered."""
    root = ET.fromstring(data.decode("utf-8", errors="replace"))
    android_ns = "{http://schemas.android.com/apk/res/android}"
    permissions: Set[str] = set()
    components: List[str] = []

    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag in ("uses-permission", "uses-permission-sdk-23"):
            val = elem.attrib.get(f"{android_ns}name") or elem.attrib.get("name")
            if val:
                permissions.add(val)
        elif tag in ("activity", "service", "receiver"):
            val = elem.attrib.get(f"{android_ns}name") or elem.attrib.get("name")
            if val:
                components.append(f"{tag}:{val}")

    return {
        "package_name": root.attrib.get("package"),
        "version_name": root.attrib.get(f"{android_ns}versionName") or root.attrib.get("versionName"),
        "version_code": root.attrib.get(f"{android_ns}versionCode") or root.attrib.get("versionCode"),
        "permissions": sorted(permissions),
        "components": components[:50],
    }


def inspect_apk(zf: zipfile.ZipFile) -> Dict[str, Any]:
    """Safely inspect APK manifest, permissions, certificates, and embedded URLs."""
    names = zf.namelist()
    has_manifest = "AndroidManifest.xml" in names
    has_dex = any(n.startswith("classes") and n.endswith(".dex") for n in names)
    cert_files = [
        n
        for n in names
        if n.startswith("META-INF/")
        and n.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))
    ]

    manifest_info: Dict[str, Any] = {
        "package_name": None,
        "version_name": None,
        "version_code": None,
        "permissions": [],
        "components": [],
    }
    manifest_format = "missing"
    if has_manifest:
        raw_manifest = safe_read_zip_member(zf, zf.getinfo("AndroidManifest.xml"), max_bytes=2 * 1024 * 1024)
        stripped = raw_manifest.lstrip()
        if stripped.startswith(b"<"):
            manifest_format = "plain_xml"
            try:
                manifest_info = _extract_manifest_from_plain_xml(raw_manifest)
            except ET.ParseError:
                manifest_format = "malformed_xml"
        elif len(raw_manifest) >= 4 and struct.unpack_from("<H", raw_manifest, 0)[0] == 0x0003:
            manifest_format = "binary_axml"
            manifest_info = _extract_manifest_from_axml(raw_manifest)
        else:
            manifest_format = "unrecognized"

    permissions: List[str] = manifest_info["permissions"]
    perm_set = set(permissions)
    high_risk_found = [
        {"permission": p, "reason": HIGH_RISK_PERMISSIONS[p]}
        for p in permissions
        if p in HIGH_RISK_PERMISSIONS
    ]

    suspicious_combos: List[str] = []
    if (
        "android.permission.READ_SMS" in perm_set
        or "android.permission.RECEIVE_SMS" in perm_set
    ) and "android.permission.INTERNET" in perm_set:
        suspicious_combos.append(
            "SMS read/intercept combined with Internet permission (OTP theft pattern)."
        )
    if (
        "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_set
        and (
            "android.permission.SYSTEM_ALERT_WINDOW" in perm_set
            or "android.permission.REQUEST_INSTALL_PACKAGES" in perm_set
            or "android.permission.READ_SMS" in perm_set
        )
    ):
        suspicious_combos.append(
            "Accessibility service combined with screen overlay, SMS, or package-install permissions (banking trojan pattern)."
        )
    if (
        "android.permission.REQUEST_INSTALL_PACKAGES" in perm_set
        and "android.permission.INTERNET" in perm_set
    ):
        suspicious_combos.append(
            "App can download and request installation of secondary APK payloads."
        )
    if "android.permission.BIND_DEVICE_ADMIN" in perm_set:
        suspicious_combos.append(
            "Requests Device Administrator privileges (can resist user removal)."
        )

    embedded_urls: Set[str] = set()
    for name in names:
        if name == "AndroidManifest.xml" or (name.startswith("classes") and name.endswith(".dex")):
            try:
                chunk = safe_read_zip_member(zf, zf.getinfo(name), max_bytes=2 * 1024 * 1024)
                for match in URL_BYTES_RE.findall(chunk):
                    decoded = match.decode("ascii", errors="ignore").rstrip(".,;\"'")
                    # Ignore standard Android schema URLs
                    if "schemas.android.com" not in decoded:
                        embedded_urls.add(decoded)
                    if len(embedded_urls) >= 25:
                        break
            except Exception:
                continue

    return {
        "has_manifest": has_manifest,
        "manifest_format": manifest_format,
        "has_dex": has_dex,
        "package_name": manifest_info["package_name"],
        "version_name": manifest_info["version_name"],
        "version_code": manifest_info["version_code"],
        "permissions": permissions,
        "high_risk_permissions": high_risk_found,
        "suspicious_permission_combos": suspicious_combos,
        "components": manifest_info["components"],
        "signed_v1_files": cert_files,
        "is_v1_signed": len(cert_files) > 0,
        "embedded_urls": sorted(embedded_urls),
    }
