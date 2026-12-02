
from __future__ import annotations

from pathlib import Path
import hashlib
import json
import math
import re
import struct
import time
import sys
import zipfile
import os
import ctypes

try:
    import yara
    YARA_AVAILABLE = True
except Exception:
    yara = None
    YARA_AVAILABLE = False

if getattr(sys, "frozen", False):
    RESOURCE_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    RULES_DIR = RESOURCE_ROOT / "pink_cyber" / "rules"
    SIGNATURES_DIR = RESOURCE_ROOT / "pink_cyber" / "signatures"
else:
    RESOURCE_ROOT = Path(__file__).resolve().parent
    RULES_DIR = RESOURCE_ROOT / "rules"
    SIGNATURES_DIR = RESOURCE_ROOT / "signatures"

HASH_DATABASE = SIGNATURES_DIR / "sha256.json"
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_YARA_SECONDS = 8

SUSPICIOUS_SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf"
}
EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".com", ".sys"}
SCRIPT_EXTENSIONS = SUSPICIOUS_SCRIPT_EXTENSIONS | {".hta"}

KNOWN_MAGIC = {
    ".pdf": (b"%PDF-",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ".exe": (b"MZ",),
    ".dll": (b"MZ",),
    ".scr": (b"MZ",),
    ".doc": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".xls": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".ppt": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _alert(severity: str, kind: str, message: str, evidence=None):
    item = {
        "severity": severity,
        "type": kind,
        "message": message
    }
    if evidence:
        item["evidence"] = evidence
    return item


def _load_hash_database():
    try:
        data = json.loads(HASH_DATABASE.read_text(encoding="utf-8"))
        values = data.get("blocked_sha256", [])
        return {
            str(value).lower()
            for value in values
            if re.fullmatch(r"[0-9a-fA-F]{64}", str(value))
        }
    except (OSError, ValueError, TypeError):
        return set()


def load_rules():
    if not YARA_AVAILABLE:
        return None

    rule_files = sorted(
        list(RULES_DIR.glob("*.yar")) +
        list(RULES_DIR.glob("*.yara"))
    )

    if not rule_files:
        return None

    sources = {
        f"rule_{index}": str(rule)
        for index, rule in enumerate(rule_files)
    }

    return yara.compile(filepaths=sources)


def _read_prefix(path: Path, size=4096):
    with path.open("rb") as stream:
        return stream.read(size)


def _check_extension_magic(path: Path, prefix: bytes, alerts: list):
    suffix = path.suffix.lower()
    expected = KNOWN_MAGIC.get(suffix)

    if expected and prefix and not any(
        prefix.startswith(magic) for magic in expected
    ):
        alerts.append(_alert(
            "medium",
            "extension_content_mismatch",
            "O conteúdo não corresponde à assinatura esperada para esta extensão. Confirme a origem antes de abrir.",
            {"extension": suffix}
        ))


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0

    counts = [0] * 256

    for byte in data:
        counts[byte] += 1

    length = len(data)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts if count
    )


def _check_pe_sections(path: Path, alerts: list):
    """Inspeção estática PE. Nenhum código do arquivo é executado."""
    try:
        with path.open("rb") as stream:
            header = stream.read(1024 * 1024)

        if len(header) < 0x40 or header[:2] != b"MZ":
            return

        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]

        if (
            pe_offset + 24 > len(header)
            or header[pe_offset:pe_offset + 4] != b"PE\0\0"
        ):
            return

        section_count = struct.unpack_from(
            "<H", header, pe_offset + 6
        )[0]

        optional_size = struct.unpack_from(
            "<H", header, pe_offset + 20
        )[0]

        section_table = pe_offset + 24 + optional_size
        suspicious_names = []
        high_entropy = []

        for index in range(min(section_count, 96)):
            offset = section_table + index * 40

            if offset + 40 > len(header):
                break

            raw_name = header[offset:offset + 8].split(b"\0", 1)[0]
            name = raw_name.decode("ascii", errors="replace")

            raw_size = struct.unpack_from("<I", header, offset + 16)[0]
            raw_ptr = struct.unpack_from("<I", header, offset + 20)[0]

            if name.upper().startswith(("UPX", ".UPX")):
                suspicious_names.append(name)

            if 0 < raw_size <= 16 * 1024 * 1024:
                if raw_ptr < path.stat().st_size:
                    with path.open("rb") as stream:
                        stream.seek(raw_ptr)
                        section_data = stream.read(
                            min(raw_size, 256 * 1024)
                        )

                    if (
                        len(section_data) >= 4096
                        and _entropy(section_data) >= 7.35
                    ):
                        high_entropy.append(name or f"section_{index}")

        if suspicious_names:
            alerts.append(_alert(
                "info",
                "packed_section_name",
                "O executável contém nomes de seção associados a empacotadores. Isso não comprova atividade maliciosa.",
                {"sections": suspicious_names}
            ))

        if high_entropy:
            alerts.append(_alert(
                "low",
                "high_entropy_section",
                "Uma ou mais seções têm alta entropia; compactação ou empacotamento legítimo também pode causar isso.",
                {"sections": high_entropy}
            ))

    except (OSError, ValueError, struct.error):
        return


def _check_script_patterns(path: Path, alerts: list):
    if path.suffix.lower() not in SCRIPT_EXTENSIONS:
        return

    try:
        if path.stat().st_size > MAX_SCRIPT_BYTES:
            return

        content = path.read_text(
            encoding="utf-8",
            errors="ignore"
        ).lower()

    except OSError:
        return

    patterns = {
        "powershell_encoded": r"-enc(?:odedcommand)?\s+[a-z0-9+/=]{20,}",
        "download_and_execute": r"(invoke-webrequest|downloadstring|bitsadmin|start-bitstransfer)",
        "hidden_powershell": r"(-windowstyle\s+hidden|-w\s+hidden|createNoWindow)",
        "dynamic_script": r"(fromcharcode|eval\s*\(|wscript\.shell|activexobject)",
        "suspicious_persistence": r"(currentversion\\run|schtasks\s+/create|new-scheduledtask)",
    }

    found = [
        name
        for name, pattern in patterns.items()
        if re.search(pattern, content)
    ]

    strong_combo = (
        "powershell_encoded" in found
        and (
            "download_and_execute" in found
            or "hidden_powershell" in found
        )
    )

    script_combo = (
        "dynamic_script" in found
        and (
            "download_and_execute" in found
            or "suspicious_persistence" in found
        )
    )

    if strong_combo or script_combo:
        alerts.append(_alert(
            "medium",
            "suspicious_script_behavior",
            "O script combina indicadores que merecem revisão manual. A heurística pode gerar falso positivo.",
            {"indicators": found}
        ))


def _check_macro_container(path: Path, alerts: list):
    if path.suffix.lower() not in {".docm", ".xlsm", ".pptm"}:
        return

    try:
        if not zipfile.is_zipfile(path):
            return

        with zipfile.ZipFile(path) as archive:
            has_vba = any(
                name.lower().endswith("vbaproject.bin")
                for name in archive.namelist()
            )

        if has_vba:
            alerts.append(_alert(
                "info",
                "office_macro_present",
                "Documento do Office contém projeto VBA. Macros podem ser legítimas; abra somente se confiar na origem."
            ))

    except (OSError, zipfile.BadZipFile):
        return


def analyze_file(path: Path, compiled_rules=None):
    path = Path(path)
    started = time.time()

    record = {
        "path": str(path.resolve()),
        "size_bytes": None,
        "sha256": None,
        "alerts": [],
        "yara_matches": [],
        "status": "analyzed",
        "detection_modules": []
    }

    try:
        if not path.is_file():
            record["status"] = "skipped_not_file"
            return record

        stat = path.stat()
        record["size_bytes"] = stat.st_size
        record["sha256"] = sha256_file(path)
        record["detection_modules"].append("sha256")

        if record["sha256"].lower() in _load_hash_database():
            record["alerts"].append(_alert(
                "high",
                "local_hash_match",
                "O SHA-256 corresponde a uma entrada da lista local de bloqueio.",
                {"sha256": record["sha256"]}
            ))

        lower_name = path.name.lower()

        if any(
            lower_name.endswith(suffix)
            for suffix in {
                ".pdf.exe", ".jpg.exe", ".png.exe",
                ".doc.exe", ".txt.exe", ".mp4.exe"
            }
        ):
            record["alerts"].append(_alert(
                "medium",
                "double_extension",
                "Nome usa extensão dupla que pode disfarçar um executável; confirme o tipo real do arquivo."
            ))

        if path.suffix.lower() in EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS:
            record["alerts"].append(_alert(
                "info",
                "executable_or_script",
                "Arquivo executável ou script: verifique origem, assinatura digital e contexto."
            ))

        prefix = _read_prefix(path)
        _check_extension_magic(path, prefix, record["alerts"])
        record["detection_modules"].append("file_type")

        if path.suffix.lower() in EXECUTABLE_EXTENSIONS:
            _check_pe_sections(path, record["alerts"])
            record["detection_modules"].append("pe_static")

        _check_script_patterns(path, record["alerts"])
        record["detection_modules"].append("script_heuristics")

        _check_macro_container(path, record["alerts"])
        record["detection_modules"].append("office_macro_check")

        if compiled_rules:
            try:
                matches = compiled_rules.match(
                    str(path),
                    timeout=MAX_YARA_SECONDS
                )

                record["yara_matches"] = [
                    match.rule for match in matches
                ]

                for match in matches:
                    record["alerts"].append(_alert(
                        "high",
                        "yara_match",
                        f"Correspondência com regra YARA: {match.rule}",
                        {"rule": match.rule}
                    ))

                record["detection_modules"].append("yara")

            except Exception as exc:
                record["alerts"].append(_alert(
                    "low",
                    "yara_error",
                    f"Falha ao analisar com YARA: {type(exc).__name__}"
                ))

    except (PermissionError, OSError) as exc:
        record["status"] = "inaccessible"
        record["error"] = type(exc).__name__

    finally:
        record["analysis_seconds"] = round(
            time.time() - started, 4
        )

    return record


def scan_path(target: Path, progress=None):
    target = Path(target).expanduser()
    compiled = load_rules()

    if target.is_file():
        candidates = [target]
    elif target.is_dir():
        candidates = [
            path for path in target.rglob("*")
            if path.is_file()
        ]
    else:
        raise FileNotFoundError(
            f"Caminho não encontrado: {target}"
        )

    records = []
    total = len(candidates)

    for index, path in enumerate(candidates, 1):
        records.append(analyze_file(path, compiled))

        if progress:
            progress(index, total, path)

    return {
        "product": "Pink Cyber",
        "engine_version": "4.0.0",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "engine": {
            "yara_available": YARA_AVAILABLE,
            "yara_rules_loaded": bool(compiled),
            "local_hash_database": HASH_DATABASE.exists(),
            "automatic_remediation": False
        },
        "summary": {
            "files_scanned": len(records),
            "alerts": sum(
                bool(item["alerts"]) for item in records
            ),
            "high": sum(
                any(a["severity"] == "high" for a in item["alerts"])
                for item in records
            ),
            "medium": sum(
                any(a["severity"] == "medium" for a in item["alerts"])
                for item in records
            ),
            "low_or_info": sum(
                any(
                    a["severity"] in {"low", "info"}
                    for a in item["alerts"]
                )
                for item in records
            ),
            "inaccessible": sum(
                item["status"] == "inaccessible"
                for item in records
            )
        },
        "results": records
    }


def _system_scan_roots():
    """Retorna unidades locais fixas e removíveis do Windows."""
    if os.name != "nt":
        return [Path.home()]

    roots = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()

    for index in range(26):
        if bitmask & (1 << index):
            drive = f"{chr(65 + index)}:\\"

            drive_type = ctypes.windll.kernel32.GetDriveTypeW(
                ctypes.c_wchar_p(drive)
            )

            # DRIVE_REMOVABLE=2, DRIVE_FIXED=3.
            if drive_type in (2, 3):
                roots.append(Path(drive))

    return roots or [Path.home()]


def scan_system(progress=None, cancel_event=None):
    """
    Varredura somente de leitura nas unidades locais.
    Não executa arquivos nem altera seu conteúdo.
    """
    compiled = load_rules()
    records = []

    skipped_dirs = {
        "$recycle.bin",
        "system volume information",
        "pinkcyber_quarantine"
    }

    local_appdata = Path(
        os.environ.get(
            "LOCALAPPDATA",
            Path.home() / "AppData" / "Local"
        )
    )

    quarantine_root = (
        local_appdata / "PinkCyber" / "Quarantine"
    ).resolve()

    scanned = 0
    cancelled = False
    roots = _system_scan_roots()

    for root in roots:
        for current, dirs, files in os.walk(
            root,
            topdown=True,
            followlinks=False
        ):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break

            safe_dirs = []

            for dirname in dirs:
                candidate = Path(current) / dirname

                try:
                    if (
                        dirname.lower() in skipped_dirs
                        or candidate.is_symlink()
                    ):
                        continue

                    try:
                        if candidate.resolve() == quarantine_root:
                            continue
                    except OSError:
                        continue

                    # Não entrar em junctions/reparse points.
                    if os.name == "nt":
                        attrs = ctypes.windll.kernel32.GetFileAttributesW(
                            str(candidate)
                        )

                        if attrs != -1 and (attrs & 0x400):
                            continue

                    safe_dirs.append(dirname)

                except OSError:
                    continue

            dirs[:] = safe_dirs

            for filename in files:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    break

                path = Path(current) / filename

                try:
                    if path.is_symlink() or not path.is_file():
                        continue

                    result = analyze_file(path, compiled)
                    records.append(result)
                    scanned += 1

                    if progress and (
                        scanned == 1 or scanned % 10 == 0
                    ):
                        progress(scanned, path)

                except (OSError, PermissionError):
                    continue

            if cancelled:
                break

        if cancelled:
            break

    alert_records = [
        item for item in records
        if item.get("alerts")
    ]

    return {
        "product": "Pink Cyber",
        "engine_version": "4.0.0",
        "scan_type": "full_system",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "scanned_roots": [str(root) for root in roots],
        "cancelled": cancelled,
        "engine": {
            "yara_available": YARA_AVAILABLE,
            "yara_rules_loaded": bool(compiled),
            "local_hash_database": HASH_DATABASE.exists(),
            "automatic_remediation": False
        },
        "summary": {
            "files_scanned": scanned,
            "alerts": len(alert_records),
            "high": sum(
                any(a["severity"] == "high" for a in item["alerts"])
                for item in alert_records
            ),
            "medium": sum(
                any(a["severity"] == "medium" for a in item["alerts"])
                for item in alert_records
            ),
            "low_or_info": sum(
                any(
                    a["severity"] in {"low", "info"}
                    for a in item["alerts"]
                )
                for item in alert_records
            ),
            "inaccessible": sum(
                item["status"] == "inaccessible"
                for item in records
            )
        },
        "results": records
    }
