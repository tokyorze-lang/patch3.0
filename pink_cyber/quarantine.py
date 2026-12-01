from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .scanner import sha256_file

def quarantine_dir() -> Path:
    root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    folder = root / "PinkCyber" / "Quarantine"
    folder.mkdir(parents=True, exist_ok=True)
    return folder

def _manifest_path() -> Path:
    return quarantine_dir() / "manifest.json"

def _read_manifest():
    try:
        data = json.loads(_manifest_path().read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []

def _write_manifest(items):
    path = _manifest_path()
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, path)

def _is_protected(path: Path) -> bool:
    if os.name != "nt":
        return False
    candidates = [
        Path(os.environ.get("WINDIR", r"C:\Windows")),
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
    ]
    try:
        resolved = path.resolve()
        for root in candidates:
            try:
                resolved.relative_to(root.resolve())
                return True
            except (ValueError, OSError):
                pass
    except OSError:
        return True
    return False

def quarantine_file(raw_path: str | Path) -> dict:
    """Move a selected file into a non-executable quarantine name; never delete it."""
    source = Path(raw_path).expanduser().resolve(strict=True)
    if not source.is_file() or source.is_symlink():
        raise ValueError("O item selecionado não é um arquivo regular.")
    if _is_protected(source):
        raise PermissionError("Arquivo em diretório crítico do Windows/Program Files: isolamento automático bloqueado por segurança.")
    folder = quarantine_dir()
    try:
        source.relative_to(folder.resolve())
        raise ValueError("O arquivo já está na quarentena.")
    except ValueError as exc:
        if "já está" in str(exc):
            raise
    original_hash = sha256_file(source)
    item_id = uuid.uuid4().hex
    stored = folder / f"{item_id}.pinkquarantine"

    # Same-volume rename is atomic. Cross-volume: copy, verify hash, then unlink source.
    try:
        os.replace(source, stored)
    except OSError:
        shutil.copy2(source, stored)
        if sha256_file(stored) != original_hash:
            stored.unlink(missing_ok=True)
            raise IOError("A cópia de quarentena não passou na verificação SHA-256; original preservado.")
        source.unlink()

    record = {
        "id": item_id,
        "original_path": str(source),
        "quarantine_path": str(stored),
        "sha256": original_hash,
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "status": "quarantined"
    }
    items = _read_manifest()
    items.append(record)
    _write_manifest(items)
    return record

def list_quarantined():
    return [item for item in _read_manifest() if item.get("status") == "quarantined"]

def restore_file(item_id: str) -> dict:
    items = _read_manifest()
    record = next((x for x in items if x.get("id") == item_id and x.get("status") == "quarantined"), None)
    if not record:
        raise FileNotFoundError("Item não encontrado na quarentena.")
    stored = Path(record["quarantine_path"])
    original = Path(record["original_path"])
    if not stored.is_file():
        raise FileNotFoundError("O arquivo isolado não foi encontrado.")
    if original.exists():
        raise FileExistsError("O caminho original já está ocupado. Renomeie ou mova o arquivo existente antes de restaurar.")
    original.parent.mkdir(parents=True, exist_ok=True)
    if sha256_file(stored) != record["sha256"]:
        raise IOError("SHA-256 divergente. Restauração bloqueada para preservar a integridade.")
    try:
        os.replace(stored, original)
    except OSError:
        shutil.copy2(stored, original)
        if sha256_file(original) != record["sha256"]:
            original.unlink(missing_ok=True)
            raise IOError("Falha na verificação da restauração; arquivo em quarentena preservado.")
        stored.unlink()
    record["status"] = "restored"
    record["restored_at"] = datetime.now(timezone.utc).isoformat()
    _write_manifest(items)
    return record
