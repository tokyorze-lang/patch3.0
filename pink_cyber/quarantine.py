
from __future__ import annotations

import json
import os
import shutil
import uuid

from datetime import datetime, timezone
from pathlib import Path

from .scanner import sha256_file


def quarantine_dir() -> Path:
    root = Path(
        os.environ.get(
            "LOCALAPPDATA",
            Path.home() / "AppData" / "Local"
        )
    )

    folder = root / "PinkCyber" / "Quarantine"
    folder.mkdir(parents=True, exist_ok=True)

    return folder.resolve()


def _manifest_path() -> Path:
    return quarantine_dir() / "manifest.json"


def _read_manifest() -> list:
    path = _manifest_path()

    if not path.exists():
        return []

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise IOError(
            "Não foi possível ler o histórico da quarentena. "
            "Nenhuma alteração foi realizada."
        ) from exc

    if not isinstance(data, list):
        raise IOError("O histórico da quarentena está inválido.")

    return data


def _write_manifest(items: list) -> None:
    path = _manifest_path()
    temp = path.with_name(
        f"manifest.{uuid.uuid4().hex}.tmp"
    )

    try:
        with temp.open("w", encoding="utf-8") as stream:
            json.dump(
                items,
                stream,
                indent=2,
                ensure_ascii=False
            )
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temp, path)

    finally:
        temp.unlink(missing_ok=True)


def _is_protected(path: Path) -> bool:
    if os.name != "nt":
        return False

    candidates = [
        Path(os.environ.get("WINDIR", r"C:\Windows")),
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
        Path(os.environ.get(
            "ProgramFiles(x86)",
            r"C:\Program Files (x86)"
        )),
    ]

    try:
        resolved = path.resolve(strict=True)

        for root in candidates:
            try:
                resolved.relative_to(root.resolve())
                return True
            except ValueError:
                continue

    except OSError:
        return True

    return False


def _is_inside(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
        return True
    except ValueError:
        return False


def _find_record(items: list, item_id: str):
    return next(
        (
            item for item in items
            if item.get("id") == item_id
            and item.get("status") == "quarantined"
        ),
        None
    )


def quarantine_file(raw_path: str | Path) -> dict:
    """
    Isola um arquivo selecionado.
    Nunca apaga o arquivo sem antes verificar a cópia.
    """

    source_input = Path(raw_path).expanduser()

    if source_input.is_symlink():
        raise ValueError(
            "Links simbólicos não podem ser enviados à quarentena."
        )

    source = source_input.resolve(strict=True)

    if not source.is_file():
        raise ValueError(
            "O item selecionado não é um arquivo regular."
        )

    if _is_protected(source):
        raise PermissionError(
            "Arquivo em diretório crítico do Windows. "
            "Isolamento bloqueado por segurança."
        )

    folder = quarantine_dir()

    if _is_inside(source, folder):
        raise ValueError(
            "O arquivo já está na quarentena."
        )

    original_hash = sha256_file(source)

    item_id = uuid.uuid4().hex
    stored = folder / f"{item_id}.pinkquarantine"

    record = {
        "id": item_id,
        "original_path": str(source),
        "quarantine_path": str(stored),
        "sha256": original_hash,
        "quarantined_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "status": "quarantined"
    }

    items = _read_manifest()

    # Primeiro tenta movimentação no mesmo volume.
    try:
        os.replace(source, stored)

        try:
            if sha256_file(stored) != original_hash:
                raise IOError(
                    "A verificação SHA-256 da quarentena falhou."
                )

            items.append(record)
            _write_manifest(items)

        except Exception:
            # Se o registro falhar, tenta devolver o original.
            if stored.exists() and not source.exists():
                os.replace(stored, source)
            raise

    except OSError:
        # Alternativa para volumes diferentes.
        if stored.exists():
            raise

        shutil.copy2(source, stored)

        if sha256_file(stored) != original_hash:
            stored.unlink(missing_ok=True)

            raise IOError(
                "A cópia não passou na verificação SHA-256. "
                "O arquivo original foi preservado."
            )

        items.append(record)

        try:
            # Registra antes de remover o original.
            _write_manifest(items)

        except Exception:
            stored.unlink(missing_ok=True)
            raise

        try:
            source.unlink()

        except OSError:
            # A cópia permanece registrada na quarentena.
            record["status"] = "copy_only"
            record["warning"] = (
                "A cópia foi criada, mas o original não foi removido."
            )

            _write_manifest(items)
            raise

    return record


def list_quarantined() -> list:
    return [
        item for item in _read_manifest()
        if item.get("status") == "quarantined"
    ]


def restore_file(item_id: str) -> dict:
    """
    Restaura um arquivo somente após conferir seu SHA-256.
    Não sobrescreve arquivos existentes.
    """

    items = _read_manifest()
    record = _find_record(items, item_id)

    if not record:
        raise FileNotFoundError(
            "Item não encontrado na quarentena."
        )

    stored = Path(record["quarantine_path"])
    original = Path(record["original_path"])

    if not stored.is_file():
        raise FileNotFoundError(
            "O arquivo isolado não foi encontrado."
        )

    if original.exists():
        raise FileExistsError(
            "O caminho original já está ocupado. "
            "Mova ou renomeie o arquivo existente antes de restaurar."
        )

    if sha256_file(stored) != record["sha256"]:
        raise IOError(
            "SHA-256 divergente. Restauração bloqueada."
        )

    original.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Copia primeiro para permitir verificação antes de remover
    # a cópia que está na quarentena.
    shutil.copy2(stored, original)

    if sha256_file(original) != record["sha256"]:
        original.unlink(missing_ok=True)

        raise IOError(
            "A restauração falhou na verificação SHA-256."
        )

    record["status"] = "restored"
    record["restored_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    try:
        _write_manifest(items)

    except Exception:
        original.unlink(missing_ok=True)
        raise

    stored.unlink(missing_ok=True)

    return record
