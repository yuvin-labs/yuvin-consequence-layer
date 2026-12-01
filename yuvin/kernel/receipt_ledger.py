"""Append-only JSONL receipt ledger for governed Yuvin receipts."""
from __future__ import annotations

import hashlib
import json
import threading
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Iterable

from yuvin.kernel.contracts import (
    GOVERNANCE_RECEIPT_SCHEMA_VERSION,
    GovernanceReceiptV1,
)


YUVIN_RECEIPT_LEDGER_SCHEMA_VERSION = "yuvin.governance.receipt_ledger.v1"
_LEDGER_THREAD_LOCK = threading.Lock()


def safe_string(value: Any) -> str:
    try:
        return str(value)
    except Exception as exc:
        return f"<unstringifiable {type(value).__name__}: {type(exc).__name__}>"


def _stable_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _row_hash(receipt: dict[str, Any], prev_hash: str) -> str:
    payload = {"prev_hash": str(prev_hash or ""), "receipt": receipt}
    return hashlib.sha256(_stable_json(payload).encode("utf-8")).hexdigest()


def _row_for_receipt(receipt: GovernanceReceiptV1, prev_hash: str) -> dict[str, Any]:
    receipt_payload = receipt.to_dict()
    row_hash = _row_hash(receipt_payload, prev_hash)
    return {
        "schema_version": YUVIN_RECEIPT_LEDGER_SCHEMA_VERSION,
        "receipt": receipt_payload,
        "integrity": {
            "prev_hash": str(prev_hash or ""),
            "row_hash": row_hash,
        },
    }


def _lock_file(handle: Any) -> None:
    try:
        import msvcrt

        handle.seek(0, 2)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        return
    except Exception:
        pass
    try:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    except Exception:
        return


def _unlock_file(handle: Any) -> None:
    try:
        import msvcrt

        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        return
    except Exception:
        pass
    try:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except Exception:
        return


def _invalid_row_reason(row: dict[str, Any]) -> str:
    if row.get("schema_version") != YUVIN_RECEIPT_LEDGER_SCHEMA_VERSION:
        return "invalid_ledger_schema"
    receipt = row.get("receipt")
    if not isinstance(receipt, dict):
        return "missing_receipt"
    if receipt.get("schema_version") != GOVERNANCE_RECEIPT_SCHEMA_VERSION:
        return "invalid_receipt_schema"
    return ""


def _receipt_from_row(row: dict[str, Any]) -> GovernanceReceiptV1:
    invalid_reason = _invalid_row_reason(row)
    if invalid_reason:
        raise ValueError(invalid_reason)
    receipt = row.get("receipt")
    return GovernanceReceiptV1(**receipt)


def _is_authority_metadata_key(key: Any) -> bool:
    return "authority" in safe_string(key).strip().lower()


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _sanitize_metadata(value: Any) -> Any:
    if _is_scalar(value):
        return value
    if isinstance(value, Mapping):
        return {
            safe_string(key): _sanitize_metadata(item)
            for key, item in value.items()
            if not _is_authority_metadata_key(key)
        }
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_metadata(item) for item in value]
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            converted = to_dict()
        except Exception:
            return safe_string(value)
        if converted is value:
            return safe_string(value)
        if _is_scalar(converted) or isinstance(converted, (Mapping, list, tuple, set)) or callable(
            getattr(converted, "to_dict", None)
        ):
            return _sanitize_metadata(converted)
        return safe_string(converted)
    return safe_string(value)


def _proposal_metadata(proposal: Any) -> Any:
    to_dict = getattr(proposal, "to_dict", None)
    if not callable(to_dict):
        return {}
    try:
        proposal_payload = to_dict()
    except Exception:
        return {}
    if not isinstance(proposal_payload, Mapping):
        return {}
    metadata = proposal_payload.get("metadata", {})
    return metadata if isinstance(metadata, Mapping) else {}


class _GovernanceReceiptLedger:
    """Small bounded in-memory view over an append-only receipt JSONL file."""

    def __init__(self, path: Path | str | None = None, max_records: int = 512) -> None:
        self.path = Path(path) if path is not None else None
        self.max_records = max(1, int(max_records or 512))
        self.corrupt_line_count = 0
        self._records: list[GovernanceReceiptV1] = []
        self._last_hash = ""

    def _remember(self, receipts: Iterable[GovernanceReceiptV1]) -> None:
        self._records.extend(receipts)
        if len(self._records) > self.max_records:
            self._records = self._records[-self.max_records :]

    def _scan_tail_hash(self) -> str:
        if self.path is None or not self.path.exists():
            return self._last_hash
        last_hash = ""
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            integrity = row.get("integrity") if isinstance(row, dict) else None
            if isinstance(integrity, dict) and isinstance(integrity.get("row_hash"), str):
                last_hash = integrity["row_hash"]
        return last_hash

    def append(self, receipt: GovernanceReceiptV1) -> GovernanceReceiptV1:
        if not isinstance(receipt, GovernanceReceiptV1):
            if hasattr(receipt, "to_dict"):
                receipt = GovernanceReceiptV1(**receipt.to_dict())
            elif isinstance(receipt, Mapping):
                receipt = GovernanceReceiptV1(**dict(receipt))
            else:
                raise TypeError(
                    "_GovernanceReceiptLedger.append requires a GovernanceReceiptV1."
                )
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = self.path.with_suffix(self.path.suffix + ".lock")
            with _LEDGER_THREAD_LOCK:
                with lock_path.open("a+b") as lock_handle:
                    _lock_file(lock_handle)
                    try:
                        prev_hash = self._scan_tail_hash()
                        row = _row_for_receipt(receipt, prev_hash)
                        with self.path.open("a", encoding="utf-8") as handle:
                            handle.write(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
                            handle.write("\n")
                        self._last_hash = row["integrity"]["row_hash"]
                    finally:
                        _unlock_file(lock_handle)
        else:
            prev_hash = self._last_hash
            row = _row_for_receipt(receipt, prev_hash)
            self._last_hash = row["integrity"]["row_hash"]
        self._remember([receipt])
        return receipt

    def append_many(
        self,
        receipts: Iterable[GovernanceReceiptV1],
    ) -> tuple[GovernanceReceiptV1, ...]:
        appended = []
        for receipt in receipts or ():
            appended.append(self.append(receipt))
        return tuple(appended)

    def load(self) -> tuple[GovernanceReceiptV1, ...]:
        self.corrupt_line_count = 0
        loaded: list[GovernanceReceiptV1] = []
        last_hash = ""
        if self.path is None or not self.path.exists():
            return tuple(self._records)
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("ledger row must be an object")
                receipt = _receipt_from_row(row)
            except (json.JSONDecodeError, TypeError, ValueError):
                self.corrupt_line_count += 1
                continue
            loaded.append(receipt)
            integrity = row.get("integrity")
            if isinstance(integrity, dict) and isinstance(integrity.get("row_hash"), str):
                last_hash = integrity["row_hash"]
        self._last_hash = last_hash
        self._records = loaded[-self.max_records :]
        return tuple(loaded)

    def records(self) -> tuple[GovernanceReceiptV1, ...]:
        return tuple(self._records)

    def recent(self, n: int = 10) -> tuple[GovernanceReceiptV1, ...]:
        count = max(0, int(n or 0))
        if count == 0:
            return ()
        return tuple(self._records[-count:])

    def summary(self) -> dict[str, Any]:
        records = self.load() if self.path is not None and self.path.exists() else self.records()
        by_type = Counter(receipt.receipt_type for receipt in records)
        return {
            "schema_version": YUVIN_RECEIPT_LEDGER_SCHEMA_VERSION,
            "receipt_count": len(records),
            "by_type": dict(by_type),
            "corrupt_line_count": self.corrupt_line_count,
            "last_row_hash": self._last_hash,
        }

    def verify_all(self) -> dict[str, Any]:
        corrupt_line_count = 0
        invalid_rows: list[dict[str, Any]] = []
        mismatches: list[dict[str, Any]] = []
        verified_count = 0
        prev_hash = ""
        if self.path is None or not self.path.exists():
            return {
                "ok": True,
                "verified_count": len(self._records),
                "corrupt_line_count": 0,
                "invalid_rows": [],
                "mismatches": [],
            }
        for line_number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                receipt = row["receipt"]
                integrity = row["integrity"]
                invalid_reason = _invalid_row_reason(row)
                if invalid_reason:
                    invalid_rows.append({"line": line_number, "reason": invalid_reason})
                expected_hash = _row_hash(receipt, prev_hash)
                if integrity.get("prev_hash") != prev_hash or integrity.get("row_hash") != expected_hash:
                    mismatches.append({"line": line_number, "reason": "integrity_mismatch"})
                prev_hash = safe_string(integrity.get("row_hash") or "")
                verified_count += 1
            except (json.JSONDecodeError, KeyError, TypeError):
                corrupt_line_count += 1
        return {
            "ok": not invalid_rows and not mismatches and corrupt_line_count == 0,
            "verified_count": verified_count,
            "corrupt_line_count": corrupt_line_count,
            "invalid_rows": invalid_rows,
            "mismatches": mismatches,
        }


def append_receipts(
    path: Path | str,
    receipts: Iterable[GovernanceReceiptV1],
) -> tuple[GovernanceReceiptV1, ...]:
    return _GovernanceReceiptLedger(path).append_many(receipts)


def load_receipts(path: Path | str) -> tuple[GovernanceReceiptV1, ...]:
    return _GovernanceReceiptLedger(path).load()


def append_receipt_idempotent(
    path: Path | str,
    receipt: GovernanceReceiptV1,
) -> dict[str, Any]:
    """Append a receipt unless the same stable receipt already exists.

    A same-ID/same-payload replay is treated as success. A same-ID/different
    payload is a semantic outbox conflict and must fail closed.
    """
    if not isinstance(receipt, GovernanceReceiptV1):
        if hasattr(receipt, "to_dict"):
            receipt = GovernanceReceiptV1(**receipt.to_dict())
        elif isinstance(receipt, Mapping):
            receipt = GovernanceReceiptV1(**dict(receipt))
        else:
            raise TypeError("append_receipt_idempotent requires a GovernanceReceiptV1")
    ledger = _GovernanceReceiptLedger(path)
    target = receipt.to_dict()
    matches = [item for item in ledger.load() if item.receipt_id == receipt.receipt_id]
    if matches:
        for existing in matches:
            if existing.to_dict() != target:
                raise ValueError(f"receipt_id payload conflict: {receipt.receipt_id}")
        return {
            "receipt": receipt,
            "appended": False,
            "idempotent_replay": True,
        }
    ledger.append(receipt)
    return {
        "receipt": receipt,
        "appended": True,
        "idempotent_replay": False,
    }


def receipt_from_proposal(proposal: Any, process_id: str) -> GovernanceReceiptV1:
    proposal_metadata = _proposal_metadata(proposal)
    payload = {
        "proposal_id": safe_string(getattr(proposal, "proposal_id", "")),
        "source_organ": safe_string(getattr(proposal, "source_organ", "")),
        "proposal_type": safe_string(getattr(proposal, "proposal_type", "")),
        "authority": "proposal",
        "is_truth_authority": False,
        "confidence": float(getattr(proposal, "confidence", 0.0) or 0.0),
        "metadata": _sanitize_metadata(proposal_metadata),
    }
    return GovernanceReceiptV1(
        receipt_id=f"{process_id}:{payload['proposal_id']}:organ_proposal",
        process_id=safe_string(process_id),
        receipt_type="organ_proposal",
        message="Proposal persisted for governed replay.",
        subject_id=payload["proposal_id"],
        payload=payload,
    )


def receipt_from_decision(decision: Any, process_id: str) -> GovernanceReceiptV1:
    payload = {
        "decision_id": safe_string(getattr(decision, "decision_id", "")),
        "status": safe_string(getattr(decision, "status", "")),
        "reason": safe_string(getattr(decision, "reason", "")),
    }
    return GovernanceReceiptV1(
        receipt_id=safe_string(getattr(decision, "receipt_id", "")),
        process_id=safe_string(process_id),
        receipt_type="kernel_decision",
        message="Kernel decision persisted for governed replay.",
        subject_id=safe_string(getattr(decision, "proposal_id", "")),
        payload=payload,
    )


__all__ = [
    "YUVIN_RECEIPT_LEDGER_SCHEMA_VERSION",
    "append_receipt_idempotent",
    "append_receipts",
    "load_receipts",
    "receipt_from_decision",
    "receipt_from_proposal",
]
