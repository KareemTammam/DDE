"""Reporting and redaction/export utilities."""

from __future__ import annotations

import hashlib
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

import pandas as pd

from rules import _is_null, _to_text, mask_value
from scanner import TableScanResult


def build_report(results: Sequence[TableScanResult], source_name: str = "") -> Dict[str, Any]:
    total_columns = sum(r.column_count for r in results)
    total_pii = sum(len(r.pii_columns) for r in results)
    overall_score = max((r.risk_score for r in results), default=0)
    overall_level = "Safe"
    for level in ["High", "Medium", "Low"]:
        if any(r.risk_level == level for r in results):
            overall_level = level
            break

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source_name,
        "overall_risk_score": overall_score,
        "overall_risk_level": overall_level,
        "tables_scanned": len(results),
        "total_columns": total_columns,
        "total_pii_columns": total_pii,
        "tables": [r.to_dict() for r in results],
    }


def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


def _hash_value(value: Any, salt: str) -> str:
    if _is_null(value):
        return ""
    raw = (salt + "::" + _to_text(value)).encode("utf-8", errors="ignore")
    return "sha256:" + hashlib.sha256(raw).hexdigest()[:16]


def redact_dataframe(
    df: pd.DataFrame,
    pii_columns: Dict[str, List[str]],
    mode: str = "mask",
    salt: str = "pii-leak-scanner",
) -> pd.DataFrame:
    """Return a redacted copy of df.

    Args:
        df: original dataframe
        pii_columns: mapping of column_name -> list of detected rule names
        mode: 'mask' or 'hash'
        salt: salt used for hashing mode
    """
    out = df.copy()
    for col, rule_names in pii_columns.items():
        if col not in out.columns:
            continue
        if mode == "hash":
            out[col] = out[col].map(lambda v, s=salt: _hash_value(v, s))
        else:
            out[col] = out[col].map(lambda v, rn=rule_names: mask_value(v, rn))
    return out


def dataframe_to_csv_bytes(df: pd.DataFrame) -> bytes:
    buf = io.StringIO()
    df.to_csv(buf, index=False)
    return buf.getvalue().encode("utf-8-sig")


def dataframe_to_excel_bytes(df: pd.DataFrame, sheet_name: str = "Redacted") -> bytes:
    buf = io.BytesIO()
    # sheet name limit 31 chars
    safe_name = (sheet_name or "Redacted")[:31]
    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name=safe_name)
    return buf.getvalue()


def summarize_findings_for_display(result: TableScanResult) -> List[Dict[str, Any]]:
    rows = []
    for f in result.findings:
        rows.append(
            {
                "Column": f.column,
                "Risk": f.risk_level,
                "PII?": "Yes" if f.is_pii else "No",
                "Confidence": f"{f.confidence:.0%}",
                "Detected Types": ", ".join(f.pii_types) if f.pii_types else "-",
                "Recommendation": f.recommendation,
                "Masked Examples": " | ".join(f.examples_masked) if f.examples_masked else "-",
            }
        )
    return rows


def findings_to_csv_bytes(result: TableScanResult) -> bytes:
    rows = []
    for f in result.findings:
        rows.append(
            {
                "column": f.column,
                "risk_level": f.risk_level,
                "is_pii": f.is_pii,
                "confidence": f.confidence,
                "pii_types": ";".join(f.pii_types),
                "recommendation": f.recommendation,
                "masked_examples": " | ".join(f.examples_masked),
                "model_probability": f.model_probability,
                "model_signals": "; ".join(f.model_signals),
            }
        )
    df = pd.DataFrame(rows)
    return dataframe_to_csv_bytes(df)
