"""File ingestion and sampling utilities.

Reads CSV and Excel files safely and returns per-column samples for scanning.
Designed to avoid loading huge files fully into memory when possible.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd


SUPPORTED_EXTENSIONS = {".csv", ".tsv", ".txt", ".xlsx", ".xls"}


@dataclass
class ColumnSample:
    name: str
    dtype: str
    non_null: int
    total: int
    sample_values: List[Any] = field(default_factory=list)
    unique_ratio: float = 0.0
    avg_length: float = 0.0


@dataclass
class TableData:
    name: str  # file or sheet name
    columns: List[ColumnSample]
    row_count: int
    source_file: str
    sheet_name: Optional[str] = None


def _ext(name: str) -> str:
    name = (name or "").lower().strip()
    for ext in SUPPORTED_EXTENSIONS:
        if name.endswith(ext):
            return ext
    # fallback: last dot
    if "." in name:
        return "." + name.rsplit(".", 1)[-1]
    return ""


def _safe_read_csv(source: Any, name: str, max_rows: int, sample_per_column: int) -> pd.DataFrame:
    """Read CSV/TSV with safe defaults. For large files, read only max_rows."""
    ext = _ext(name)
    sep = "\t" if ext == ".tsv" else None  # None lets pandas infer for csv
    # Try utf-8 first, then fallback
    read_kwargs = dict(
        sep=sep,
        nrows=max_rows,
        dtype=str,  # read as strings to preserve patterns (leading zeros, +, etc.)
        keep_default_na=True,
        na_values=["", "NA", "N/A", "null", "None", "nan"],
        on_bad_lines="skip",
        engine="python" if sep is None else None,
    )
    # clean None engine
    read_kwargs = {k: v for k, v in read_kwargs.items() if v is not None}

    def _read(encoding: str) -> pd.DataFrame:
        if hasattr(source, "seek"):
            try:
                source.seek(0)
            except Exception:
                pass
        return pd.read_csv(source, encoding=encoding, **read_kwargs)

    try:
        return _read("utf-8")
    except UnicodeDecodeError:
        return _read("latin-1")
    except Exception:
        # last attempt with defaults
        if hasattr(source, "seek"):
            try:
                source.seek(0)
            except Exception:
                pass
        return pd.read_csv(source, nrows=max_rows, dtype=str, on_bad_lines="skip")


def _safe_read_excel(source: Any, max_rows: int) -> Dict[str, pd.DataFrame]:
    """Read all sheets from an Excel file (capped rows per sheet)."""
    if hasattr(source, "seek"):
        try:
            source.seek(0)
        except Exception:
            pass
    # Read as strings to preserve formatting
    xls = pd.read_excel(source, sheet_name=None, nrows=max_rows, dtype=str)
    # Ensure dict
    if isinstance(xls, pd.DataFrame):
        return {"Sheet1": xls}
    return xls


def _build_column_samples(df: pd.DataFrame, sample_per_column: int) -> List[ColumnSample]:
    cols: List[ColumnSample] = []
    total_rows = len(df)
    for col in df.columns:
        series = df[col]
        # Drop nulls for sampling
        non_null_series = series[~series.isna()]
        non_null_count = int(non_null_series.shape[0])
        # Sample values (prefer diverse sample: head + random tail)
        if non_null_count <= sample_per_column:
            sample_vals = non_null_series.astype(str).tolist()
        else:
            head_n = max(1, sample_per_column // 2)
            tail_n = sample_per_column - head_n
            head = non_null_series.head(head_n).astype(str).tolist()
            # random sample from rest for diversity
            rest = non_null_series.iloc[head_n:]
            if len(rest) > tail_n:
                rand = rest.sample(n=tail_n, random_state=42).astype(str).tolist()
            else:
                rand = rest.astype(str).tolist()
            sample_vals = head + rand

        # Stats
        try:
            unique_ratio = float(non_null_series.nunique() / max(1, non_null_count))
        except Exception:
            unique_ratio = 0.0
        try:
            avg_len = float(non_null_series.astype(str).map(len).mean()) if non_null_count else 0.0
        except Exception:
            avg_len = 0.0

        cols.append(
            ColumnSample(
                name=str(col),
                dtype=str(series.dtype),
                non_null=non_null_count,
                total=total_rows,
                sample_values=sample_vals,
                unique_ratio=round(unique_ratio, 4),
                avg_length=round(avg_len, 2),
            )
        )
    return cols


def read_tabular_file(
    source: Any,
    filename: str,
    max_rows: int = 5000,
    sample_per_column: int = 200,
) -> List[TableData]:
    """Read a CSV/Excel file and return a list of TableData (one per sheet).

    Args:
        source: file path, bytes, BytesIO, or file-like object.
        filename: original filename (used to detect type).
        max_rows: maximum rows to read per sheet/table (safety cap).
        sample_per_column: number of sample values to keep per column.
    """
    ext = _ext(filename)
    tables: List[TableData] = []

    if ext in {".csv", ".tsv", ".txt"}:
        df = _safe_read_csv(source, filename, max_rows=max_rows, sample_per_column=sample_per_column)
        cols = _build_column_samples(df, sample_per_column)
        tables.append(TableData(name=filename, columns=cols, row_count=len(df), source_file=filename))
        return tables

    if ext in {".xlsx", ".xls"}:
        sheets = _safe_read_excel(source, max_rows=max_rows)
        for sheet_name, df in sheets.items():
            cols = _build_column_samples(df, sample_per_column)
            tables.append(
                TableData(
                    name=f"{filename} :: {sheet_name}",
                    columns=cols,
                    row_count=len(df),
                    source_file=filename,
                    sheet_name=sheet_name,
                )
            )
        return tables

    raise ValueError(f"Unsupported file type: '{ext}'. Supported: {sorted(SUPPORTED_EXTENSIONS)}")


def load_full_dataframe(source: Any, filename: str, sheet_name: Optional[str] = None) -> pd.DataFrame:
    """Load a full dataframe for export/redaction. Use with care on large files."""
    ext = _ext(filename)
    if ext in {".csv", ".tsv", ".txt"}:
        sep = "\t" if ext == ".tsv" else None
        if hasattr(source, "seek"):
            try:
                source.seek(0)
            except Exception:
                pass
        kwargs = dict(dtype=str, keep_default_na=False, on_bad_lines="skip")
        if sep is not None:
            kwargs["sep"] = sep
            return pd.read_csv(source, **kwargs)
        # infer
        try:
            if hasattr(source, "seek"):
                source.seek(0)
            return pd.read_csv(source, encoding="utf-8", engine="python", **kwargs)
        except UnicodeDecodeError:
            if hasattr(source, "seek"):
                source.seek(0)
            return pd.read_csv(source, encoding="latin-1", engine="python", **kwargs)

    if ext in {".xlsx", ".xls"}:
        if hasattr(source, "seek"):
            try:
                source.seek(0)
            except Exception:
                pass
        return pd.read_excel(source, sheet_name=sheet_name or 0, dtype=str)

    raise ValueError(f"Unsupported file type: '{ext}'")


def summarize_table(table: TableData) -> Dict[str, Any]:
    return {
        "name": table.name,
        "source_file": table.source_file,
        "sheet_name": table.sheet_name,
        "row_count": table.row_count,
        "column_count": len(table.columns),
        "columns": [c.name for c in table.columns],
    }
