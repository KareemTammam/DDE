"""Core scanning orchestration.

Combines rule-based detection and ML model prediction per column,
then computes a risk score and recommended action.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from ingest import ColumnSample, TableData
from model import PiiColumnModel, load_model
from rules import RuleMatch, mask_example, mask_value, scan_values

SEVERITY_WEIGHT = {"high": 1.0, "medium": 0.6, "low": 0.3}


@dataclass
class ColumnFinding:
    column: str
    is_pii: bool
    confidence: float  # 0-1
    risk_level: str  # High / Medium / Low / Safe
    pii_types: List[str]
    rule_matches: List[RuleMatch]
    model_probability: float
    model_signals: List[str]
    recommendation: str
    examples_masked: List[str]
    stats: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "column": self.column,
            "is_pii": self.is_pii,
            "confidence": round(self.confidence, 4),
            "risk_level": self.risk_level,
            "pii_types": self.pii_types,
            "model_probability": round(self.model_probability, 4),
            "model_signals": self.model_signals,
            "recommendation": self.recommendation,
            "examples_masked": self.examples_masked,
            "stats": self.stats,
            "rule_matches": [
                {
                    "rule": r.rule,
                    "label": r.label,
                    "severity": r.severity,
                    "matches": r.matches,
                    "total": r.total,
                    "ratio": round(r.ratio, 4),
                    "examples_masked": [mask_example(e, r.rule) for e in r.examples_masked],
                }
                for r in self.rule_matches
            ],
        }


@dataclass
class TableScanResult:
    table_name: str
    source_file: str
    sheet_name: Optional[str]
    row_count: int
    column_count: int
    risk_score: int  # 0-100
    risk_level: str
    findings: List[ColumnFinding]
    pii_columns: List[str]
    safe_columns: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "table_name": self.table_name,
            "source_file": self.source_file,
            "sheet_name": self.sheet_name,
            "row_count": self.row_count,
            "column_count": self.column_count,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "pii_columns": self.pii_columns,
            "safe_columns": self.safe_columns,
            "findings": [f.to_dict() for f in self.findings],
        }


def _risk_level_from_score(score: int) -> str:
    if score >= 70:
        return "High"
    if score >= 35:
        return "Medium"
    if score > 0:
        return "Low"
    return "Safe"


def _column_risk_level(is_pii: bool, confidence: float, rule_matches: List[RuleMatch]) -> str:
    if not is_pii:
        return "Safe"
    has_high = any(r.severity == "high" and r.ratio >= 0.05 for r in rule_matches)
    if has_high or confidence >= 0.8:
        return "High"
    if confidence >= 0.5:
        return "Medium"
    return "Low"


def _recommendation(finding: ColumnFinding) -> str:
    if not finding.is_pii:
        return "No action needed."
    types = set(finding.pii_types)
    if "secret" in types or "credit_card" in types or "egyptian_national_id" in types or "ssn" in types or "iban" in types:
        return "REDACT or DROP before sharing. High-sensitivity data."
    if "email" in types or "phone" in types:
        return "Mask or hash before sharing. Consider keeping only domain/last digits if needed."
    if "ipv4" in types:
        return "Review context; mask or drop if it identifies individuals."
    return "Review and mask before sharing."


def scan_column(col: ColumnSample, model: PiiColumnModel) -> ColumnFinding:
    values = col.sample_values
    rule_matches = scan_values(values)
    pred = model.predict(col.name, values)

    # Combine rule + model
    rule_score = 0.0
    for r in rule_matches:
        weight = SEVERITY_WEIGHT.get(r.severity, 0.3)
        # ratio-driven score with a floor when there are matches
        rule_score = max(rule_score, weight * min(1.0, 0.4 + r.ratio * 1.2))
        if r.matches >= 3 and r.ratio >= 0.2:
            rule_score = max(rule_score, weight)

    model_score = pred.pii_probability
    # Rules are authoritative for clear matches; model helps for ambiguous/name-based PII (e.g. names/addresses)
    if rule_score >= 0.6:
        confidence = max(rule_score, model_score * 0.9)
        is_pii = True
    elif rule_score > 0:
        confidence = 0.55 * rule_score + 0.45 * model_score
        is_pii = confidence >= 0.45
    else:
        confidence = model_score * 0.85  # without rule hits, be slightly conservative
        is_pii = model_score >= 0.6

    confidence = float(max(0.0, min(1.0, confidence)))
    pii_types = [r.rule for r in rule_matches]
    # If model says PII but no rule type, label as 'possible_pii'
    if is_pii and not pii_types:
        pii_types = ["possible_pii"]

    # Masked examples (only from rule matches; never show raw)
    examples_masked: List[str] = []
    for r in rule_matches[:3]:
        for ex in r.examples_masked[:2]:
            masked = mask_example(ex, r.rule)
            if masked not in examples_masked:
                examples_masked.append(masked)
            if len(examples_masked) >= 5:
                break
        if len(examples_masked) >= 5:
            break

    risk_level = _column_risk_level(is_pii, confidence, rule_matches)

    finding = ColumnFinding(
        column=col.name,
        is_pii=is_pii,
        confidence=confidence,
        risk_level=risk_level,
        pii_types=pii_types,
        rule_matches=rule_matches,
        model_probability=pred.pii_probability,
        model_signals=pred.top_signals,
        recommendation="",
        examples_masked=examples_masked,
        stats={
            "dtype": col.dtype,
            "non_null": col.non_null,
            "total": col.total,
            "unique_ratio": col.unique_ratio,
            "avg_length": col.avg_length,
        },
    )
    finding.recommendation = _recommendation(finding)
    return finding


def compute_table_risk(findings: List[ColumnFinding]) -> int:
    if not findings:
        return 0
    # Score based on highest-risk columns plus breadth
    col_scores = []
    for f in findings:
        if not f.is_pii:
            col_scores.append(0.0)
            continue
        base = f.confidence * 100
        # boost for high-severity rule types
        if any(t in {"secret", "credit_card", "egyptian_national_id", "ssn", "iban"} for t in f.pii_types):
            base = max(base, 85)
        elif any(t in {"email", "phone"} for t in f.pii_types):
            base = max(base, 70)
        col_scores.append(min(100.0, base))

    max_score = max(col_scores) if col_scores else 0.0
    pii_count = sum(1 for f in findings if f.is_pii)
    breadth = min(20.0, pii_count * 5.0)  # more PII columns -> higher risk
    # combine: mostly driven by worst column, plus breadth
    score = 0.8 * max_score + 0.2 * min(100.0, (sum(col_scores) / max(1, len(col_scores))) + breadth)
    # if any critical type exists, floor at 70
    critical = {"secret", "credit_card", "egyptian_national_id", "ssn", "iban", "password"}
    if any(any(t in critical for t in f.pii_types) for f in findings):
        score = max(score, 70.0)
    return int(round(max(0.0, min(100.0, score))))


def scan_table(table: TableData, model: Optional[PiiColumnModel] = None) -> TableScanResult:
    model = model or load_model()
    findings: List[ColumnFinding] = []
    for col in table.columns:
        findings.append(scan_column(col, model))

    # Sort: risky first
    level_order = {"High": 0, "Medium": 1, "Low": 2, "Safe": 3}
    findings.sort(key=lambda f: (level_order.get(f.risk_level, 9), -f.confidence, f.column))

    risk_score = compute_table_risk(findings)
    pii_columns = [f.column for f in findings if f.is_pii]
    safe_columns = [f.column for f in findings if not f.is_pii]

    return TableScanResult(
        table_name=table.name,
        source_file=table.source_file,
        sheet_name=table.sheet_name,
        row_count=table.row_count,
        column_count=len(table.columns),
        risk_score=risk_score,
        risk_level=_risk_level_from_score(risk_score),
        findings=findings,
        pii_columns=pii_columns,
        safe_columns=safe_columns,
    )


def scan_tables(tables: Sequence[TableData], model: Optional[PiiColumnModel] = None) -> List[TableScanResult]:
    model = model or load_model()
    return [scan_table(t, model=model) for t in tables]
