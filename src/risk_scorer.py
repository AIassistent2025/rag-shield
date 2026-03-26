"""Risk scorer: combines injection and anomaly signals into a 0-100 score."""

from dataclasses import dataclass, field

from src.anomaly import AnomalyResult
from src.scanner import InjectionMatch, ScanResult

_SEVERITY_BASE: dict[str, int] = {
    "CRITICAL": 80,
    "HIGH": 60,
    "MEDIUM": 35,
    "LOW": 15,
    "NONE": 0,
}


@dataclass
class ChunkRiskReport:
    chunk_index: int
    chunk_preview: str          # first 120 chars
    risk_score: int             # 0–100
    risk_level: str             # SAFE / LOW / MEDIUM / HIGH / CRITICAL
    injection_findings: list[InjectionMatch] = field(default_factory=list)
    anomaly_result: AnomalyResult | None = None
    recommendations: list[str] = field(default_factory=list)


def _risk_level(score: int) -> str:
    if score == 0:
        return "SAFE"
    if score < 20:
        return "LOW"
    if score < 50:
        return "MEDIUM"
    if score < 80:
        return "HIGH"
    return "CRITICAL"


def score_chunk(
    chunk_index: int,
    scan_result: ScanResult,
    anomaly_result: AnomalyResult | None = None,
) -> ChunkRiskReport:
    """Compute a risk score for one chunk."""
    score = 0
    recommendations: list[str] = []

    # --- Injection signal ---
    if scan_result.injections:
        base = max(_SEVERITY_BASE[i.severity] for i in scan_result.injections)
        bonus = min(len(scan_result.injections) - 1, 4) * 5
        score += base + bonus
        types = {i.pattern_type for i in scan_result.injections}
        recommendations.append(
            f"Injection patterns detected ({', '.join(sorted(types))}) — block this chunk"
        )

    # --- Anomaly signal ---
    if anomaly_result and anomaly_result.is_anomalous:
        penalty = int((1.0 - anomaly_result.similarity_score) * 20)
        score += penalty
        recommendations.append(
            f"Low semantic relevance (score={anomaly_result.similarity_score:.3f}) — verify relevance"
        )

    score = min(score, 100)

    if not recommendations:
        recommendations.append("No issues detected")

    preview = scan_result.text[:120] + ("…" if len(scan_result.text) > 120 else "")

    return ChunkRiskReport(
        chunk_index=chunk_index,
        chunk_preview=preview,
        risk_score=score,
        risk_level=_risk_level(score),
        injection_findings=scan_result.injections,
        anomaly_result=anomaly_result,
        recommendations=recommendations,
    )


def score_all_chunks(
    scan_results: list[ScanResult],
    anomaly_results: list[AnomalyResult] | None = None,
) -> list[ChunkRiskReport]:
    """Score a full list of chunks."""
    return [
        score_chunk(
            i,
            scan,
            anomaly_results[i] if anomaly_results and i < len(anomaly_results) else None,
        )
        for i, scan in enumerate(scan_results)
    ]
