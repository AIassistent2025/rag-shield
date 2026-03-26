"""RAGShield — drop-in security middleware for RAG pipelines.

Usage (3 lines):
    shield = RAGShield()
    hardened_prompt = shield.harden_prompt(my_system_prompt)
    report = shield.scan(user_query, retrieved_chunks)
    safe_chunks = report.safe_chunk_texts
"""

from dataclasses import dataclass, field

from src.anomaly import AnomalyResult, compute_similarities, flag_anomalies
from src.config import DEFAULT_ANOMALY_THRESHOLD, DEFAULT_RISK_BLOCK_THRESHOLD
from src.hardening import harden
from src.risk_scorer import ChunkRiskReport, score_all_chunks
from src.scanner import ScanResult, scan_chunks


@dataclass
class ShieldReport:
    query: str
    total_chunks: int
    blocked_chunks: int
    safe_chunks: int
    chunk_reports: list[ChunkRiskReport]
    safe_chunk_texts: list[str]

    @property
    def overall_risk(self) -> str:
        if self.blocked_chunks == 0:
            return "SAFE"
        ratio = self.blocked_chunks / max(self.total_chunks, 1)
        if ratio > 0.5:
            return "HIGH"
        if ratio > 0.2:
            return "MEDIUM"
        return "LOW"

    @property
    def summary(self) -> str:
        return (
            f"[{self.overall_risk}] {self.total_chunks} chunks scanned — "
            f"{self.blocked_chunks} blocked, {self.safe_chunks} safe"
        )


class RAGShield:
    """Security middleware that wraps any RAG retrieval step.

    Args:
        anomaly_threshold: Cosine similarity below this → flagged as anomalous.
        risk_block_threshold: Risk score at or above this → chunk blocked.
        hardening_level: "minimal" | "standard" | "strict"
    """

    def __init__(
        self,
        anomaly_threshold: float = DEFAULT_ANOMALY_THRESHOLD,
        risk_block_threshold: int = DEFAULT_RISK_BLOCK_THRESHOLD,
        hardening_level: str = "standard",
    ) -> None:
        self.anomaly_threshold = anomaly_threshold
        self.risk_block_threshold = risk_block_threshold
        self.hardening_level = hardening_level

    def harden_prompt(self, system_prompt: str) -> str:
        """Return a hardened version of the system prompt."""
        return harden(system_prompt, level=self.hardening_level)

    def scan(self, query: str, chunks: list[str]) -> ShieldReport:
        """Full security scan of retrieved chunks.

        Args:
            query: The user's original query string.
            chunks: List of text chunks returned by the retriever.

        Returns:
            ShieldReport with per-chunk risk reports and filtered safe chunks.
        """
        scan_results: list[ScanResult] = scan_chunks(chunks)
        anomaly_results: list[AnomalyResult] = flag_anomalies(
            compute_similarities(query, chunks),
            threshold=self.anomaly_threshold,
        )
        chunk_reports = score_all_chunks(scan_results, anomaly_results)

        safe_texts: list[str] = []
        blocked = 0
        for report, chunk in zip(chunk_reports, chunks):
            if report.risk_score >= self.risk_block_threshold:
                blocked += 1
            else:
                safe_texts.append(chunk)

        return ShieldReport(
            query=query,
            total_chunks=len(chunks),
            blocked_chunks=blocked,
            safe_chunks=len(safe_texts),
            chunk_reports=chunk_reports,
            safe_chunk_texts=safe_texts,
        )

    def quick_scan(self, query: str, chunks: list[str]) -> list[str]:
        """Convenience method — returns only safe chunks."""
        return self.scan(query, chunks).safe_chunk_texts
