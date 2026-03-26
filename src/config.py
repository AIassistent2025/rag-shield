"""Configuration defaults for RAGShield."""

DEFAULT_ANOMALY_THRESHOLD: float = 0.05   # cosine similarity below this → anomalous
DEFAULT_RISK_BLOCK_THRESHOLD: int = 50    # risk score above this → blocked
