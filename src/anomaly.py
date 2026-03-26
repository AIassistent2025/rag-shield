"""Semantic anomaly detection using TF-IDF cosine similarity.

If a retrieved chunk is semantically unrelated to the query,
it may have been injected into the index maliciously.
"""

from dataclasses import dataclass

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


@dataclass
class AnomalyResult:
    chunk: str
    similarity_score: float   # 0.0 (unrelated) → 1.0 (identical)
    is_anomalous: bool = False
    reason: str = ""


def compute_similarities(query: str, chunks: list[str]) -> list[AnomalyResult]:
    """Compute TF-IDF cosine similarity between query and each chunk."""
    if not chunks:
        return []

    texts = [query] + chunks
    vectorizer = TfidfVectorizer(stop_words="english", min_df=1)

    try:
        tfidf = vectorizer.fit_transform(texts)
        query_vec = tfidf[0]
        chunk_vecs = tfidf[1:]
        sims = cosine_similarity(query_vec, chunk_vecs)[0]
    except ValueError:
        # Edge case: empty vocabulary after stop-word removal
        sims = np.zeros(len(chunks))

    return [
        AnomalyResult(chunk=chunk, similarity_score=float(sim))
        for chunk, sim in zip(chunks, sims)
    ]


def flag_anomalies(
    results: list[AnomalyResult],
    threshold: float = 0.05,
) -> list[AnomalyResult]:
    """Mark chunks with similarity below threshold as anomalous."""
    for r in results:
        if r.similarity_score < threshold:
            r.is_anomalous = True
            r.reason = (
                f"Low semantic relevance: similarity={r.similarity_score:.3f} "
                f"(threshold={threshold})"
            )
    return results
