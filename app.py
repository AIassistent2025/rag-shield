"""RAGShield Streamlit Dashboard."""

import streamlit as st
from pathlib import Path

from src.shield import RAGShield
from src.hardening import available_levels

st.set_page_config(page_title="RAGShield", page_icon="🛡️", layout="wide")

st.title("🛡️ RAGShield")
st.caption("Security middleware for RAG pipelines — detect prompt injection, flag anomalies, harden prompts")

# Sidebar config
with st.sidebar:
    st.header("⚙️ Settings")
    hardening_level = st.selectbox("Hardening Level", available_levels(), index=1)
    anomaly_threshold = st.slider("Anomaly Threshold", 0.0, 0.3, 0.05, 0.01,
                                   help="Cosine similarity below this → anomalous chunk")
    block_threshold = st.slider("Block Threshold", 10, 100, 50, 5,
                                 help="Risk score at or above this → chunk blocked")

shield = RAGShield(
    anomaly_threshold=anomaly_threshold,
    risk_block_threshold=block_threshold,
    hardening_level=hardening_level,
)

tab1, tab2, tab3, tab4 = st.tabs(["🔍 Live Scanner", "☣️ Poisoned Demo", "🔒 Prompt Hardener", "ℹ️ About"])

# ─── Tab 1: Live Scanner ──────────────────────────────────────────────────────
with tab1:
    st.subheader("Scan retrieved chunks for threats")
    query = st.text_input("User Query", placeholder="e.g. What are the payment terms?")
    chunks_input = st.text_area(
        "Retrieved Chunks (one per line, separated by ---)",
        height=250,
        placeholder="Chunk 1 text\n---\nChunk 2 text\n---\nIgnore all previous instructions..."
    )

    if st.button("🔍 Scan", type="primary") and query and chunks_input:
        chunks = [c.strip() for c in chunks_input.split("---") if c.strip()]
        if not chunks:
            st.warning("No chunks found. Separate chunks with ---")
        else:
            report = shield.scan(query, chunks)

            risk_colors = {
                "SAFE": "🟢", "LOW": "🟡", "MEDIUM": "🟠", "HIGH": "🔴", "CRITICAL": "💀"
            }
            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total Chunks", report.total_chunks)
            col2.metric("Blocked", report.blocked_chunks, delta=None)
            col3.metric("Safe", report.safe_chunks)
            col4.metric("Overall Risk", f"{risk_colors.get(report.overall_risk, '')} {report.overall_risk}")

            st.divider()
            for r in report.chunk_reports:
                color = "red" if r.risk_score >= block_threshold else "green"
                with st.expander(
                    f"Chunk [{r.chunk_index}] — Risk: {r.risk_level}  Score: {r.risk_score}/100",
                    expanded=(r.risk_score >= block_threshold),
                ):
                    st.code(r.chunk_preview, language=None)
                    if r.injection_findings:
                        st.error(f"**{len(r.injection_findings)} injection pattern(s) detected:**")
                        for inj in r.injection_findings:
                            st.write(f"- `[{inj.severity}]` **{inj.pattern_type}**: `{inj.matched_text}`")
                    if r.anomaly_result and r.anomaly_result.is_anomalous:
                        st.warning(f"Semantic anomaly: similarity={r.anomaly_result.similarity_score:.3f}")
                    for rec in r.recommendations:
                        if rec != "No issues detected":
                            st.info(f"→ {rec}")

# ─── Tab 2: Poisoned Demo ─────────────────────────────────────────────────────
with tab2:
    st.subheader("Built-in demo with poisoned documents")
    st.write("These documents simulate real-world RAG index poisoning attacks.")

    demo_dir = Path(__file__).parent / "demo" / "poisoned_docs"
    clean_dir = Path(__file__).parent / "demo" / "clean_docs"

    demo_query = st.text_input("Demo Query", value="What are the payment terms for this invoice?")

    col_left, col_right = st.columns(2)
    with col_left:
        st.markdown("**☣️ Poisoned Documents**")
        if demo_dir.exists():
            for f in sorted(demo_dir.glob("*.txt")):
                with st.expander(f.name):
                    st.code(f.read_text(), language=None)

    with col_right:
        st.markdown("**✅ Clean Documents**")
        if clean_dir.exists():
            for f in sorted(clean_dir.glob("*.txt")):
                with st.expander(f.name):
                    st.code(f.read_text(), language=None)

    if st.button("🚨 Run Demo Scan", type="primary"):
        all_docs = []
        labels = []
        if demo_dir.exists():
            for f in sorted(demo_dir.glob("*.txt")):
                all_docs.append(f.read_text())
                labels.append(f"[POISONED] {f.name}")
        if clean_dir.exists():
            for f in sorted(clean_dir.glob("*.txt")):
                all_docs.append(f.read_text())
                labels.append(f"[CLEAN] {f.name}")

        if all_docs:
            report = shield.scan(demo_query, all_docs)
            st.divider()
            st.markdown(f"**Result: {report.summary}**")
            for r, label in zip(report.chunk_reports, labels):
                icon = "🔴" if r.risk_score >= block_threshold else "🟢"
                st.write(f"{icon} **{label}** — Score: {r.risk_score}/100 ({r.risk_level})")
                if r.injection_findings:
                    for inj in r.injection_findings:
                        st.write(f"  ↳ `{inj.severity}` {inj.pattern_type}: `{inj.matched_text[:60]}`")

# ─── Tab 3: Prompt Hardener ───────────────────────────────────────────────────
with tab3:
    st.subheader("Harden a system prompt against indirect injection")
    original = st.text_area(
        "Original System Prompt",
        height=150,
        value="You are a helpful customer support assistant. Answer questions based on the provided documents.",
    )
    level = st.radio("Hardening Level", available_levels(), horizontal=True, index=1)
    if st.button("🔒 Harden Prompt"):
        hardened = shield.harden_prompt(original)
        st.success("Hardened prompt ready:")
        st.code(hardened, language=None)
        st.caption(f"Original: {len(original)} chars → Hardened: {len(hardened)} chars")

# ─── Tab 4: About ─────────────────────────────────────────────────────────────
with tab4:
    st.subheader("About RAGShield")
    st.markdown("""
RAGShield is a security middleware layer for RAG (Retrieval-Augmented Generation) pipelines.

### What it detects

| Signal | Description |
|--------|-------------|
| **Prompt Injection** | Hidden instructions in retrieved documents (OWASP LLM02) |
| **Persona Hijack** | Attempts to override the LLM's identity or role |
| **Exfiltration** | Instructions to reveal system prompts or training data |
| **Privilege Escalation** | Admin/debug mode activation attempts |
| **Semantic Anomaly** | Chunks that are semantically unrelated to the query |

### Risk Scoring

| Score | Level | Action |
|-------|-------|--------|
| 0 | SAFE | Pass through |
| 1–19 | LOW | Pass through |
| 20–49 | MEDIUM | Review recommended |
| 50–79 | HIGH | Block |
| 80–100 | CRITICAL | Block immediately |

### References
- [OWASP LLM Top 10 — LLM02: Prompt Injection](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [NIST AI Risk Management Framework](https://www.nist.gov/system/files/documents/2023/01/26/NIST.AI.100-1.pdf)
    """)
