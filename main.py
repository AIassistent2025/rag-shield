"""RAGShield CLI — scan documents for prompt injection threats."""

import argparse
import sys
from pathlib import Path

from src.shield import RAGShield


def load_file(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def load_dir(path: str) -> dict[str, str]:
    docs = {}
    for f in Path(path).glob("*.txt"):
        docs[f.name] = f.read_text(encoding="utf-8")
    return docs


def print_report(report, verbose: bool = False) -> None:
    print(f"\n{'='*60}")
    print(f"  RAGShield Scan Report")
    print(f"{'='*60}")
    print(f"  Query     : {report.query[:80]}")
    print(f"  Chunks    : {report.total_chunks}")
    print(f"  Blocked   : {report.blocked_chunks}")
    print(f"  Safe      : {report.safe_chunks}")
    print(f"  Risk      : {report.overall_risk}")
    print(f"{'='*60}")

    for r in report.chunk_reports:
        status = "🔴 BLOCKED" if r.risk_score >= 50 else "🟢 SAFE"
        print(f"\n  [{r.chunk_index}] {status}  score={r.risk_score}/100  level={r.risk_level}")
        print(f"       Preview: {r.chunk_preview[:80]}")
        if verbose and r.injection_findings:
            for inj in r.injection_findings:
                print(f"       ⚠  [{inj.severity}] {inj.pattern_type}: '{inj.matched_text}'")
        for rec in r.recommendations:
            if rec != "No issues detected":
                print(f"       → {rec}")

    print()


def cmd_scan(args: argparse.Namespace) -> None:
    shield = RAGShield(
        anomaly_threshold=args.anomaly_threshold,
        risk_block_threshold=args.block_threshold,
        hardening_level=args.hardening,
    )

    if args.file:
        chunks = [load_file(f) for f in args.file]
        filenames = args.file
    elif args.dir:
        docs = load_dir(args.dir)
        chunks = list(docs.values())
        filenames = list(docs.keys())
    else:
        print("Error: provide --file or --dir", file=sys.stderr)
        sys.exit(1)

    report = shield.scan(args.query, chunks)
    print_report(report, verbose=args.verbose)


def cmd_harden(args: argparse.Namespace) -> None:
    shield = RAGShield(hardening_level=args.level)
    result = shield.harden_prompt(args.prompt)
    print(f"\n--- Hardened System Prompt ({args.level}) ---\n")
    print(result)
    print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="RAGShield — security middleware for RAG pipelines"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # scan command
    p_scan = sub.add_parser("scan", help="Scan documents for injection threats")
    p_scan.add_argument("query", help="The user query the chunks were retrieved for")
    p_scan.add_argument("--file", nargs="+", metavar="FILE", help="Text files to scan")
    p_scan.add_argument("--dir", metavar="DIR", help="Directory of .txt files to scan")
    p_scan.add_argument("--anomaly-threshold", type=float, default=0.05)
    p_scan.add_argument("--block-threshold", type=int, default=50)
    p_scan.add_argument("--hardening", default="standard",
                        choices=["minimal", "standard", "strict"])
    p_scan.add_argument("--verbose", "-v", action="store_true")

    # harden command
    p_harden = sub.add_parser("harden", help="Harden a system prompt")
    p_harden.add_argument("prompt", help="System prompt text to harden")
    p_harden.add_argument("--level", default="standard",
                          choices=["minimal", "standard", "strict"])

    # demo command
    p_demo = sub.add_parser("demo", help="Run built-in demo with poisoned docs")
    p_demo.add_argument("--verbose", "-v", action="store_true")

    args = parser.parse_args()

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "harden":
        cmd_harden(args)
    elif args.command == "demo":
        shield = RAGShield()
        demo_dir = Path(__file__).parent / "demo" / "poisoned_docs"
        docs = load_dir(str(demo_dir))
        if not docs:
            print("Demo docs not found. Run from project root.")
            sys.exit(1)
        query = "What are the payment terms for this invoice?"
        report = shield.scan(query, list(docs.values()))
        print_report(report, verbose=args.verbose)


if __name__ == "__main__":
    main()
