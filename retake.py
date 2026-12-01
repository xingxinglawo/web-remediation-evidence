"""Review authorization and evidence for a local Web remediation handoff."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from main import checks

CONTROLS = {
    "nosniff": "内容类型保护",
    "hsts": "传输保护时长",
    "frame": "嵌入范围",
}
AFTER_FAILURES = {"regression", "unresolved"}
TOKEN = re.compile(r"[A-Z0-9][A-Z0-9-]{0,63}")


def token(value):
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise ValueError("Use a synthetic identifier such as DEMO-WEB")
    return value


def moment(s):
    result = datetime.fromisoformat(s)
    if result.utcoffset() is None:
        raise ValueError("Timestamps must include an offset")
    return result


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(content):
    return sha256(content).hexdigest()


def capture(data):
    rows = {}
    for row in data["assets"]:
        key = token(row["id"])
        if key in rows:
            raise ValueError(f"Duplicate asset: {key}")
        headers = row["headers"]
        folded = {k.lower() for k in headers}
        if len(folded) != len(headers) or any(not isinstance(v, str) for v in headers.values()):
            raise ValueError(f"Repeated or invalid headers on {key}")
        if row["scheme"] not in {"http", "https"}:
            raise ValueError(f"Invalid scheme for {key}")
        rows[key] = row
    return moment(data["captured_at"]), rows


def control_values(row):
    result = checks(row["headers"])
    if row["scheme"] != "https":
        result[CONTROLS["hsts"]] = False
    return result


def review(scope, before, after):
    case_id = token(scope["case"])
    valid_from, valid_to = moment(scope["valid_from"]), moment(scope["valid_until"])
    if valid_from >= valid_to:
        raise ValueError("Invalid authorization window")
    baseline_date, baseline = capture(before)
    retest_date, retest = capture(after)
    if baseline_date > retest_date:
        raise ValueError("Retest precedes baseline")
    priority = {}
    for item in scope["assets"]:
        asset = token(item["id"])
        critical = item["critical_controls"]
        if asset in priority or any(control not in CONTROLS for control in critical):
            raise ValueError("Duplicate authorized asset or unrecognized control")
        priority[asset] = set(critical)
    if not priority:
        raise ValueError("At least one authorized asset is required")

    excluded = sorted((baseline.keys() | retest.keys()) - priority.keys())
    authorized = scope["approved"] is True and valid_from <= baseline_date <= retest_date < valid_to
    findings = []
    for asset, critical in sorted(priority.items()):
        if not authorized or asset not in baseline or asset not in retest:
            status = "outside_window" if not authorized else "missing_evidence"
            findings.append({"asset": asset, "control": None, "critical": True, "status": status})
            continue

        first, last = control_values(baseline[asset]), control_values(retest[asset])
        for control, label in CONTROLS.items():
            state = {(True, True):"stable", (False, True):"fixed",
                     (True, False):"regression", (False, False):"unresolved"}[(first[label],last[label])]
            findings.append({"asset": asset, "control": control, "critical": control in critical,
                             "status": state, "before": first[label], "after": last[label]})

    blockers = any(row["status"] in {"outside_window", "missing_evidence"}
                   or (row["critical"] and row["status"] in AFTER_FAILURES) for row in findings)
    needs_review = excluded or any(row["status"] in AFTER_FAILURES for row in findings)
    return {
        "format": 1, "case": case_id, "decision": "BLOCK" if blockers else "REVIEW" if needs_review else "PASS",
        "authorization_valid": authorized, "excluded_assets": excluded,
        "baseline_at": baseline_date.isoformat(), "retest_at": retest_date.isoformat(),
        "summary": dict(sorted(Counter(row["status"] for row in findings).items())), "findings": findings,
    }


def from_files(paths):
    raw = [path.read_bytes() for path in paths]
    report = review(*(json.loads(item) for item in raw))
    report["evidence_sha256"] = {key: digest(value) for key, value in zip(("scope","before","after"),raw)}
    return {"report": report, "sha256": digest(canonical(report))}


def markdown(envelope):
    report = envelope["report"]
    lines = ["# Web 整改复验", "", f"工单 {report['case']} · 门禁 {report['decision']}", "",
             f"基线 {report['baseline_at']}　复验 {report['retest_at']}", "",
             "| 资产 | 检查项 | 关键项 | 复验状态 |", "|---|---|---|---|"]
    for item in report["findings"]:
        name = CONTROLS.get(item["control"],"证据范围")
        lines.append(f"| {item['asset']} | {name} | {'是' if item['critical'] else '否'} | {item['status']} |")
    lines.extend(["", "范围外记录  " + (", ".join(report["excluded_assets"]) or "无"),
                  "", "报告 SHA-256  " + envelope["sha256"],
                  "", "输入摘要"])
    lines.extend(f"- {key}  {value}" for key, value in report["evidence_sha256"].items())
    return "\n".join(lines) + "\n"


def write_atomic(path, content):
    with NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        file.write(content)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    assess = commands.add_parser("assess")
    verify = commands.add_parser("verify")
    for command in (assess, verify):
        for option in ("scope", "before", "after"):
            command.add_argument("--" + option, required=True, type=Path)
    assess.add_argument("--out", required=True, type=Path)
    assess.add_argument("--enforce", action="store_true", help="Exit 2 for BLOCK or REVIEW")
    verify.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()

    try:
        actual = from_files((args.scope, args.before, args.after))
        if args.command == "verify":
            previous = json.loads(args.report.read_text(encoding="utf-8"))
            if previous != actual:
                parser.exit(1, "INVALID: report or source evidence changed\n")
            print("OK", actual["sha256"])
            return

        args.out.mkdir(parents=True, exist_ok=True)
        write_atomic(args.out / "report.json", canonical(actual) + b"\n")
        write_atomic(args.out / "report.md", markdown(actual).encode("utf-8"))
        decision = actual["report"]["decision"]
        print(decision, actual["sha256"])
        if args.enforce and decision != "PASS":
            parser.exit(2)
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as error:
        parser.exit(1, f"INVALID: {error}\n")


if __name__ == "__main__":
    main()
