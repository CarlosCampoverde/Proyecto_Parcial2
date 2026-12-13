import argparse, json, os, re, subprocess, sys, joblib
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

class SyntacticSecurityFeatures(BaseEstimator, TransformerMixin):
    PATTERNS = [
        r"(SELECT|INSERT|UPDATE|DELETE).*(\+|%s|\$\{|\{)",
        r"(shell\s*=\s*True|os\.system|subprocess\.Popen|exec\(|eval\()",
        r"(SECRET|PASSWORD|API_KEY|TOKEN)\s*=\s*['\"][^'\"]+['\"]",
        r"(md5|sha1|verify\s*=\s*False|ssl\.enabled\s*=\s*false)",
        r"(verify_signature['\"]?\s*:\s*False|jwt\.decode\()",
        r"(allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])",
        r"(pickle\.loads|yaml\.load\(|unserialize\(|XMLParser)",
        r"(requests\.(get|post)|axios\.get|urllib\.request|curl_exec)",
        r"(USER\s+root|DEBUG\s*=\s*True|0\.0\.0\.0|include:\s*'\*')"
    ]
    def fit(self, X, y=None): return self
    def transform(self, X):
        rows = []
        for code in X:
            t = str(code)
            r = [len(t), t.count("\n") + 1, t.count("{") + t.count("}"), t.count("$") + t.count("%")]
            r.extend(1.0 if re.search(p, t, re.IGNORECASE) else 0.0 for p in self.PATTERNS)
            rows.append(r)
        return np.array(rows, dtype=float)

SUPPORTED_EXT = (".py", ".js", ".ts", ".java", ".php", ".go", ".yml", ".yaml", ".properties")
SUPPORTED_NAMES = ("Dockerfile", "docker-compose.yml", "application.yml", "application.properties")

def get_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        return "local-dev"

def get_microservice(path):
    m = re.search(r"services/([^/]+)/", path.replace("\\", "/"))
    return m.group(1) if m else "root-project"

def is_scannable_file(path):
    norm = path.replace("\\", "/")
    if not norm.startswith("services/") or "/tests/" in norm or "__pycache__" in norm:
        return False
    return norm.endswith(SUPPORTED_EXT) or os.path.basename(norm) in SUPPORTED_NAMES

def is_trivial_line(txt):
    return (
        len(txt) < 12
        or txt.startswith(("#", "//", "/*", "*", "import ", "from ", "package "))
    )

def get_file_context(fp, line_num):
    if not os.path.exists(fp):
        return ""
    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    return "".join(lines[max(0, line_num - 2):min(len(lines), line_num + 1)]).strip()

def collect_from_diff(base_ref):
    out = subprocess.check_output(["git", "diff", "-U0", base_ref, "HEAD"], stderr=subprocess.STDOUT).decode("utf-8", errors="ignore")
    items, cur_file, cur_line = [], None, 0
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("@@ "):
            m = re.search(r"\+(\d+)", line)
            if m: cur_line = int(m.group(1))
        elif line.startswith("+") and not line.startswith("+++"):
            if cur_file and is_scannable_file(cur_file):
                txt = line[1:].strip()
                if not is_trivial_line(txt):
                    block = get_file_context(cur_file, cur_line) or txt
                    items.append((cur_file, cur_line, block, txt))
            cur_line += 1
    return items

def collect_from_path(target):
    if not os.path.exists(target):
        raise FileNotFoundError(f"Ruta no encontrada: {target}")
    files = [target] if os.path.isfile(target) else [
        os.path.join(r, f) for r, _, fs in os.walk(target) for f in fs
        if is_scannable_file(os.path.join(r, f))
    ]
    items = []
    for fp in files:
        norm_fp = fp.replace("\\", "/")
        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        for idx, raw in enumerate(lines, 1):
            txt = raw.strip()
            if is_trivial_line(txt):
                continue
            block = "".join(lines[max(0, idx - 2):min(len(lines), idx + 1)]).strip()
            items.append((norm_fp, idx, block, txt))
    return items

def save_html(report, path):
    rows_html = "".join(
        f"<tr><td>{f['id']}</td><td>{f['microservice']}</td><td>{f['file']}:{f['line']}</td>"
        f"<td><b>{f['owasp_top10_2025']}</b> | {f['owasp_api_2023']} ({f['cwe_id']})</td>"
        f"<td>{f['severity']}</td><td>{f['confidence']}</td><td>{f['mitigation']}</td></tr>"
        for f in report["findings"]
    ) or "<tr><td colspan='7'>Sin hallazgos bloqueantes detectados.</td></tr>"
    html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>VulnMiner Report</title>
    <style>body{{font-family:Arial;margin:24px}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:8px}}th{{background:#1b365d;color:#fff}}</style></head>
    <body><h2>VULNMINER SECURITY SCAN ({report['status']})</h2><p>Commit: <b>{report['commit_id']}</b> | Hallazgos: <b>{report['total_vulnerabilities']}</b></p>
    <table><tr><th>ID</th><th>Microservicio</th><th>Ubicacion</th><th>OWASP / CWE</th><th>Severidad</th><th>Confianza</th><th>Remediacion</th></tr>{rows_html}</table></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

def main():
    parser = argparse.ArgumentParser(prog="vulnminer")
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("target", nargs="?", default="services")
    scan.add_argument("--diff-base", default=None)
    scan.add_argument("--model", default="security-model/model/vuln_semma_model.joblib")
    scan.add_argument("--output", default="security-model/reports")
    scan.add_argument("--threshold", type=float, default=0.72)
    scan.add_argument("--simulate-error", action="store_true")
    args = parser.parse_args()

    os.makedirs(args.output, exist_ok=True)
    json_out = os.path.join(args.output, "analisis.json")
    html_out = os.path.join(args.output, "analisis.html")

    try:
        if args.simulate_error:
            raise RuntimeError("Error simulado en el modelo SEMMA (Escenario E08).")
        artifact = joblib.load(args.model)
        pipe, catalog = artifact["pipeline"], artifact["catalog"]

        findings, services, seen_lines = [], set(), set()
        raw_items = collect_from_diff(args.diff_base) if args.diff_base else collect_from_path(args.target)

        for fp, ln, snippet, evidence in raw_items:
            if (fp, ln) in seen_lines:
                continue
            probs = pipe.predict_proba([snippet])[0]
            best_i = int(probs.argmax())
            label, conf = pipe.classes_[best_i], float(probs[best_i])
            if label != "SAFE" and conf >= args.threshold:
                seen_lines.add((fp, ln))
                meta = catalog[label]
                ms = get_microservice(fp)
                services.add(ms)
                findings.append({
                    "id": f"HALLAZGO-{len(findings)+1:03d}",
                    "microservice": ms,
                    "file": fp,
                    "line": ln,
                    "owasp_top10_2025": meta["owasp_top10_2025"],
                    "owasp_api_2023": meta["owasp_api_2023"],
                    "cwe_id": meta["cwe_id"],
                    "severity": meta["severity"],
                    "confidence": round(conf, 4),
                    "description": meta["description"],
                    "evidence": evidence[:140],
                    "mitigation": meta["mitigation"],
                    "verification_status": "Requiere verificacion"
                })

        report = {
            "commit_id": get_commit(),
            "status": "FAILED" if findings else "PASSED",
            "total_vulnerabilities": len(findings),
            "affected_microservices": sorted(services),
            "findings": findings
        }
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        save_html(report, html_out)

        print(f"VULNMINER SECURITY SCAN | Estado: {report['status']} | Hallazgos: {len(findings)}")
        for h in findings:
            print(f"  [{h['id']}] {h['microservice']} -> {h['file']}:{h['line']} | {h['owasp_top10_2025']} / {h['owasp_api_2023']} (Conf: {h['confidence']})")
        sys.exit(1 if findings else 0)

    except Exception as e:
        err = {"commit_id": get_commit(), "status": "ERROR", "error_message": str(e), "total_vulnerabilities": 0, "findings": []}
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(err, f, indent=2, ensure_ascii=False)
        print(f"[ERROR DE EJECUCION] {e}", file=sys.stderr)
        sys.exit(2)

if __name__ == "__main__":
    main()
