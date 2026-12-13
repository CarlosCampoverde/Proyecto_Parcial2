import argparse, json, os, sys, urllib.request

def escape_html(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default="security-model/reports/analisis.json")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "Proyecto_Parcial2"))
    parser.add_argument("--actor", default=os.environ.get("GITHUB_ACTOR", "developer-local"))
    parser.add_argument("--pr", default=os.environ.get("PR_NUMBER", "N/A"))
    parser.add_argument("--head", default=os.environ.get("HEAD_REF", "feature/test"))
    parser.add_argument("--base", default=os.environ.get("BASE_REF", "dev"))
    parser.add_argument("--run-url", default=os.environ.get("RUN_URL", "https://github.com"))
    args = parser.parse_args()

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

    if not os.path.exists(args.report):
        sys.exit(0)

    with open(args.report, "r", encoding="utf-8") as f:
        report = json.load(f)

    status = report.get("status", "UNKNOWN")
    if status == "PASSED":
        print("[TELEGRAM] Sin hallazgos bloqueantes.")
        sys.exit(0)

    commit_id = escape_html(report.get("commit_id", "N/A"))
    total = report.get("total_vulnerabilities", 0)
    services = ", ".join(report.get("affected_microservices", [])) or "No identificado"

    if status == "ERROR":
        err_msg = escape_html(report.get("error_message", "Error interno en modelo SEMMA"))
        details = f"⚠️ <b>Error de ejecución:</b> {err_msg}"
        estado_txt = "Integración bloqueada preventivamente (Error de análisis)"
    else:
        lines = []
        for idx, h in enumerate(report.get("findings", [])[:8], 1):
            cat = escape_html(f"{h.get('owasp_top10_2025')} / {h.get('owasp_api_2023')}")
            sev = escape_html(h.get("severity", "HIGH"))
            ms = escape_html(h.get("microservice", ""))
            lines.append(f"• <b>Hallazgo {idx}</b> [{sev}] ({ms}): {cat}")
        details = "\n".join(lines)
        estado_txt = "Integración rechazada (Merge bloqueado)"

    message = (
        f"🚨 <b>ALERTA DE SEGURIDAD DEVSECOPS: MERGE BLOQUEADO</b>\n\n"
        f"📦 <b>Repositorio:</b> {escape_html(args.repo)}\n"
        f"👤 <b>Desarrollador:</b> {escape_html(args.actor)}\n"
        f"🔀 <b>Pull Request:</b> #{escape_html(args.pr)}\n"
        f"🔖 <b>Commit:</b> <code>{commit_id}</code>\n"
        f"🌿 <b>Integración:</b> <code>{escape_html(args.head)}</code> → <code>{escape_html(args.base)}</code>\n"
        f"🧩 <b>Microservicios afectados:</b> {escape_html(services)}\n\n"
        f"🔍 <b>Resultados del análisis:</b>\n{details}\n"
        f"🛡️ <b>Total de vulnerabilidades detectadas:</b> {total}\n\n"
        f"🔒 <b>Estado:</b> {estado_txt}\n"
        f"🔗 <a href=\"{escape_html(args.run_url)}\">Consultar reporte en GitHub Actions</a>"
    )

    if not token or not chat_id:
        print("[ERROR TELEGRAM] Credenciales no configuradas.", file=sys.stderr)
        sys.exit(0)

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({"chat_id": chat_id, "text": message, "parse_mode": "HTML", "disable_web_page_preview": True}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status == 200:
                print("[TELEGRAM] Notificación enviada exitosamente.")
    except Exception as exc:
        print(f"[ERROR TELEGRAM] Fallo de comunicación registrado sin alterar bloqueo: {type(exc).__name__}", file=sys.stderr)
    sys.exit(0)

if __name__ == "__main__":
    main()
