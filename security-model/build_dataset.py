import os, random, pandas as pd
random.seed(42)

URL = "https://huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO/resolve/refs%2Fconvert%2Fparquet/default/train/0000.parquet"
LANGS = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript", "java": "Java", "php": "PHP", "go": "Go"}

def classify(desc, code):
    t = f"{desc} {code}".lower()
    if any(k in t for k in ["ssrf", "server-side request", "open redirect", "unvalidated url", "cwe-918"]):
        return ("A06:2025", "API7:2023", "CWE-918", "HIGH", "Falsificacion de solicitudes del lado del servidor (SSRF).", "Validar URLs contra lista blanca y bloquear IPs privadas.")
    if any(k in t for k in ["jwt", "authentication", "session", "verify_signature", "login", "credential", "cwe-287", "cwe-347"]):
        return ("A07:2025", "API2:2023", "CWE-287", "CRITICAL", "Falla de autenticacion o validacion debil de tokens/sesiones.", "Verificar firma y expiracion de tokens e implementar autenticacion robusta.")
    if any(k in t for k in ["authorization", "access control", "idor", "bola", "privilege", "path traversal", "cors", "cwe-639", "cwe-285", "cwe-22"]):
        return ("A01:2025", "API1:2023", "CWE-639", "HIGH", "Control de acceso deficiente o autorizacion incorrecta a nivel de objeto (BOLA).", "Validar permisos y propiedad del recurso en el servidor.")
    if any(k in t for k in ["sql injection", "command injection", "os command", "xss", "cross-site scripting", "eval(", "ldap", "cwe-89", "cwe-78"]):
        return ("A05:2025", "NONE", "CWE-89", "CRITICAL", "Inyeccion SQL, de comandos del sistema o Cross-Site Scripting.", "Usar consultas parametrizadas, escapar salidas y evitar shell=True.")
    if any(k in t for k in ["hardcoded", "secret", "api key", "md5", "sha1", "weak hash", "encryption", "ssl", "tls", "cwe-798", "cwe-327"]):
        return ("A04:2025", "API2:2023", "CWE-798", "HIGH", "Exposicion de secretos en codigo o criptografia debil.", "Almacenar secretos en variables de entorno y usar algoritmos modernos.")
    if any(k in t for k in ["deserialization", "pickle", "yaml.load", "integrity", "xxe", "xml", "cwe-502"]):
        return ("A08:2025", "API8:2023", "CWE-502", "HIGH", "Deserializacion insegura o falla de integridad de datos.", "Usar JSON o yaml.safe_load() y deshabilitar entidades externas XML.")
    if any(k in t for k in ["debug", "misconfiguration", "dos", "denial of service", "resource", "regex", "memory", "cwe-400"]):
        return ("A02:2025", "API4:2023", "CWE-400", "MEDIUM", "Configuracion insegura o consumo ilimitado de recursos.", "Desactivar debug en produccion e imponer limites y rate limiting.")
    return None

print("Descargando y procesando dataset real...")
raw = pd.read_parquet(URL)
raw["ln"] = raw["lang"].astype(str).str.lower().str.strip()
raw = raw[raw["ln"].isin(LANGS.keys())]

rows = []
for _, r in raw.iterrows():
    lang = LANGS[r["ln"]]
    vc, sc = str(r.get("rejected", "")).strip(), str(r.get("chosen", "")).strip()
    m = classify(str(r.get("vulnerability", "")), vc)
    if m and len(vc) >= 25 and len(sc) >= 25:
        o25, a23, cwe, sev, desc, mit = m
        rows.append({"source": "HF_CyberNative_Real", "language": lang, "code_snippet": vc, "is_vulnerable": 1, "target_label": f"{o25}|{a23}", "owasp_top10_2025": o25, "owasp_api_2023": a23, "cwe_id": cwe, "severity": sev, "description": desc, "mitigation": mit})
        rows.append({"source": "HF_CyberNative_Patched", "language": lang, "code_snippet": sc, "is_vulnerable": 0, "target_label": "SAFE", "owasp_top10_2025": "SAFE", "owasp_api_2023": "NONE", "cwe_id": "N/A", "severity": "NONE", "description": "Codigo corregido verificado.", "mitigation": "N/A"})

configs = [
    ("FROM python:3.12-slim\nUSER appuser\nEXPOSE 8000", 0, "SAFE", "NONE", "N/A", "NONE", "Dockerfile seguro sin root.", "N/A"),
    ("management:\n  endpoints:\n    web:\n      exposure:\n        include: health,info", 0, "SAFE", "NONE", "N/A", "NONE", "Actuator restringido.", "N/A"),
    ("FROM python:3.11\nUSER root\nENV DEBUG=True\nEXPOSE 22 8000", 1, "A02:2025", "API8:2023", "CWE-250", "HIGH", "Contenedor como root con DEBUG=True.", "Usar usuario no privilegiado y DEBUG=False."),
    ("services:\n  db:\n    image: postgres:15\n    environment:\n      POSTGRES_PASSWORD: password123\n    ports:\n      - '0.0.0.0:5432:5432'", 1, "A02:2025", "API8:2023", "CWE-16", "HIGH", "Base de datos expuesta con clave debil.", "Aislar red Docker y usar secrets."),
    ("management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'", 1, "A02:2025", "API8:2023", "CWE-215", "HIGH", "Endpoints Actuator expuestos.", "Limitar a health e info."),
]
for c, v, o25, a23, cwe, sev, desc, mit in configs:
    rows.append({"source": "Microservices_Config", "language": "Config", "code_snippet": c, "is_vulnerable": v, "target_label": "SAFE" if v == 0 else f"{o25}|{a23}", "owasp_top10_2025": o25, "owasp_api_2023": a23, "cwe_id": cwe, "severity": sev, "description": desc, "mitigation": mit})

df = pd.DataFrame(rows).drop_duplicates(subset=["code_snippet"]).reset_index(drop=True)
parts = [g.sample(n=min(len(g), 220 if lbl == "SAFE" else 90), random_state=42) for lbl, g in df.groupby("target_label") if len(g) >= 15]
final_df = pd.concat(parts).sample(frac=1, random_state=42).reset_index(drop=True)
final_df.insert(0, "id", [f"REAL-{i+1:04d}" for i in range(len(final_df))])

os.makedirs("security-model/data", exist_ok=True)
final_df.to_csv("security-model/data/vulnerabilities_dataset.csv", index=False, encoding="utf-8")
print(f"\nTotal registros unicos: {len(final_df)} (SAFE: {(final_df['is_vulnerable']==0).sum()} | VULN: {(final_df['is_vulnerable']==1).sum()})")
print("\nClases:\n", final_df["target_label"].value_counts())
print("\nLenguajes:\n", final_df["language"].value_counts())
