# Recon_thing
Teste

import re
import json
import socket
import urllib.request
import urllib.parse
import subprocess
import concurrent.futures
import sys
from datetime import datetime

# ─── Configurações ────────────────────────────────────────────
TARGET     = "scanme.nmap.org"
PORT_RANGE = (1, 1024)
TIMEOUT    = 1
THREADS    = 100
NVD_API    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# ─── Padrões de banner ────────────────────────────────────────
BANNER_PATTERNS = [
    (r"OpenSSH[_\s]([\d\.p]+)",      "OpenSSH {}"),
    (r"Apache/([\d\.]+)",            "Apache HTTP Server {}"),
    (r"nginx/([\d\.]+)",             "nginx {}"),
    (r"vsftpd ([\d\.]+)",            "vsftpd {}"),
    (r"ProFTPD ([\d\.]+)",           "ProFTPD {}"),
    (r"Microsoft-IIS/([\d\.]+)",     "Microsoft IIS {}"),
    (r"OpenSSL/([\d\.a-z]+)",        "OpenSSL {}"),
    (r"PHP/([\d\.]+)",               "PHP {}"),
]

# ─── Peso por tipo de vulnerabilidade ────────────────────────
VULN_TYPE_WEIGHT = {
    "remote code execution"     : 40,
    "rce"                       : 40,
    "command injection"         : 35,
    "authentication bypass"     : 35,
    "privilege escalation"      : 30,
    "lpe"                       : 30,
    "sql injection"             : 25,
    "sqli"                      : 25,
    "path traversal"            : 20,
    "directory traversal"       : 20,
    "ssrf"                      : 20,
    "buffer overflow"           : 20,
    "heap overflow"             : 20,
    "use after free"            : 18,
    "format string"             : 18,
    "xxe"                       : 15,
    "information disclosure"    : 10,
    "denial of service"         : 8,
    "dos"                       : 8,
    "xss"                       : 5,
    "csrf"                      : 5,
}

# ─── Peso por serviço/porta ───────────────────────────────────
SERVICE_EXPOSURE = {
    22   : ("SSH",         "internet", 30),
    21   : ("FTP",         "internet", 28),
    23   : ("Telnet",      "internet", 28),
    443  : ("HTTPS",       "internet", 25),
    80   : ("HTTP",        "internet", 25),
    3389 : ("RDP",         "internet", 30),
    445  : ("SMB",         "internal", 35),
    139  : ("NetBIOS",     "internal", 30),
    3306 : ("MySQL",       "internal", 25),
    5432 : ("PostgreSQL",  "internal", 25),
    1433 : ("MSSQL",       "internal", 25),
    6379 : ("Redis",       "internal", 20),
    27017: ("MongoDB",     "internal", 20),
    53   : ("DNS",         "internet", 15),
    25   : ("SMTP",        "internet", 15),
    110  : ("POP3",        "internet", 12),
    143  : ("IMAP",        "internet", 12),
}

# ─── Cores ANSI ───────────────────────────────────────────────
RED    = "\033[91m"
ORANGE = "\033[93m"
YELLOW = "\033[33m"
GREEN  = "\033[92m"
BLUE   = "\033[94m"
BOLD   = "\033[1m"
RESET  = "\033[0m"
CYAN   = "\033[96m"

def color_priority(score):
    if score >= 80: return f"{RED}{BOLD}"
    if score >= 60: return f"{ORANGE}{BOLD}"
    if score >= 40: return f"{YELLOW}"
    return f"{GREEN}"

def color_severity(sev):
    sev = str(sev).upper()
    if sev == "CRITICAL": return f"{RED}CRITICAL{RESET}"
    if sev == "HIGH":     return f"{ORANGE}HIGH{RESET}"
    if sev == "MEDIUM":   return f"{YELLOW}MEDIUM{RESET}"
    if sev == "LOW":      return f"{GREEN}LOW{RESET}"
    return sev

# ─── Port Scan ────────────────────────────────────────────────
def grab_banner(ip, port):
    try:
        sock = socket.socket()
        sock.settimeout(TIMEOUT)
        sock.connect((ip, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()
        return banner[:300] if banner else None
    except:
        return None

def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        result = sock.connect_ex((ip, port))
        sock.close()
        if result == 0:
            try:    service = socket.getservbyport(port)
            except: service = "unknown"
            banner = grab_banner(ip, port)
            return (port, service, banner)
        return None
    except:
        return None

def run_portscan(ip):
    open_ports = []
    print(f"\n{BLUE}[*] Escaneando {ip} — portas {PORT_RANGE[0]}-{PORT_RANGE[1]}...{RESET}\n")

    with concurrent.futures.ThreadPoolExecutor(max_workers=THREADS) as executor:
        futures = {
            executor.submit(scan_port, ip, port): port
            for port in range(PORT_RANGE[0], PORT_RANGE[1] + 1)
        }
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                port, service, banner = result
                open_ports.append(result)
                banner_preview = (banner or "sem banner")[:55]
                print(f"  {GREEN}[ABERTA]{RESET} {port:<6} | {service:<15} | {banner_preview}")

    return open_ports

# ─── Banner Parsing ───────────────────────────────────────────
def parse_banners(scan_results):
    findings = []
    for port, service, banner in scan_results:
        if not banner:
            continue
        for pattern, template in BANNER_PATTERNS:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                version = match.group(1)
                findings.append({
                    "port"    : port,
                    "service" : service,
                    "product" : template.split(" {}")[0],
                    "version" : version,
                    "query"   : template.format(version),
                    "banner"  : banner[:80],
                })
    return findings

# ─── NVD API ──────────────────────────────────────────────────
def search_cves_nvd(keyword, max_results=10):
    params = urllib.parse.urlencode({
        "keywordSearch" : keyword,
        "resultsPerPage": max_results,
    })
    try:
        req = urllib.request.Request(
            f"{NVD_API}?{params}",
            headers={"User-Agent": "CVEPrioritizer/1.0"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())

        cves = []
        for item in data.get("vulnerabilities", []):
            cve = item["cve"]
            cid = cve["id"]

            desc = next(
                (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
                ""
            )

            score    = 0.0
            severity = "N/A"
            vector   = ""
            metrics  = cve.get("metrics", {})

            if "cvssMetricV31" in metrics:
                m        = metrics["cvssMetricV31"][0]["cvssData"]
                score    = float(m.get("baseScore", 0))
                severity = m.get("baseSeverity", "N/A")
                vector   = m.get("attackVector", "")
            elif "cvssMetricV30" in metrics:
                m        = metrics["cvssMetricV30"][0]["cvssData"]
                score    = float(m.get("baseScore", 0))
                severity = m.get("baseSeverity", "N/A")
                vector   = m.get("attackVector", "")
            elif "cvssMetricV2" in metrics:
                m        = metrics["cvssMetricV2"][0]["cvssData"]
                score    = float(m.get("baseScore", 0))
                severity = "V2"
                vector   = m.get("accessVector", "")

            cves.append({
                "id"      : cid,
                "score"   : score,
                "severity": severity,
                "vector"  : vector,
                "desc"    : desc,
            })

        return cves
    except Exception as e:
        return []

# ─── CISA KEV ─────────────────────────────────────────────────
def load_kev():
    """Baixa a lista KEV da CISA e retorna um set de CVE IDs."""
    try:
        req = urllib.request.Request(
            KEV_URL,
            headers={"User-Agent": "CVEPrioritizer/1.0"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        kev_ids = {v["cveID"] for v in data.get("vulnerabilities", [])}
        print(f"  {GREEN}[KEV] {len(kev_ids)} CVEs carregados da CISA{RESET}")
        return kev_ids
    except:
        print(f"  {YELLOW}[KEV] Falha ao carregar lista CISA (offline?){RESET}")
        return set()

# ─── Searchsploit ─────────────────────────────────────────────
def has_public_exploit(product, version):
    """Retorna (bool, lista_de_exploits)"""
    try:
        query  = f"{product} {version}"
        result = subprocess.run(
            ["searchsploit", "--colour", "-t", query],
            capture_output=True, text=True, timeout=10
        )
        lines = [
            l for l in result.stdout.splitlines()
            if l.strip() and "No Results" not in l
            and "-----" not in l and "Exploit Title" not in l
        ]
        return (len(lines) > 0, lines[:5])
    except FileNotFoundError:
        return (False, ["searchsploit não instalado"])
    except:
        return (False, [])

# ─── Motor de Pontuação de Prioridade ────────────────────────
def calculate_priority_score(cve, port, in_kev, has_exploit):
    """
    Calcula score de prioridade de 0 a 100.

    Componentes:
      - CVSS Base Score      → até 30 pts
      - Exploit público      → até 25 pts
      - Está no KEV          → 20 pts
      - Tipo de vuln (desc)  → até 40 pts
      - Vetor de ataque      → até 10 pts
      - Exposição do serviço → até 30 pts
    """
    total = 0

    # 1. CVSS Score (normalizado para 30)
    cvss = float(cve.get("score", 0))
    total += (cvss / 10) * 30

    # 2. Exploit público
    if has_exploit:
        total += 25

    # 3. CISA KEV
    if in_kev:
        total += 20

    # 4. Tipo de vulnerabilidade na descrição
    desc_lower = cve.get("desc", "").lower()
    max_type_weight = 0
    for keyword, weight in VULN_TYPE_WEIGHT.items():
        if keyword in desc_lower:
            max_type_weight = max(max_type_weight, weight)
    total += max_type_weight

    # 5. Vetor de ataque (NETWORK = mais acessível)
    vector = cve.get("vector", "").upper()
    if "NETWORK" in vector:
        total += 10
    elif "ADJACENT" in vector:
        total += 5
    elif "LOCAL" in vector:
        total += 2

    # 6. Exposição do serviço
    if port in SERVICE_EXPOSURE:
        _, exposure, weight = SERVICE_EXPOSURE[port]
        total += weight
    else:
        total += 5  # porta desconhecida, peso mínimo

    # Normaliza para 0-100
    return min(int(total), 100)

def get_priority_label(score):
    if score >= 80: return f"{RED}{BOLD}🔴 P1 — CRÍTICO{RESET}"
    if score >= 60: return f"{ORANGE}{BOLD}🟠 P2 — ALTO{RESET}"
    if score >= 40: return f"{YELLOW}🟡 P3 — MÉDIO{RESET}"
    return f"{GREEN}🟢 P4 — BAIXO{RESET}"

def detect_vuln_type(desc):
    desc_lower = desc.lower()
    found = []
    for keyword in VULN_TYPE_WEIGHT:
        if keyword in desc_lower:
            found.append(keyword.upper())
    return found[:3] if found else ["unknown"]

# ─── Relatório Final ──────────────────────────────────────────
def print_report(results):
    # Ordena por priority_score DESC
    results.sort(key=lambda x: x["priority_score"], reverse=True)

    print(f"\n{'='*70}")
    print(f"{BOLD}{CYAN}  RELATÓRIO DE PRIORIZAÇÃO DE CVEs{RESET}")
    print(f"  Alvo : {TARGET}")
    print(f"  Data : {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}")
    print(f"  Total: {len(results)} CVEs analisados")
    print(f"{'='*70}\n")

    # Conta por prioridade
    p1 = sum(1 for r in results if r["priority_score"] >= 80)
    p2 = sum(1 for r in results if 60 <= r["priority_score"] < 80)
    p3 = sum(1 for r in results if 40 <= r["priority_score"] < 60)
    p4 = sum(1 for r in results if r["priority_score"] < 40)

    print(f"  {RED}P1 (Crítico): {p1:>3}{RESET}  |  "
          f"{ORANGE}P2 (Alto): {p2:>3}{RESET}  |  "
          f"{YELLOW}P3 (Médio): {p3:>3}{RESET}  |  "
          f"{GREEN}P4 (Baixo): {p4:>3}{RESET}")
    print(f"\n{'─'*70}\n")

    for i, r in enumerate(results, 1):
        col = color_priority(r["priority_score"])
        print(f"{col}  [{i:02d}] {r['cve_id']}  |  Score: {r['priority_score']:>3}/100  {get_priority_label(r['priority_score'])}{RESET}")
        print(f"       Serviço  : Porta {r['port']} ({r['product']} {r['version']})")
        print(f"       CVSS     : {r['cvss_score']:>4}  Severidade: {color_severity(r['cvss_severity'])}")
        print(f"       Tipo     : {', '.join(r['vuln_types'])}")
        print(f"       Exploit  : {'✅ Público (searchsploit)' if r['has_exploit'] else '❌ Não encontrado'}")
        print(f"       KEV CISA : {'⚠️  EXPLORADO NA WILD!' if r['in_kev'] else '—'}")
        print(f"       Vetor    : {r['attack_vector'] or 'N/A'}")
        print(f"       Desc     : {r['desc'][:100]}...")
        if r["exploit_list"]:
            print(f"       {YELLOW}Exploits locais:{RESET}")
            for exp in r["exploit_list"]:
                print(f"         └─ {exp}")
        print(f"\n{'─'*70}\n")

    # Recomendação de ordem de ataque
    print(f"\n{BOLD}{CYAN}  🎯 ORDEM DE ATAQUE RECOMENDADA:{RESET}\n")
    for i, r in enumerate(results[:5], 1):
        print(f"  {i}. {r['cve_id']} — Porta {r['port']} ({r['product']} {r['version']}) — Score {r['priority_score']}/100")

    print(f"\n{'='*70}")
    print(f"  ⚠️  Use apenas em ambientes com autorização.")
    print(f"{'='*70}\n")

# ─── Main ─────────────────────────────────────────────────────
def main():
    print(f"\n{BOLD}{CYAN}{'='*70}")
    print(f"  CVE PRIORITIZER — {TARGET}")
    print(f"  Modo: Port Scan → Banner Grab → NVD → KEV → Searchsploit → Rank")
    print(f"{'='*70}{RESET}")

    # 1. Resolve IP
    try:
        ip = socket.gethostbyname(TARGET)
        print(f"\n{GREEN}[+] IP resolvido: {ip}{RESET}")
    except:
        print(f"{RED}[ERRO] Não foi possível resolver: {TARGET}{RESET}")
        sys.exit(1)

    # 2. Port Scan
    open_ports = run_portscan(ip)
    if not open_ports:
        print(f"\n{YELLOW}[!] Nenhuma porta aberta.{RESET}")
        sys.exit(0)

    # 3. Parse de banners
    print(f"\n{BLUE}[*] Extraindo versões dos banners...{RESET}")
    findings = parse_banners(open_ports)
    if not findings:
        print(f"{YELLOW}[!] Nenhuma versão identificada.{RESET}")
        sys.exit(0)
    for f in findings:
        print(f"  {GREEN}[+]{RESET} Porta {f['port']} — {f['product']} {f['version']}")

    # 4. Carrega KEV
    print(f"\n{BLUE}[*] Carregando lista CISA KEV...{RESET}")
    kev_set = load_kev()

    # 5. Para cada produto: busca CVEs + prioriza
    all_results = []

    for f in findings:
        print(f"\n{BLUE}[*] Buscando CVEs para: {f['query']}{RESET}")
        cves = search_cves_nvd(f["query"])

        if not cves:
            print(f"  {YELLOW}[!] Nenhum CVE encontrado.{RESET}")
            continue

        print(f"  {GREEN}[+] {len(cves)} CVE(s) encontrado(s){RESET}")

        # Verifica exploit no searchsploit (uma vez por produto)
        exploit_found, exploit_list = has_public_exploit(f["product"], f["version"])

        for cve in cves:
            in_kev         = cve["id"] in kev_set
            priority_score = calculate_priority_score(
                cve, f["port"], in_kev, exploit_found
            )
            vuln_types = detect_vuln_type(cve["desc"])

            all_results.append({
                "cve_id"        : cve["id"],
                "port"          : f["port"],
                "product"       : f["product"],
                "version"       : f["version"],
                "cvss_score"    : cve["score"],
                "cvss_severity" : cve["severity"],
                "attack_vector" : cve["vector"],
                "desc"          : cve["desc"],
                "vuln_types"    : vuln_types,
                "has_exploit"   : exploit_found,
                "exploit_list"  : exploit_list if exploit_found else [],
                "in_kev"        : in_kev,
                "priority_score": priority_score,
            })

    if not all_results:
        print(f"\n{YELLOW}[!] Nenhum resultado para priorizar.{RESET}")
        sys.exit(0)

    # 6. Relatório
    print_report(all_results)

if __name__ == "__main__":
    main()
