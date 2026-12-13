import argparse
import datetime
import json
import os
import socket
import subprocess
import urllib.parse
import requests

BRAIN_FILE = "brain.json"


def load_brain():
    default_data = {
        "entries": [],
        "scan_report": None
    }
    if not os.path.exists(BRAIN_FILE):
        return default_data
    try:
        with open(BRAIN_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return default_data
        data.setdefault("entries", [])
        data.setdefault("scan_report", None)
        return data
    except Exception:
        return default_data


def save_brain(data):
    with open(BRAIN_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def normalize_url(target):
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    return target


def check_security_headers(url):
    findings = []
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True)
        headers = {k.lower(): v for k, v in resp.headers.items()}

        important_headers = {
            "content-security-policy": ("متوسط", "نقص رأس Content-Security-Policy مما قد يزيد خطر هجمات XSS."),
            "x-frame-options": ("متوسط", "نقص رأس X-Frame-Options مما قد يعرض الصفحة لـ Clickjacking."),
            "x-content-type-options": ("منخفض", "نقص رأس X-Content-Type-Options: nosniff."),
            "strict-transport-security": ("متوسط", "نقص رأس Strict-Transport-Security (HSTS)."),
            "referrer-policy": ("منخفض", "نقص رأس Referrer-Policy."),
            "permissions-policy": ("منخفض", "نقص رأس Permissions-Policy.")
        }

        for h, (severity, desc) in important_headers.items():
            if h not in headers:
                findings.append({
                    "type": "Security Header",
                    "severity": severity,
                    "detail": desc
                })

        if "server" in headers:
            findings.append({
                "type": "Information Disclosure",
                "severity": "منخفض",
                "detail": f"السيرفر يكشف عن نوعه: {headers['server']}"
            })

        if "x-powered-by" in headers:
            findings.append({
                "type": "Information Disclosure",
                "severity": "منخفض",
                "detail": f"الهيدر يكشف عن التقنية المستخدمة: {headers['x-powered-by']}"
            })

        return resp.status_code, findings
    except Exception as e:
        return None, [{
            "type": "Connection Error",
            "severity": "تنبيه",
            "detail": f"تعذر الوصول للرابط عبر HTTP/HTTPS: {e}"
        }]


def check_sensitive_paths(base_url):
    parsed = urllib.parse.urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    sensitive_paths = [
        "/.env",
        "/.git/config",
        "/robots.txt",
        "/sitemap.xml",
        "/admin",
        "/phpmyadmin",
        "/backup.zip",
        "/config.php"
    ]
    exposed = []
    for path in sensitive_paths:
        full_url = root + path
        try:
            r = requests.get(full_url, timeout=6, allow_redirects=False)
            if r.status_code == 200:
                sev = "عالي" if path in ["/.env", "/.git/config", "/backup.zip", "/config.php"] else "منخفض"
                exposed.append({
                    "type": "Exposed Path",
                    "severity": sev,
                    "detail": f"المسار {path} أعطى استجابة 200 OK ({full_url})"
                })
        except Exception:
            pass
    return exposed


def run_nmap(host):
    try:
        cmd = ["nmap", "-F", "--open", "-T4", host]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return res.stdout.strip() if res.stdout else res.stderr.strip()
    except FileNotFoundError:
        return "أداة nmap غير مثبتة في هذه البيئة."
    except Exception as e:
        return f"حدث خطأ أثناء تشغيل nmap: {e}"


def scan_target(target):
    url = normalize_url(target)
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname

    ip_address = None
    if host:
        try:
            ip_address = socket.gethostbyname(host)
        except Exception:
            ip_address = None

    status_code, header_findings = check_security_headers(url)
    path_findings = check_sensitive_paths(url)
    nmap_output = run_nmap(host) if host else "تعذر استخراج اسم المضيف."

    all_findings = header_findings + path_findings

    report = {
        "target_input": target,
        "normalized_url": url,
        "host": host,
        "ip_address": ip_address,
        "http_status": status_code,
        "scanned_at": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "findings_count": len(all_findings),
        "findings": all_findings,
        "nmap_scan": nmap_output
    }

    brain = load_brain()
    brain["scan_report"] = report
    save_brain(brain)
    return report


def chat_answer(question):
    brain = load_brain()
    q_clean = question.strip().lower()
    for item in brain.get("entries", []):
        if str(item.get("question", "")).strip().lower() == q_clean:
            return item.get("answer", "")
    return "لسه ماتعلمتش إجابة السؤال ده.. ادخل على مكان التدريب وعلمهولي!"


def main():
    parser = argparse.ArgumentParser(description="AI System Core & Authorized Security Scanner")
    parser.add_argument("--scan", type=str, help="الرابط أو النطاق المصرح بفحصه")
    parser.add_argument("--ask", type=str, help="سؤال للشات من brain.json")
    args = parser.parse_args()

    if args.scan:
        rep = scan_target(args.scan)
        print(f"تم الفحص: {rep['normalized_url']} | عدد الملاحظات: {rep['findings_count']}")
    elif args.ask:
        print(chat_answer(args.ask))
    else:
        brain = load_brain()
        print(f"جاهز. عدد عناصر الشات: {len(brain.get('entries', []))}")


if __name__ == "__main__":
    main()
    
