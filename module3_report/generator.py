import os
from datetime import datetime
from fpdf import FPDF

# Colours
DARK_BLUE   = (26,  58,  92)
MID_BLUE    = (0,  119, 182)
LIGHT_BLUE  = (235, 245, 252)
RED         = (194,  44,  44)
LIGHT_RED   = (252, 228, 228)
GREEN       = (39,  105,  77)
LIGHT_GREEN = (220, 245, 230)
ORANGE      = (180,  90,   6)
LIGHT_ORANGE= (255, 240, 210)
GREY        = (108, 117, 130)
LIGHT_GREY  = (245, 246, 248)
WHITE       = (255, 255, 255)
BLACK       = (20,  20,  20)


def clean(text):
    """Remove characters not supported by Helvetica/Latin-1."""
    replacements = {
        '\u2014': '-',   # em dash
        '\u2013': '-',   # en dash
        '\u2018': "'",   # left single quote
        '\u2019': "'",   # right single quote
        '\u201c': '"',   # left double quote
        '\u201d': '"',   # right double quote
        '\u2022': '*',   # bullet
        '\u25b8': '>',   # small triangle
        '\u2713': 'OK',  # checkmark
        '\u2717': 'X',   # cross
        '\u26a0': '!',   # warning
        '\u2623': '[BIO]',
        '\u2705': '[OK]',
    }
    for char, replacement in replacements.items():
        text = text.replace(char, replacement)
    # Remove any remaining non-latin1 characters
    return text.encode('latin-1', errors='replace').decode('latin-1')


class CyberShieldReport(FPDF):
    def __init__(self):
        super().__init__(orientation="P", unit="mm", format="A4")
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(20, 20, 20)
        self.add_page()

    def header(self):
        pass  # custom header only on first page

    def footer(self):
        self.set_y(-14)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*GREY)
        self.cell(0, 5,
            clean(f"CyberShield AI | MSCCS-404 | Goswami AdityaKumar | "
                  f"Page {self.page_no()} | {datetime.now().strftime('%d %b %Y')}"),
            align="C")

    def cover_header(self):
        self.set_fill_color(*DARK_BLUE)
        self.rect(0, 0, 210, 36, "F")
        self.set_y(7)
        self.set_font("Helvetica", "B", 20)
        self.set_text_color(*WHITE)
        self.cell(0, 9, "CyberShield AI", align="C", ln=True)
        self.set_font("Helvetica", "", 11)
        self.cell(0, 7, "Threat Intelligence Report", align="C", ln=True)
        self.set_font("Helvetica", "", 9)
        self.cell(0, 6, "MSCCS-404 | AI-Based Phishing & Malware Detection System", align="C", ln=True)
        self.set_y(42)

    def section_title(self, title, color=DARK_BLUE):
        self.ln(4)
        self.set_fill_color(*color)
        self.rect(self.get_x(), self.get_y(), 4, 8, "F")
        self.set_x(self.get_x() + 6)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*color)
        self.cell(0, 8, clean(title), ln=True)
        self.set_text_color(*BLACK)
        self.ln(2)

    def kv_row(self, key, value, shade=False):
        if shade:
            self.set_fill_color(*LIGHT_GREY)
        else:
            self.set_fill_color(*WHITE)
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(*DARK_BLUE)
        self.cell(55, 7, clean(str(key)), fill=True, border=0)
        self.set_font("Helvetica", "", 10)
        self.set_text_color(*BLACK)
        self.multi_cell(0, 7, clean(str(value)), fill=True, border=0)

    def verdict_box(self, verdict, confidence, label):
        self.ln(3)
        if verdict in ("PHISHING", "MALICIOUS"):
            bg, fg = LIGHT_RED, RED
        elif verdict == "SUSPICIOUS":
            bg, fg = LIGHT_ORANGE, ORANGE
        else:
            bg, fg = LIGHT_GREEN, GREEN

        y = self.get_y()
        self.set_fill_color(*bg)
        self.set_draw_color(*fg)
        self.rect(20, y, 170, 22, "FD")
        self.set_fill_color(*fg)
        self.rect(20, y, 5, 22, "F")

        self.set_xy(28, y + 3)
        self.set_font("Helvetica", "B", 18)
        self.set_text_color(*fg)
        self.cell(80, 8, clean(verdict), ln=False)

        self.set_font("Helvetica", "", 10)
        self.cell(0, 8, clean(f"Confidence: {confidence}%  |  {label}"), align="R", ln=True)

        icons = {
            "PHISHING":  "Phishing URL Detected",
            "MALICIOUS": "Malicious File Detected",
            "SUSPICIOUS":"Suspicious - Review Recommended",
            "SAFE":      "No Threat Detected",
            "CLEAN":     "File Appears Clean"
        }
        self.set_xy(28, y + 13)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*GREY)
        self.cell(0, 6, clean(icons.get(verdict, verdict)), ln=True)
        self.set_text_color(*BLACK)
        self.ln(4)

    def reasons_list(self, reasons):
        if not reasons:
            self.set_font("Helvetica", "I", 10)
            self.set_text_color(*GREY)
            self.cell(0, 6, "No specific indicators detected.", ln=True)
            self.set_text_color(*BLACK)
            return
        for i, reason in enumerate(reasons, 1):
            self.set_font("Helvetica", "B", 10)
            self.set_text_color(*MID_BLUE)
            self.cell(8, 6, f"{i}.", ln=False)
            self.set_font("Helvetica", "", 10)
            self.set_text_color(*BLACK)
            self.multi_cell(0, 6, clean(str(reason)))

    def features_table(self, features):
        col_w = 85
        shade = False
        items = [(k, v) for k, v in features.items()
                 if k not in ('error',) and not isinstance(v, (dict, list))]
        for i in range(0, len(items), 2):
            if shade:
                self.set_fill_color(*LIGHT_GREY)
            else:
                self.set_fill_color(*WHITE)
            shade = not shade
            k0, v0 = items[i]
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(*DARK_BLUE)
            self.cell(col_w, 6, clean(k0.replace("_", " ").title()), fill=True, border=0)
            self.set_font("Helvetica", "", 9)
            self.set_text_color(*BLACK)
            self.cell(col_w, 6, clean(str(v0)), fill=True, border=0)
            if i + 1 < len(items):
                k1, v1 = items[i+1]
                self.set_font("Helvetica", "B", 9)
                self.set_text_color(*DARK_BLUE)
                self.cell(col_w, 6, clean(k1.replace("_", " ").title()), fill=True, border=0)
                self.set_font("Helvetica", "", 9)
                self.set_text_color(*BLACK)
                self.cell(0, 6, clean(str(v1)), fill=True, border=0)
            self.ln()


def generate_report(phishing_result=None, malware_result=None,
                    output_dir=".", filename=None):
    if not filename:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"CyberShield_Report_{ts}.pdf"

    output_path = os.path.join(output_dir, filename)
    os.makedirs(output_dir, exist_ok=True)

    pdf = CyberShieldReport()
    pdf.cover_header()

    # Report Info
    pdf.section_title("Report Information")
    now = datetime.now()
    pdf.kv_row("Report ID",      f"CSA-{now.strftime('%Y%m%d%H%M%S')}", shade=True)
    pdf.kv_row("Generated On",   now.strftime("%d %B %Y, %H:%M:%S"))
    pdf.kv_row("Generated By",   "CyberShield AI - MSCCS-404 Project", shade=True)
    pdf.kv_row("Student",        "Goswami AdityaKumar | 824152518687MSCCS")
    pdf.kv_row("Classification", "CONFIDENTIAL - For Academic Use Only", shade=True)
    pdf.ln(4)

    # Executive Summary
    pdf.section_title("Executive Summary")
    threats = 0
    parts   = []
    if phishing_result:
        v = phishing_result.get("verdict", "SAFE")
        if v in ("PHISHING", "SUSPICIOUS"):
            threats += 1
            parts.append(
                f"A {v.lower()} URL was detected with "
                f"{phishing_result.get('confidence', 0)}% confidence."
            )
        else:
            parts.append("The scanned URL appears safe.")
    if malware_result:
        v = malware_result.get("verdict", "CLEAN")
        if v in ("MALICIOUS", "SUSPICIOUS"):
            threats += 1
            parts.append(
                f"A {v.lower()} file was detected with "
                f"{malware_result.get('confidence', 0)}% confidence. "
                f"Threat: {malware_result.get('threat_name', 'Unknown')}."
            )
        else:
            parts.append("The uploaded file appears clean.")

    if threats == 0:
        overall = "No significant threats detected in this scan."
    elif threats == 1:
        overall = "1 threat detected. Immediate action recommended."
    else:
        overall = f"{threats} threats detected. Immediate containment strongly recommended."

    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(*BLACK)
    pdf.multi_cell(0, 7, clean(overall + " " + " ".join(parts) +
        " This report provides detailed findings and remediation steps."))
    pdf.ln(2)

    # Risk Table
    pdf.section_title("Risk Assessment Overview")
    headers = ["Scan Type", "Target", "Verdict", "Confidence", "Risk"]
    col_w   = 38
    pdf.set_fill_color(*DARK_BLUE)
    pdf.set_text_color(*WHITE)
    pdf.set_font("Helvetica", "B", 10)
    for h in headers:
        pdf.cell(col_w, 8, h, fill=True, border=1, align="C")
    pdf.ln()

    rows = []
    if phishing_result:
        url   = phishing_result.get("url", "")
        short = url[:30] + "..." if len(url) > 30 else url
        v     = phishing_result.get("verdict", "SAFE")
        c     = phishing_result.get("confidence", 0)
        risk  = "CRITICAL" if c>=75 else "HIGH" if c>=50 else "MEDIUM" if c>=30 else "LOW"
        rows.append(["URL Scan", short, v, f"{c}%", risk])
    if malware_result:
        fn   = malware_result.get("filename", "")[:20]
        v    = malware_result.get("verdict", "CLEAN")
        c    = malware_result.get("confidence", 0)
        risk = "CRITICAL" if c>=75 else "HIGH" if c>=50 else "MEDIUM" if c>=30 else "LOW"
        rows.append(["File Scan", fn, v, f"{c}%", risk])

    for i, row in enumerate(rows):
        shade_fill = LIGHT_GREY if i % 2 == 0 else WHITE
        for j, cell in enumerate(row):
            if j == 2:
                if cell in ("PHISHING","MALICIOUS"):
                    pdf.set_fill_color(*LIGHT_RED); pdf.set_text_color(*RED)
                elif cell == "SUSPICIOUS":
                    pdf.set_fill_color(*LIGHT_ORANGE); pdf.set_text_color(*ORANGE)
                else:
                    pdf.set_fill_color(*LIGHT_GREEN); pdf.set_text_color(*GREEN)
                pdf.set_font("Helvetica", "B", 9)
            else:
                pdf.set_fill_color(*shade_fill)
                pdf.set_text_color(*BLACK)
                pdf.set_font("Helvetica", "", 9)
            pdf.cell(col_w, 7, clean(str(cell)), fill=True, border=1, align="C")
        pdf.ln()
    pdf.set_text_color(*BLACK)
    pdf.ln(4)

    # Module 1 Results
    if phishing_result:
        pdf.section_title("Module 1 - Phishing URL Analysis", color=MID_BLUE)
        pdf.kv_row("Scanned URL",   phishing_result.get("url","N/A"), shade=True)
        pdf.kv_row("Verdict",       phishing_result.get("verdict","N/A"))
        pdf.kv_row("Confidence",    f"{phishing_result.get('confidence',0)}%", shade=True)
        pdf.kv_row("Feature Score", f"{phishing_result.get('feature_score',0)}/100")

        vt = phishing_result.get("virustotal")
        if vt and not vt.get("error"):
            if vt.get("found") != False:
                pdf.kv_row("VirusTotal",
                    f"{vt.get('malicious',0)}/{vt.get('total',0)} engines flagged", shade=True)
            else:
                pdf.kv_row("VirusTotal", "URL not found in database", shade=True)
        elif vt and vt.get("error"):
            pdf.kv_row("VirusTotal", f"Note: {vt['error']}", shade=True)

        pt = phishing_result.get("phishtank")
        if pt and not pt.get("error"):
            status = "FOUND in phishing database" if pt.get("in_database") else "Not in database"
            pdf.kv_row("PhishTank", status)

        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(*DARK_BLUE)
        pdf.cell(0, 7, "Verdict:", ln=True)
        pdf.verdict_box(
            phishing_result.get("verdict","SAFE"),
            phishing_result.get("confidence",0),
            "URL Phishing Analysis"
        )
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(*DARK_BLUE)
        pdf.cell(0, 7, "Detection Reasons:", ln=True)
        pdf.set_text_color(*BLACK)
        pdf.reasons_list(phishing_result.get("reasons", []))

        feats = phishing_result.get("features", {})
        if feats and not feats.get("error"):
            pdf.ln(3)
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(*DARK_BLUE)
            pdf.cell(0, 7, "URL Feature Analysis:", ln=True)
            pdf.set_text_color(*BLACK)
            pdf.features_table(feats)

    # Module 2 Results
    if malware_result:
        if pdf.get_y() > 220:
            pdf.add_page()
        pdf.section_title("Module 2 - Malware File Analysis", color=(139, 0, 0))
        pdf.kv_row("File Name",   malware_result.get("filename","N/A"), shade=True)
        fsize = malware_result.get("file_size",
                malware_result.get("features",{}).get("file_size",0))
        pdf.kv_row("File Size",   f"{fsize:,} bytes ({fsize//1024} KB)")
        sha = malware_result.get("sha256","N/A")
        pdf.kv_row("SHA-256",     sha[:40]+"..." if len(sha)>40 else sha, shade=True)
        pdf.kv_row("MD5",         malware_result.get("md5","N/A"))
        pdf.kv_row("Verdict",     malware_result.get("verdict","N/A"), shade=True)
        pdf.kv_row("Confidence",  f"{malware_result.get('confidence',0)}%")
        pdf.kv_row("Threat Name", malware_result.get("threat_name","None detected"), shade=True)

        vt = malware_result.get("virustotal")
        if vt and not vt.get("error"):
            if vt.get("found"):
                pdf.kv_row("VirusTotal",
                    f"{vt.get('malicious',0)}/{vt.get('total',0)} engines flagged | "
                    f"{vt.get('threat_name','Unknown')}")
            else:
                pdf.kv_row("VirusTotal", "Hash not found in database")
        elif vt and vt.get("error"):
            pdf.kv_row("VirusTotal", f"Note: {vt['error']}")

        feats = malware_result.get("features", {})
        if feats.get("valid_pe"):
            pdf.kv_row("Valid PE",       "Yes", shade=True)
            pdf.kv_row("PE Sections",    str(feats.get("num_sections","N/A")))
            pdf.kv_row("Debug Info",
                "Present" if feats.get("has_debug") else "Not present", shade=True)
            pdf.kv_row("High Entropy",
                "Yes - likely packed/encrypted" if feats.get("entropy_high") else "No")
            s_apis = feats.get("suspicious_apis", [])
            if s_apis:
                pdf.kv_row("Suspicious APIs",
                    f"{len(s_apis)} found: {', '.join(str(a) for a in s_apis[:3])}", shade=True)

        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(*DARK_BLUE)
        pdf.cell(0, 7, "Verdict:", ln=True)
        pdf.verdict_box(
            malware_result.get("verdict","CLEAN"),
            malware_result.get("confidence",0),
            "Malware File Analysis"
        )
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(*DARK_BLUE)
        pdf.cell(0, 7, "Detection Reasons:", ln=True)
        pdf.set_text_color(*BLACK)
        pdf.reasons_list(malware_result.get("reasons", []))

    # Recommendations
    if pdf.get_y() > 230:
        pdf.add_page()
    pdf.section_title("Recommendations & Remediation")

    recs = []
    if phishing_result:
        v = phishing_result.get("verdict","SAFE")
        if v == "PHISHING":
            recs += [
                "[IMMEDIATE] Do NOT visit this URL. Close any open browser tabs immediately.",
                "[IMMEDIATE] Block this domain at your DNS firewall and web proxy.",
                "[24 HRS]   Report to Google Safe Browsing and PhishTank.",
                "[1 WEEK]   Conduct phishing awareness training for all users.",
            ]
        elif v == "SUSPICIOUS":
            recs += [
                "[CAUTION] Do not enter personal or financial information on this site.",
                "[REVIEW]  Verify the URL by checking the official website directly.",
            ]
    if malware_result:
        v = malware_result.get("verdict","CLEAN")
        if v == "MALICIOUS":
            recs += [
                "[IMMEDIATE] Delete this file. Do NOT execute it.",
                "[IMMEDIATE] Isolate the system if this file was already run.",
                "[IMMEDIATE] Run a full antivirus scan on the affected system.",
                "[24 HRS]   Review Windows Event Logs for suspicious activity.",
            ]
        elif v == "SUSPICIOUS":
            recs += [
                "[CAUTION] Do not execute this file without further analysis.",
                "[REVIEW]  Submit to VirusTotal manually for a second opinion.",
            ]
    if not recs:
        recs = ["No immediate action required. Continue routine security monitoring."]

    for rec in recs:
        parts2 = rec.split("]", 1)
        if len(parts2) == 2:
            tag  = parts2[0].strip("[") + "]"
            text = parts2[1].strip()
            if "IMMEDIATE" in tag:
                pdf.set_text_color(*RED)
            elif "24 HRS" in tag:
                pdf.set_text_color(*ORANGE)
            elif "CAUTION" in tag:
                pdf.set_text_color(*ORANGE)
            else:
                pdf.set_text_color(*MID_BLUE)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_fill_color(*LIGHT_GREY)
            pdf.cell(22, 7, clean(f"  {tag}"), fill=True, border=0)
            pdf.set_text_color(*BLACK)
            pdf.set_font("Helvetica", "", 10)
            pdf.multi_cell(0, 7, clean(f" {text}"), fill=True)
        else:
            pdf.set_font("Helvetica", "", 10)
            pdf.set_text_color(*BLACK)
            pdf.multi_cell(0, 7, clean(f"  {rec}"))
        pdf.ln(1)

    # Disclaimer
    pdf.ln(4)
    pdf.set_fill_color(*LIGHT_GREY)
    y = pdf.get_y()
    pdf.rect(20, y, 170, 18, "F")
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*GREY)
    pdf.set_y(y + 2)
    pdf.cell(0, 5, "DISCLAIMER", align="C", ln=True)
    pdf.set_font("Helvetica", "", 8)
    pdf.multi_cell(0, 5,
        "This report is generated by CyberShield AI for academic purposes (MSCCS-404). "
        "Results are based on automated analysis. Always verify findings with a "
        "qualified security professional before taking action.",
        align="C"
    )

    pdf.output(output_path)
    return output_path
