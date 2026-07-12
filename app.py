import os, sys
from flask import Flask, render_template, request, jsonify, send_file
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

# ── Load environment ────────────────────────
BASE = os.path.dirname(os.path.abspath(__file__))
ENV  = os.path.join(BASE, ".env")
load_dotenv(ENV)

VT_KEY = os.getenv("VIRUSTOTAL_API_KEY","")
print(f"ENV PATH = {ENV}")
print(f"VT KEY = {VT_KEY[:20]}..." if VT_KEY else "VT KEY = NOT FOUND")

sys.path.insert(0, BASE)

from module1_phishing.scanner import scan_url
from module2_malware.scanner  import scan_file
from module3_report.generator import generate_report

app = Flask(__name__, template_folder=os.path.join(BASE,"templates"))
app.secret_key = os.getenv("FLASK_SECRET_KEY","cybershield2025")

UPLOAD_DIR  = os.path.join(BASE, "uploads");  os.makedirs(UPLOAD_DIR,  exist_ok=True)
REPORTS_DIR = os.path.join(BASE, "reports");  os.makedirs(REPORTS_DIR, exist_ok=True)

ALLOWED = {"exe","dll","pdf","doc","docx","zip","com","txt","bat"}
MAX_MB  = 10

last = {"phishing": None, "malware": None}

def allowed(fname):
    return "." in fname and fname.rsplit(".",1)[1].lower() in ALLOWED

# ── Routes ──────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan_url", methods=["POST"])
def api_scan_url():
    try:
        data = request.get_json(force=True, silent=True) or {}
        url  = str(data.get("url","")).strip()
        if not url:
            return jsonify({"error":"No URL provided"}), 400
        result = scan_url(url)
        last["phishing"] = result
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/scan_file", methods=["POST"])
def api_scan_file():
    try:
        if "file" not in request.files:
            return jsonify({"error":"No file in request"}), 400
        f = request.files["file"]
        if not f or f.filename == "":
            return jsonify({"error":"No file selected"}), 400
        if not allowed(f.filename):
            return jsonify({"error":f"File type not allowed. OK types: {', '.join(sorted(ALLOWED))}"}), 400
        f.seek(0,2); mb = f.tell()/(1024*1024); f.seek(0)
        if mb > MAX_MB:
            return jsonify({"error":f"File too large (max {MAX_MB}MB)"}), 400
        fname    = secure_filename(f.filename)
        fpath    = os.path.join(UPLOAD_DIR, fname)
        f.save(fpath)
        try:
            result = scan_file(fpath)
            last["malware"] = result
            return jsonify(result)
        finally:
            if os.path.exists(fpath):
                os.remove(fpath)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/generate_report", methods=["POST"])
def api_generate_report():
    try:
        ph = last.get("phishing")
        mw = last.get("malware")
        if not ph and not mw:
            return jsonify({"error":"Run at least one scan first"}), 400
        path = generate_report(phishing_result=ph, malware_result=mw,
                               output_dir=REPORTS_DIR)
        return jsonify({"success":True, "filename":os.path.basename(path)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/download_report/<fname>")
def download_report(fname):
    fname = secure_filename(fname)
    fpath = os.path.join(REPORTS_DIR, fname)
    if not os.path.exists(fpath):
        return jsonify({"error":"File not found"}), 404
    return send_file(fpath, as_attachment=True,
                     download_name=fname, mimetype="application/pdf")

@app.route("/clear_results", methods=["POST"])
def clear_results():
    last["phishing"] = None
    last["malware"]  = None
    return jsonify({"success":True})

@app.route("/status")
def status():
    return jsonify({
        "status":   "running",
        "vt_key":   bool(VT_KEY),
        "env_path": ENV,
        "has_ph":   last["phishing"] is not None,
        "has_mw":   last["malware"]  is not None,
    })

if __name__ == "__main__":
    print("\n"+"="*48)
    print("  CyberShield AI - Starting...")
    print("  Open browser: http://127.0.0.1:5000")
    print("="*48+"\n")
    app.run(debug=True, host="0.0.0.0", port=5000)