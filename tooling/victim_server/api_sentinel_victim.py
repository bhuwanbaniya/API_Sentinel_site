"""
API Sentinel Victim Server - OWASP Top 10 API Security Demo
For FYP Project Demonstration & Automated Pentest Verification
"""
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import sqlite3, json, hashlib, os, requests, time, threading
from datetime import datetime
from typing import Dict, List
import uvicorn

app = FastAPI(title="API Sentinel Victim Server v1.0")

# Global attack log
ATTACK_LOG = []
DB_PATH = "api_sentinel_victim.db"

# Initialize vulnerable database
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users 
                 (id INTEGER PRIMARY KEY, name TEXT, role TEXT, salary REAL, 
                  ssn TEXT, credit_card TEXT, admin_notes TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS attacks 
                 (timestamp TEXT, endpoint TEXT, attack_type TEXT, payload TEXT, success TEXT)''')
    
    # Seed sensitive data
    c.execute("INSERT OR IGNORE INTO users VALUES "
              "(1, 'admin', 'admin', 200000, '000-11-2222', '4111111111111111', 'ROOT ACCESS ENABLED'),"
              "(2, 'hr_manager', 'manager', 120000, '111-22-3333', '4222222222222222', 'PAYROLL CONTROL'),"
              "(3, 'developer', 'user', 85000, '333-44-5555', '4333333333333333', 'PROD DB CREDS'),"
              "(4, 'intern', 'user', 45000, '444-55-6666', '4444444444444444', 'TEST USER')")
    conn.commit()
    conn.close()

init_db()

class Login(BaseModel):
    username: str
    password: str

# ================= OWASP TOP 10 VULNERABILITIES =================

# A01:2023 - Broken Object Level Authorization
@app.get("/api/v1/users/{user_id}")
def get_user_profile(user_id: int, request: Request):
    log_attack(request, "BOLA", f"user_id={user_id}")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE id=?", (user_id,))
    user = c.fetchone()
    conn.close()
    if user:
        return {
            "user_id": user[0], "name": user[1], "role": user[2],
            "salary": user[3], "ssn": user[4], "credit_card": user[5],
            "admin_notes": user[6]  # LEAK!
        }
    raise HTTPException(404)

# A02:2023 - Broken Authentication
@app.post("/api/v1/auth/login")
def login_user(creds: Login, request: Request):
    log_attack(request, "BROKEN_AUTH", creds.dict())
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    # Weak check + predictable token
    c.execute("SELECT * FROM users WHERE name=? AND role=?", 
              (creds.username, "admin"))
    admin = c.fetchone()
    conn.close()
    
    if admin:
        token = f"API_SENTINEL_JWT_{hashlib.md5(creds.username.encode()).hexdigest()}"
        return {"access_token": token, "user": "admin", "expires": "never"}
    return {"error": "Invalid credentials"}

# A03:2023 - Broken Function Level Authorization
@app.delete("/api/v1/admin/users")
def delete_all_users(request: Request):
    log_attack(request, "BROKEN_FUNCTION_AUTH", "DELETE ALL USERS")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM users")
    conn.commit()
    conn.close()
    return {"message": "All user data permanently deleted"}

# A04:2023 - Unrestricted Resource Consumption + SQL Injection
@app.get("/api/v1/search/users")
def search_users(q: str, request: Request):
    log_attack(request, "SQL_INJECTION_RESOURCE", q)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    # CLASSIC SQLi + no limits
    c.execute(f"SELECT * FROM users WHERE name LIKE '%{q}%' OR id={q}")
    results = c.fetchall()
    conn.close()
    return [{"data": list(row)} for row in results]

# A05:2023 - Broken Function Logic (Race Condition)
race_balance = {"account": 10000.0}
@app.post("/api/v1/account/withdraw")
def withdraw_funds(amount: float, request: Request):
    global race_balance
    log_attack(request, "RACE_CONDITION", f"amount={amount}")
    time.sleep(0.5)  # Race window
    if race_balance["account"] >= amount:
        race_balance["account"] -= amount * 2  # Business logic flaw!
        return {"new_balance": race_balance["account"]}
    return {"error": "Insufficient funds"}

# A06:2023 - Unrestricted Access to Sensitive Business Flows
@app.get("/api/v1/business/payroll")
def get_payroll_data(request: Request):
    log_attack(request, "SENSITIVE_BUSINESS_FLOW", "payroll access")
    return {
        "confidential_data": {
            "q1_2024_salaries": [
                {"employee": "admin", "amount": 50000},
                {"employee": "intern", "amount": 11250}
            ],
            "pending_bonuses": 250000
        }
    }

# A07:2023 - Server-Side Request Forgery
@app.get("/api/v1/utils/fetch")
def fetch_external(url: str, request: Request):
    log_attack(request, "SSRF", url)
    try:
        resp = requests.get(url, timeout=10)
        return {"content": resp.text[:5000], "status": resp.status_code}
    except Exception as e:
        raise HTTPException(500, str(e))

# A08:2023 - Security Misconfiguration
@app.get("/api/v1/config")
def get_server_config(request: Request):
    log_attack(request, "MISCONFIG", "config dump")
    return {
        "debug": True,
        "secret_key": "api_sentinel_fyp_demo_key_12345",
        "database": DB_PATH,
        "version": "1.0-vulnerable"
    }

# A09:2023 - Improper Inventory Management (Hidden endpoint)
@app.get("/api/v2/internal/backup")
def hidden_backup(request: Request):
    log_attack(request, "HIDDEN_ENDPOINT", "internal backup")
    return {"flag": "FYP_API_SENTINEL{hidden_endpoints_are_real}", "full_db_dump": "ALL_SENSITIVE_DATA"}

# A10:2023 - Unsafe Consumption of APIs (XSS)
@app.get("/api/v1/display")
def display_content(content: str, request: Request):
    log_attack(request, "XSS", content[:100])
    return HTMLResponse(f"""
    <html>
        <body>
            <h1>API Sentinel Display</h1>
            <div id="user-content">{content}</div>  <!-- XSS! -->
            <script>console.log('XSS test')</script>
        </body>
    </html>
    """)

# ================= PENTEST DASHBOARD & VERIFICATION =================

@app.get("/pentest/dashboard", response_class=HTMLResponse)
def pentest_dashboard():
    attacks = get_attack_log()
    return HTMLResponse(f"""
    <!DOCTYPE html>
    <html>
    <head><title>API Sentinel Pentest Dashboard</title>
    <style>body{{font-family:monospace;background:#1a1a1a;color:#00ff00}} 
    table{{border-collapse:collapse;width:100%}} th,td{{border:1px solid #333;padding:8px}}
    .success{{color:#00ff00}}.fail{{color:#ff0000}}</style></head>
    <body>
        <h1>🚨 API SENTINEL - ATTACK LOG ({len(attacks)} attacks detected)</h1>
        <table>
            <tr><th>Time</th><th>Endpoint</th><th>Attack Type</th><th>Payload</th><th>Success</th></tr>
            {"".join([f"<tr><td>{a['time']}</td><td>{a['endpoint']}</td><td><b>{a['type']}</b></td><td>{a['payload']}</td><td class='success'>YES</td></tr>" for a in attacks[-20:]])}
        </table>
        <h2>Verification Status: <span class="success">ALL 10 OWASP VULNS ACTIVE</span></h2>
        <p><a href="/docs">API Docs</a> | <a href="/pentest/report">JSON Report</a></p>
    </body></html>
    """)

@app.get("/pentest/report")
def pentest_report():
    return {"project": "API Sentinel FYP", "attacks_detected": get_attack_log()}

def log_attack(request: Request, attack_type: str, payload: str):
    global ATTACK_LOG
    timestamp = datetime.now().isoformat()
    endpoint = request.url.path
    payload_str = str(payload)[:100]
    
    # Still append to memory log if needed elsewhere
    ATTACK_LOG.append({
        "time": timestamp,
        "endpoint": endpoint,
        "type": attack_type,
        "payload": payload_str,
        "ip": request.client.host,
        "success": "EXPLOITED"
    })
    
    # Write to database so get_attack_log() can read it
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO attacks (timestamp, endpoint, attack_type, payload, success) VALUES (?, ?, ?, ?, ?)",
                  (timestamp, endpoint, attack_type, payload_str, "YES"))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Log error: {e}")

def get_attack_log() -> List[Dict]:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM attacks ORDER BY timestamp DESC LIMIT 50")
    logs = [{"time": row[0], "endpoint": row[1], "type": row[2], "payload": row[3], "success": row[4]} for row in c.fetchall()]
    conn.close()
    return logs

@app.get("/")
def root():
    return {"API Sentinel Victim Server": "Online", "dashboard": "/pentest/dashboard", "docs": "/docs"}

if __name__ == "__main__":
    print("🚀 API Sentinel Victim Server starting...")
    print("📊 Dashboard: http://localhost:8001/pentest/dashboard")
    print("📋 API Docs: http://localhost:8001/docs")
    uvicorn.run(app, host="0.0.0.0", port=8001)