REMEDIATION_GUIDE = {
    "Broken Authentication": {
        "advice": "Enforce authentication on all private routes. Ensure tokens are validated before processing requests.",
        "snippets": {
            "Python (Django)": "from rest_framework.permissions import IsAuthenticated\n@permission_classes([IsAuthenticated])",
            "Node.js (Express)": "const auth = require('./middleware/auth');\napp.get('/api/data', auth, (req, res) => { ... });",
            "Java (Spring)": "@PreAuthorize(\"isAuthenticated()\")\npublic ResponseEntity getData() { ... }",
            "PHP (Laravel)": "Route::middleware('auth:sanctum')->get('/user', ...);"
        }
    },
    "BOLA": {
        "advice": "Verify that the user requesting the resource actually owns it.",
        "snippets": {
            "Python (Django)": "obj = get_object_or_404(Model, id=id, user=request.user)",
            "PHP (Laravel)": "if ($item->user_id !== auth()->id()) { abort(403); }"
        }
    },
    "SQL Injection": {
        "advice": "Use Parameterized Queries or an ORM to prevent malicious input from executing as code.",
        "snippets": {
            "Python (Django)": "User.objects.filter(username=name) # ORM is safe",
            "Java (JPA)": "@Query(\"SELECT u FROM User u WHERE u.id = :id\")"
        }
    },
    "Missing Rate Limiting": {
        "advice": "Implement a rate-limiter (Throttling) to prevent DDoS and brute-force attacks.",
        "snippets": {
            "Node.js": "const limiter = rateLimit({ windowMs: 15*60*1000, max: 100 });",
            "Nginx": "limit_req_zone $binary_remote_addr zone=mylimit:10m rate=10r/s;"
        }
    },
    "Shadow Subdomain": {
        "advice": "Inventory all subdomains and decommission legacy or forgotten services. Ensure staging environments are not publicly accessible.",
        "snippets": {
            "DevOps": "Use tools like 'Subfinder' or 'Assetnote' for periodic discovery. Move staging to internal VPN.",
            "Cloudflare": "Enable Cloudflare Access (ZTNA) for all development subdomains."
        }
    },
    "Missing Security Headers": {
        "advice": "Add X-Content-Type-Options, X-Frame-Options, and a strict Content-Security-Policy (CSP) to the response headers.",
        "snippets": {
            "Nginx": "add_header X-Frame-Options SAMEORIGIN;\nadd_header Content-Security-Policy \"default-src 'self'\";",
            "Node.js (Helmet)": "const helmet = require('helmet');\napp.use(helmet());",
            "Python (Django)": "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n    # ...\n]\nSECURE_HSTS_SECONDS = 31536000"
        }
    },
    "Reflected XSS": {
        "advice": "Use context-aware output encoding. Avoid innerHTML and use textContent. Implement a strict CSP to block inline scripts.",
        "snippets": {
            "Javascript": "element.textContent = userData; // Safe\nelement.innerHTML = userData; // UNSAFE",
            "React": "return <div>{userData}</div>; // Auto-escaped"
        }
    },
    "OS Command Injection": {
        "advice": "Avoid executing shell commands. Use language-specific APIs. If execution is mandatory, never concatenate strings; use argument arrays with shell=False.",
        "snippets": {
            "Python": "import subprocess\nsubprocess.run(['ls', user_input], shell=False) # Safe",
            "Node.js": "const { execFile } = require('child_process');\nexecFile('ls', [user_input], (error, stdout) => { ... });"
        }
    },
    "Unencrypted Transport": {
        "advice": "Enforce TLS (HTTPS) across all endpoints. Redirect HTTP traffic to HTTPS and use HSTS.",
        "snippets": {
            "Nginx": "server {\n    listen 80;\n    return 301 https://$host$request_uri;\n}",
            "Apache": "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}%1 [R=301,L]"
        }
    },
    "PII Exposure": {
        "advice": "Filter sensitive fields (emails, phone numbers, credit cards) from API responses. Use data masking or tokenization for required sensitive fields.",
        "snippets": {
            "Python (Django)": "class UserSerializer(serializers.ModelSerializer):\n    class Meta:\n        exclude = ['password', 'ssn']",
            "Node.js": "const sanitize = (data) => {\n    const { ssn, ...safe } = data;\n    return safe;\n};"
        }
    },
    "SSRF": {
        "advice": "Never allow users to specify arbitrary URLs for server-side requests. Use an allowlist of permitted domains and validate IP addresses to block internal/private ranges (127.0.0.1, 169.254.x.x).",
        "snippets": {
            "Python": "ALLOWED_HOSTS = ['api.trusted.com']\nif urlparse(target).netloc not in ALLOWED_HOSTS: raise Error()",
            "Node.js": "const allowed = ['https://i.imgur.com'];\nif (!allowed.includes(userUrl)) return res.sendStatus(403);"
        }
    },
    "WAF Detected": {
        "advice": "Verify that the Web Application Firewall (WAF) is securely configured and logging dropped requests. WAFs provide defense-in-depth but should not replace secure API design.",
        "snippets": {
            "DevOps": "Ensure WAF rules are properly tuned to BLOCK mode for known signatures, and not just MONITOR. Regularly review WAF logs for false negatives."
        }
    }
}

def get_remediation(vulnerability_name):
    for key, info in REMEDIATION_GUIDE.items():
        if key.lower() in vulnerability_name.lower():
            return info
    return None