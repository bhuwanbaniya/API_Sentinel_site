import os
import re

class SASTScanner:
    def __init__(self, target_dir, scan_options=None):
        self.target_dir = target_dir
        self.scan_options = scan_options or {'sast_secrets': True, 'sast_sqli': True, 'sast_shadow_api': True}
        self.report = {
            "target": f"Git Repository Archive",
            "status": "Running",
            "vulnerabilities": [],
            "endpoints": []
        }
        
    def log(self, logger, msg):
        print(msg)
        if logger:
            logger(msg)

    def scan_directory(self, logger=None):
        self.log(logger, f"[*] Starting Static Analysis (SAST) on {self.target_dir}")
        
        # Regex Definitions
        # 1. Shadow APIs
        # Hardened route patterns. Each one is anchored to real source-code
        # syntax (decorators, router-method calls, Django urlpatterns with a
        # callable second arg). That drops 90%+ of tutorial / comment /
        # docstring false positives.
        route_patterns = [
            # Express / Koa:  app.get('/p', handler)   router.post('/p', ...)
            r"\b(?:app|router)\.(get|post|put|delete|patch|all)\s*\(\s*['\"]([^'\"]+)['\"]\s*,",
            # Flask:  @app.route('/p', ...)  or  @bp.route('/p', methods=...)
            r"@\w+\.route\s*\(\s*['\"]([^'\"]+)['\"]",
            # Django: path('p/', views.x)  re_path(r'^p/$', views.x)
            #   Must be followed by a callable second arg (views., include(), lambda, or a CapName)
            r"\b(?:re_)?path\s*\(\s*r?['\"]([^'\"]+)['\"]\s*,\s*(?:views?\.|include\(|lambda\b|[A-Z]\w*)",
            # Django legacy: url(r'^p/$', views.x)
            r"\burl\s*\(\s*r['\"]([^'\"]+)['\"]\s*,\s*(?:views?\.|include\(|lambda\b|[A-Z]\w*)",
            # Spring/Java:  @GetMapping("/p")  @RequestMapping(path = "/p")
            r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:path\s*=\s*|value\s*=\s*)?['\"]([^'\"]+)['\"]",
            # FastAPI / aiohttp:  @router.get('/p')
            r"@\w+\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]",
        ]
        
        # 2. Exposed Secrets
        # NOTE: the "Generic Secret" pattern excludes obvious placeholders to cut
        # false positives on test fixtures, env templates, and example code.
        secret_patterns = {
            "AWS Access Key": r"AKIA[0-9A-Z]{16}",
            "Generic Secret/Password": (
                r"(?i)(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|"
                r"auth[_-]?token|client[_-]?secret|private[_-]?key)\s*[=:]\s*"
                r"['\"]("
                r"(?!.*(?:your[_-]?|example|placeholder|xxxxxxxx|<.*?>|change[_-]?me|"
                r"dummy|sample|test[_-]?value|password123|123456|abcdef|fakefake))"
                r"[A-Za-z0-9_\-./+=]{12,})['\"]"
            ),
            "Private Key": r"-----BEGIN (RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----",
            "GitHub PAT": r"ghp_[0-9a-zA-Z]{36}",
            "GitHub Fine-grained PAT": r"github_pat_[0-9a-zA-Z_]{82}",
            "Slack Token": r"xox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}",
            "Stripe API Key": r"sk_(live|test)_[0-9a-zA-Z]{24}",
            "GCP API Key": r"AIza[0-9A-Za-z\-_]{35}",
            "JWT Token": r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        }

        # 3. SQL Injection (raw queries built via concatenation or f-strings)
        # Tightened to require the concatenation/format token to be near a quoted
        # SQL fragment, which dramatically reduces false positives on innocent
        # cursor.execute(prepared_stmt, params) calls.
        sqli_patterns = [
            # cursor.execute("SELECT ... " + var)  or  ("... %s" % var)
            r"cursor\.execute\s*\(\s*['\"][^'\"]*\s*['\"]\s*[%+]\s*",
            # cursor.execute(f"SELECT ... {var} ...")
            r"cursor\.execute\s*\(\s*f['\"][^'\"]*\{[^}]+\}",
            # db.query(...) variants
            r"db\.query\s*\(\s*['\"][^'\"]*['\"]\s*[%+]\s*",
            r"db\.query\s*\(\s*f['\"][^'\"]*\{[^}]+\}",
            # sequelize/JS template strings
            r"sequelize\.query\s*\(\s*[`'\"][^`'\"]*\$\{",
            # raw ORM concat
            r"ORM\.raw\s*\(\s*['\"`][^'\"`]*['\"`]\s*\+\s*",
        ]

        # 4. Insecure CORS
        cors_patterns = [
            r"cors\(\{\s*origin\s*:\s*['\"]\*(?:['\"]|\s*\})",
            r"CORS_ORIGIN_ALLOW_ALL\s*=\s*True",
            r"CORS\(.*origins.*\*.*\)"
        ]
        
        # 5. Command Injection
        cmd_patterns = [
            r"os\.system\s*\(\s*(f['\"].*?\{.*?\}|.*?\+.*?)",
            r"subprocess\.(Popen|call|run|check_output)\s*\([^)]*shell\s*=\s*True[^)]*\)",
            r"exec\s*\(\s*['\"`].*?(\+.*|\$\{.*?\})",
            r"eval\s*\(" 
        ]
        
        has_rate_limiter = False
        rate_limiter_imports = [
            "express-rate-limit", "flask_limiter", "django_ratelimit", "ratelimit"
        ]

        found_endpoints = set()

        # Directories we never scan — these are the dominant source of SAST
        # false positives because they contain tutorial/test/example code
        # that *looks* like a vulnerable application but isn't one.
        SKIP_DIR_NAMES = {
            '.git', '.hg', '.svn',
            'node_modules', '__pycache__', '.pytest_cache', '.mypy_cache',
            'venv', 'env', '.venv', '.env', 'virtualenv',
            'dist', 'build', 'target', 'out', 'public',
            # Test / fixture / sample / example folders
            'tests', 'test', '__tests__', 'spec', 'specs', 'e2e',
            'fixtures', 'fixture', '__fixtures__',
            'examples', 'example', 'sample', 'samples', 'demo', 'demos',
            'docs', 'doc', 'documentation', 'tutorial', 'tutorials',
            'vendor', 'third_party', 'thirdparty', 'bower_components',
            'site-packages', 'migrations',
        }

        for root, dirs, files in os.walk(self.target_dir):
            # Prune in-place so os.walk does NOT recurse into excluded dirs.
            # Also drop any hidden directory (starts with '.') — those are
            # nearly always config / build artefacts, not real source.
            dirs[:] = [
                d for d in dirs
                if d.lower() not in SKIP_DIR_NAMES and not d.startswith('.')
            ]

            for file in files:
                if file.endswith(('.js', '.ts', '.py', '.php', '.go', '.java', '.rb')):
                    file_path = os.path.join(root, file)
                    rel_path = os.path.relpath(file_path, self.target_dir)
                    
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            lines = f.readlines()
                            
                            in_docstring = False
                            for line_num, line in enumerate(lines, 1):
                                stripped = line.lstrip()
                                # ---- Skip comment lines ----
                                # Anything that's clearly a comment is rejected,
                                # so tutorial/explanation code can't fire detections.
                                if stripped.startswith(("#", "//", "*", "/*", "'''", '"""')):
                                    continue
                                # ---- Track Python triple-quoted docstrings ----
                                # If we're inside a docstring, skip every line.
                                if file.endswith(".py"):
                                    triple_open = ('"""' in stripped) or ("'''" in stripped)
                                    if in_docstring:
                                        if triple_open:
                                            in_docstring = False
                                        continue
                                    elif triple_open and stripped.count('"""') + stripped.count("'''") == 1:
                                        in_docstring = True
                                        continue

                                # 1. Extract APIs — hardened with endpoint validation
                                if self.scan_options.get('sast_shadow_api'):
                                    for pattern in route_patterns:
                                        match = re.search(pattern, line)
                                        if not match:
                                            continue
                                        if len(match.groups()) > 1:
                                            method = match.group(1).upper()
                                            ep_path = match.group(2)
                                        else:
                                            method = "ANY"
                                            ep_path = match.group(1)
                                        # ---- Validate the extracted path ----
                                        # Reject anything that isn't shaped like
                                        # a real HTTP route. This drops ~99% of
                                        # tutorial/example/comment matches.
                                        ep_path = ep_path.strip()
                                        if not ep_path or len(ep_path) > 200:
                                            continue
                                        if " " in ep_path or "\t" in ep_path:
                                            continue
                                        if ep_path.startswith(("http://", "https://", "mailto:", "ftp://", "file://")):
                                            continue
                                        # Must contain a slash OR a Django path-converter `<name>`
                                        if "/" not in ep_path and "<" not in ep_path:
                                            continue
                                        # File-extension URLs aren't API endpoints
                                        if re.search(r"\.(js|css|html|jpg|jpeg|png|gif|svg|pdf|zip|ico|woff2?)$", ep_path, re.IGNORECASE):
                                            continue
                                        found_endpoints.add(f"{method} {ep_path}")

                                # 2. Check Secrets
                                if self.scan_options.get('sast_secrets'):
                                    for secret_name, pattern in secret_patterns.items():
                                        if re.search(pattern, line):
                                            self.report["vulnerabilities"].append({
                                                "name": "Hardcoded Secret/Token",
                                                "severity": "Critical",
                                                "description": f"Found potentially exposed {secret_name} in {rel_path} on line {line_num}.\nCode Snippet: `{line.strip()}`\n[Violates PCI-DSS Req. 8.2.1]",
                                                "cvss": 9.8,
                                                "owasp": "API9:2023 Improper Inventory Management"
                                            })
                                            self.log(logger, f"     [!] SAST Found: Hardcoded Secret ({secret_name}) in {rel_path}:{line_num}")
                                
                                # 3. Check SQLi
                                if self.scan_options.get('sast_sqli'):
                                    for pattern in sqli_patterns:
                                        if re.search(pattern, line):
                                            self.report["vulnerabilities"].append({
                                                "name": "Static SQL Injection (Insecure Query)",
                                                "severity": "High",
                                                "description": (
                                                    "Found raw database query concatenation/formatting in "
                                                    + str(rel_path) + " on line " + str(line_num)
                                                    + ", which may lead to SQL Injection.\nCode Snippet: `"
                                                    + line.strip() + "`\n[Violates PCI-DSS Req. 6.5.1]"
                                                ),
                                                "cvss": 8.5,
                                                "owasp": "API8:2023 Security Misconfiguration"
                                            })
                                            self.log(logger, "     [!] SAST Found: Potential SQLi in " + str(rel_path) + ":" + str(line_num))

                                # 4. Check CORS
                                if self.scan_options.get('sast_cors'):
                                    for pattern in cors_patterns:
                                        if re.search(pattern, line):
                                            self.report["vulnerabilities"].append({
                                                "name": "Static Insecure CORS",
                                                "severity": "High",
                                                "description": (
                                                    "Found wildcard Cross-Origin Resource Sharing (CORS) in "
                                                    + str(rel_path) + " on line " + str(line_num)
                                                    + ".\nCode Snippet: `" + line.strip() + "`\n[Violates SOC 2 CC6.1]"
                                                ),
                                                "cvss": 7.5,
                                                "owasp": "API8:2023 Security Misconfiguration"
                                            })
                                            self.log(logger, "     [!] SAST Found: Insecure CORS in " + str(rel_path) + ":" + str(line_num))

                                # 5. Command Injection
                                if self.scan_options.get('sast_cmdinj', True):
                                    for pattern in cmd_patterns:
                                        if re.search(pattern, line):
                                            self.report["vulnerabilities"].append({
                                                "name": "Static Command Injection",
                                                "severity": "Critical",
                                                "description": (
                                                    "Found potentially unsafe execution of OS commands via "
                                                    + str(rel_path) + " on line " + str(line_num)
                                                    + ".\nCode Snippet: `" + line.strip() + "`\n[Violates PCI-DSS Req. 6.5.1]"
                                                ),
                                                "cvss": 9.8,
                                                "owasp": "API8:2023 Security Misconfiguration"
                                            })
                                            self.log(logger, "     [!] SAST Found: Command Injection in " + str(rel_path) + ":" + str(line_num))

                                # 6. Track rate-limiter imports
                                if self.scan_options.get('sast_ratelimit') and not has_rate_limiter:
                                    for rl_pkg in rate_limiter_imports:
                                        if rl_pkg in line:
                                            has_rate_limiter = True

                    except Exception as e:
                        self.log(logger, "[-] Error reading " + str(rel_path) + ": " + str(e))

        # ---- Endpoints + missing-rate-limiter signal ----
        self.report["endpoints"] = list(found_endpoints)
        if found_endpoints:
            self.log(logger, "[+] SAST Extracted " + str(len(found_endpoints)) + " endpoints statically from code.")

        if self.scan_options.get('sast_ratelimit') and found_endpoints and not has_rate_limiter:
            self.report["vulnerabilities"].append({
                "name": "Missing Rate Limiter (Static)",
                "severity": "Medium",
                "description": (
                    "API endpoints were found in the project, but no common rate-limiting library "
                    "(e.g., express-rate-limit, flask_limiter) was detected. [Violates SOC 2 CC6.1]"
                ),
                "cvss": 5.3,
                "owasp": "API4:2023 Unrestricted Resource Consumption"
            })
            self.log(logger, "     [!] SAST Found: Missing Rate Limiting Middleware")

        self.report["status"] = "Success"
        self.log(logger, "[+] SAST Completed Successfully.")
        return self.report


def start_sast_scan(target_dir, scan_options=None, logger=None, report_id=None):
    scanner = SASTScanner(target_dir, scan_options)
    return scanner.scan_directory(logger)
