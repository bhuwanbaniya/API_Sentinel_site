import requests
import urllib3
urllib3.disable_warnings()

url = "https://ku.edu.np/"
with open("results.txt", "w", encoding="utf-8") as f:
    f.write(f"Checking {url} for missing security headers:\n")
    try:
        resp = requests.get(url, verify=False, timeout=10)
        headers = resp.headers
        missing = []
        for h in ["X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"]:
            if h not in headers:
                missing.append(h)
        f.write(f"Headers missing: {missing}\n")
    except Exception as e:
        f.write(f"Error: {e}\n")

    urls_to_test = [
        "https://ku.edu.np/docs.json",
        "https://ku.edu.np/.well-known/jwks.json",
        "https://ku.edu.np/swagger.json"
    ]

    f.write("\nChecking TRACE methods:\n")
    for u in urls_to_test:
        try:
            req = requests.Request('TRACE', u)
            prep = req.prepare()
            s = requests.Session()
            resp = s.send(prep, verify=False, timeout=10)
            f.write(f"TRACE {u} -> Status {resp.status_code}\n")
            f.write(f"Response head: {repr(resp.text[:200])}\n")
        except Exception as e:
            f.write(f"Error for {u}: {e}\n")
