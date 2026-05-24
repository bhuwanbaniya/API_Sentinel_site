import os
import sys
import json
from scanner.sast_engine import start_sast_scan

# Setup environment to allow imports
sys.path.append('e:/FYP - Copy (2)/API_sentinel-main')

def run_test_scan():
    repo_path = r'C:\tmp\vulnerable_api_demo'
    scan_options = {
        'sast_shadow_api': True,
        'sast_secrets': True,
        'sast_sqli': True,
        'sast_cors': True,
        'sast_ratelimit': True,
    }
    
    results = start_sast_scan(repo_path, scan_options)
    
    with open('scan_results.json', 'w') as f:
        json.dump(results, f, indent=2)
    
    print("[+] Results saved to scan_results.json")

if __name__ == "__main__":
    run_test_scan()
