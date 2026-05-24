# Sample API Specifications

This folder contains the publicly available "deliberately vulnerable" API
specifications and a local victim server used to benchmark API Sentinel
during development and demonstrate the scanner during the viva.

## Contents

| File | Purpose | Source |
|------|---------|--------|
| `dvws.yaml` | OpenAPI spec for the Damn Vulnerable Web Services target | https://github.com/snoopysecurity/dvws-node |
| `juice_shop_swagger.yml` | Swagger 2.0 spec for OWASP Juice Shop | https://github.com/juice-shop/juice-shop |
| `full_juice_shop.yml` | Full Juice Shop spec (with extended endpoints) | https://github.com/juice-shop/juice-shop |
| `vampi.json` | OpenAPI 3.0 spec for VAmPI (Vulnerable API) | https://github.com/erev0s/VAmPI |
| `victim_server.py` | Tiny Flask app exposing intentional bugs for live demos | Hand-written |

## Usage

```bash
# Scan a sample spec
python -m scanner.cli scan --spec samples/vampi.json --profile standard

# Run the local victim server for live demo
python samples/victim_server.py
# in another terminal:
python -m scanner.cli scan --target http://127.0.0.1:5000 --profile deep
```

## Ethics

All targets in this folder are designed to be vulnerable for legitimate
security education and tooling research. Do not point API Sentinel at any
system you do not own or have written permission to test (see Computer Misuse
Act 1990 §1 and the BCS Code of Conduct).
