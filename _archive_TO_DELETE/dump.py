
import sys, threading, time, faulthandler
sys.path.append('.')
import django, os
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'api_sentinel.settings')
django.setup()
from scanner.scan_engine import start_scan

def dumper():
    time.sleep(15)
    faulthandler.dump_traceback()

threading.Thread(target=dumper, daemon=True).start()
start_scan('https://auth.ingtech.io/', 'https://auth.ingtech.io/', {}, logger=print)

