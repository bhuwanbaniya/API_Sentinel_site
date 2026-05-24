import os
import sys
import django

# Setup environment
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'api_sentinel.settings')
django.setup()

from django.contrib.auth.models import User

def reset_password():
    try:
        user = User.objects.get(username='admin')
        user.set_password('admin123')
        user.save()
        print("[+] Password for 'admin' has been reset to 'admin123'")
    except User.DoesNotExist:
        User.objects.create_superuser('admin', 'admin@example.com', 'admin123')
        print("[+] Created new superuser 'admin' with password 'admin123'")

if __name__ == "__main__":
    reset_password()
