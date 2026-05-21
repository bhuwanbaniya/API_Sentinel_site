"""
API Sentinel — packaging entry point.

Install in editable mode for development:

    pip install -e .

Then `api-sentinel` is available on the user's PATH.
"""
from setuptools import setup, find_packages

setup(
    name="api-sentinel",
    version="1.0.0",
    description="Dynamic + Static API security scanner with zero-FP verification.",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    python_requires=">=3.10",
    packages=find_packages(exclude=["tests", "tests.*"]),
    include_package_data=True,
    install_requires=[
        # Core scanner — kept in sync with requirements.txt
        "requests>=2.32",
        "PyYAML>=6.0",
        "Django>=5.0",
        "APScheduler>=3.10",
        "django-apscheduler>=0.7",
        "python-dotenv>=1.0",
        "pyotp>=2.9",
        "qrcode>=8.0",
        "fpdf>=1.7",
        "pillow>=10.0",
    ],
    entry_points={
        "console_scripts": [
            "api-sentinel = scanner.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3 :: Only",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
