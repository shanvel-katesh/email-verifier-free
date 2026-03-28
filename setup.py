from setuptools import setup, find_packages

with open("README.md", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="email-verifier-free",
    version="0.1.0",
    description="Free email verification via direct SMTP port 25. No API keys, no paid services.",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="Shan Venkat",
    url="https://github.com/shanvel-katesh/email-verifier-free",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "dnspython>=2.0.0",
    ],
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Topic :: Communications :: Email",
    ],
    keywords="email verification smtp verifier deliverability",
    project_urls={
        "Bug Reports": "https://github.com/shanvel-katesh/email-verifier-free/issues",
        "Source": "https://github.com/shanvel-katesh/email-verifier-free",
    },
)
