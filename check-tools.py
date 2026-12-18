#!/usr/bin/env python3
"""Malware Analysis Tool - Dependency Checker.

Checks required and optional dependencies without installing anything.
"""

import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

# Color codes for output
GREEN = '\033[92m'
YELLOW = '\033[93m'
RED = '\033[91m'
BLUE = '\033[94m'
CYAN = '\033[96m'
MAGENTA = '\033[95m'
BOLD = '\033[1m'
RESET = '\033[0m'

# Count actual results instead of displaying hard-coded totals.
RESULTS = {'ok': 0, 'warn': 0, 'error': 0}


def print_colored(message, color=BLUE, bold=False, end='\n'):
    """Print colored message."""
    bold_code = BOLD if bold else ''
    print(f"{bold_code}{color}{message}{RESET}", end=end)


def print_header(text):
    """Print section header."""
    print_colored("\n" + "=" * 70, CYAN, bold=True)
    print_colored(f" {text}", CYAN, bold=True)
    print_colored("=" * 70, CYAN, bold=True)


def print_status(status, message, details=""):
    """Print a status message and update the summary counters."""
    if status == "OK":
        RESULTS['ok'] += 1
        print_colored(f"  ✅ {message}", GREEN)
    elif status == "WARN":
        RESULTS['warn'] += 1
        print_colored(f"  ⚠️  {message}", YELLOW)
    elif status == "ERROR":
        RESULTS['error'] += 1
        print_colored(f"  ❌ {message}", RED)
    elif status == "INFO":
        print_colored(f"  ℹ️  {message}", BLUE)

    if details:
        print_colored(f"     {details}", CYAN)


def find_command(command):
    """Find an executable in PATH and common system directories.

    Some Linux distributions keep administrative tools in sbin directories
    that are not included in a regular user's PATH.
    """
    found = shutil.which(command)
    if found:
        return found

    for directory in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        candidate = Path(directory) / command
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def check_command(command, version_flag="--version"):
    """Check whether a command exists and try to read its version."""
    try:
        cmd_path = find_command(command)
        if not cmd_path:
            return False, None, f"{command} not found in PATH or standard system directories"

        if not version_flag:
            return True, "Found (version not checked)", cmd_path

        try:
            result = subprocess.run(
                [cmd_path, version_flag],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
            output = result.stdout.strip() or result.stderr.strip()
            version = output.splitlines()[0][:80] if output else "Found (version unknown)"
            # Presence of an executable is sufficient even if its version flag
            # is unsupported or returns a non-zero status.
            return True, version, cmd_path
        except (OSError, subprocess.SubprocessError):
            return True, "Found (version unknown)", cmd_path
    except Exception as exc:
        return False, None, str(exc)


def check_python_package(package_name):
    """Check whether a Python distribution is installed and get its version."""
    try:
        try:
            from importlib.metadata import PackageNotFoundError, version
        except ImportError:  # Python < 3.8
            import pkg_resources

            try:
                return True, pkg_resources.get_distribution(package_name).version
            except pkg_resources.DistributionNotFound:
                if package_name == "yara-python":
                    try:
                        return True, pkg_resources.get_distribution("yara").version
                    except pkg_resources.DistributionNotFound:
                        pass
                return False, None

        try:
            return True, version(package_name)
        except PackageNotFoundError:
            if package_name == "yara-python":
                try:
                    return True, version("yara")
                except PackageNotFoundError:
                    pass
            return False, None
    except Exception:
        return False, None


def check_file_exists(filepath):
    """Check whether a file exists and return its size and modification time."""
    path = Path(filepath)
    if path.is_file():
        stat = path.stat()
        modified = datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
        return True, stat.st_size, modified
    return False, None, None


def check_directory_exists(dirpath):
    """Check whether a directory exists and count its immediate entries."""
    path = Path(dirpath)
    if path.is_dir():
        return True, sum(1 for _ in path.iterdir())
    return False, 0


def check_system_info():
    """Display system information."""
    print_header("SYSTEM INFORMATION")
    os_info = f"{platform.system()} {platform.release()} ({platform.version()})"
    print_status("INFO", f"Operating System: {os_info}")

    py_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    print_status("INFO", f"Python Version: {py_version}")
    print_status("INFO", f"Architecture: {platform.machine()}")
    print_status("INFO", f"Current Directory: {os.getcwd()}")
    user = os.environ.get('USER', os.environ.get('USERNAME', 'Unknown'))
    print_status("INFO", f"User: {user}")


def check_system_tools():
    """Check required system tools and show their Debian/Ubuntu package names."""
    print_header("SYSTEM TOOLS")

    # Format: (executable, version argument, description, apt package)
    tools = [
        ("clamscan", "--version", "ClamAV Antivirus", "clamav"),
        ("maldet", "-V", "Linux Malware Detect (Maldet)", "maldetect"),
        ("capa", "--version", "CAPA Analysis Tool", "capa"),
        ("floss", "--version", "FLOSS Obfuscated String Extractor", "floss"),
        ("exiftool", "-ver", "ExifTool Metadata Extractor", "libimage-exiftool-perl"),
        ("strings", "--version", "GNU Strings (binutils)", "binutils"),
        ("file", "--version", "File Type Detector", "file"),
        ("ssdeep", "-V", "SSDeep Fuzzy Hashing", "ssdeep"),
        # Executable is 'upx'; Debian package requested is 'upx-ucl'.
        ("upx", "--version", "UPX Packer/Unpacker", "upx-ucl"),
        ("git", "--version", "Git Version Control", "git"),
        ("wget", "--version", "Wget Downloader", "wget"),
        ("curl", "--version", "Curl HTTP Client", "curl"),
        ("python3", "--version", "Python 3", "python3"),
        ("pip3", "--version", "Pip Package Manager", "python3-pip"),
    ]

    for tool, flag, description, package_name in tools:
        success, version_text, path = check_command(tool, flag)
        if success:
            print_status("OK", f"{description} - Found", f"{path} [{version_text}]")
        else:
            print_status(
                "ERROR",
                f"{description} - Not found",
                f"Install with: sudo apt install {package_name}",
            )

    # Pepper is a project script, not necessarily a system-wide executable.
    pepper_path = Path("pepper.py")
    if pepper_path.is_file():
        print_status("OK", "Pepper Analysis Tool - Found in current directory", str(pepper_path.resolve()))
    else:
        print_status(
            "WARN",
            "Pepper Analysis Tool - Not found in current directory",
            "You can download it from: https://github.com/kernelzeroday/pepper",
        )


def check_python_packages():
    """Check required and optional Python packages."""
    print_header("PYTHON PACKAGES")

    packages = [
        ("pefile", "PE file parsing", True),
        ("yara-python", "YARA rule matching", True),
        ("requests", "HTTP requests", True),
        ("prettytable", "Table formatting", False),
        ("lief", "Advanced binary analysis", False),
        ("psutil", "Process monitoring", False),
        ("python-magic", "Magic number detection", False),
        ("colorama", "Terminal colors", False),
        ("tabulate", "Table formatting", False),
        ("ssdeep", "Fuzzy hashing (optional)", False),
        ("vivisect", "Advanced binary analysis (optional)", False),
        ("capstone", "Disassembly framework (optional)", False),
        ("unicorn", "CPU emulator (optional)", False),
        ("androguard", "Android analysis (optional)", False),
        ("oletools", "OLE/Office analysis (optional)", False),
    ]

    for package, description, required in packages:
        installed, version_text = check_python_package(package)
        if installed:
            print_status("OK", f"{description} - Installed", f"Version: {version_text}")
        else:
            status = "ERROR" if required else "WARN"
            print_status(status, f"{description} - Not installed", f"Install with: python3 -m pip install {package}")


def check_configuration_files():
    """Check configuration, rules, and main application files."""
    print_header("CONFIGURATION FILES")

    exists, size, modified = check_file_exists("malware_rules.yar")
    if exists:
        print_status(
            "OK",
            "YARA Rules File: malware_rules.yar",
            f"Size: {size / 1024:.1f} KB, Modified: {modified}",
        )
    else:
        print_status(
            "ERROR",
            "YARA Rules File: malware_rules.yar - Not found",
            "Create one or download rules from: https://github.com/Yara-Rules/rules",
        )

    exists, count = check_directory_exists("capa-rules")
    if exists:
        print_status("OK", "CAPA Rules Directory: capa-rules", f"Contains {count} entries")
    else:
        print_status("WARN", "CAPA Rules Directory: capa-rules - Not found", "Clone: git clone https://github.com/mandiant/capa-rules")

    exists, count = check_directory_exists("capa/sigs")
    if exists:
        print_status("OK", "CAPA Signatures Directory: capa/sigs", f"Contains {count} entries")
    else:
        print_status("WARN", "CAPA Signatures Directory: capa/sigs - Not found", "Create with: mkdir -p capa/sigs")

    for script in ("iocman.py", "iocman-detail.py"):
        exists, size, _ = check_file_exists(script)
        if exists:
            print_status("OK", f"Main Script: {script}", f"Size: {size / 1024:.1f} KB")
        else:
            print_status("WARN", f"Main Script: {script} - Not found")


def check_virustotal_config():
    """Check whether a VirusTotal API key appears to be configured."""
    print_header("VIRUSTOTAL API")
    api_key_found = False
    api_key_placeholder = False

    for script in ("iocman.py", "iocman-detail.py"):
        path = Path(script)
        if not path.is_file():
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if "VT_API_KEY" not in content:
            continue

        if "YOUR_VIRUSTOTAL_API_KEY" in content:
            api_key_placeholder = True
            continue

        # Supports common assignments such as VT_API_KEY = "..." or
        # VT_API_KEY: "..." without printing or exposing the key itself.
        match = re.search(
            r"VT_API_KEY\s*[:=]\s*[\'\"]([^\'\"]+)[\'\"]",
            content,
        )
        if match and len(match.group(1).strip()) > 10:
            api_key_found = True

    if api_key_found:
        print_status("OK", "VirusTotal API Key - Configured")
    elif api_key_placeholder:
        print_status("WARN", "VirusTotal API Key - Using placeholder", "Replace it with your own API key")
    else:
        print_status("WARN", "VirusTotal API Key - Not configured", "Get a key from: https://www.virustotal.com/gui/join-us")


def check_disk_space():
    """Check available disk space on the root filesystem."""
    print_header("DISK SPACE")
    try:
        total, used, free = shutil.disk_usage("/")
        total_gb = total / (1024 ** 3)
        used_gb = used / (1024 ** 3)
        free_gb = free / (1024 ** 3)

        print_status("INFO", f"Total Disk Space: {total_gb:.1f} GB")
        print_status("INFO", f"Used Disk Space: {used_gb:.1f} GB")
        print_status("INFO", f"Free Disk Space: {free_gb:.1f} GB")

        if free_gb < 1:
            print_status("WARN", "Low disk space", "At least 1GB free is recommended for analysis")
        else:
            print_status("OK", "Sufficient disk space available")
    except OSError as exc:
        print_status("WARN", "Could not check disk space", str(exc))


def check_memory():
    """Display available memory using psutil."""
    print_header("MEMORY")
    try:
        import psutil

        mem = psutil.virtual_memory()
        total_gb = mem.total / (1024 ** 3)
        available_gb = mem.available / (1024 ** 3)
        print_status("INFO", f"Total Memory: {total_gb:.1f} GB")
        print_status("INFO", f"Available Memory: {available_gb:.1f} GB")
        print_status("INFO", f"Memory Used: {mem.percent}%")

        if available_gb < 0.5:
            print_status("WARN", "Low memory", "At least 512MB free is recommended")
        else:
            print_status("OK", "Sufficient memory available")
    except ImportError:
        print_status("WARN", "Memory check skipped (psutil not installed)")


def check_network():
    """Check basic connectivity to VirusTotal."""
    print_header("NETWORK")
    try:
        import requests
    except ImportError:
        print_status("WARN", "Cannot check network (requests not installed)")
        return

    try:
        response = requests.get("https://www.virustotal.com", timeout=5)
        if response.status_code == 200:
            print_status("OK", "VirusTotal - Reachable")
        else:
            print_status("WARN", f"VirusTotal - Returned status {response.status_code}")
    except requests.exceptions.ConnectionError:
        print_status("WARN", "VirusTotal - Connection failed", "Check your internet connection")
    except requests.exceptions.Timeout:
        print_status("WARN", "VirusTotal - Connection timeout")
    except requests.exceptions.RequestException as exc:
        print_status("WARN", "VirusTotal - Network request failed", str(exc))


def check_yara_rules_content():
    """Check whether the YARA rules file contains rules."""
    path = Path("malware_rules.yar")
    if not path.is_file():
        return

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
        rule_count = len(re.findall(r"^\s*rule\s+", content, flags=re.MULTILINE))
        if rule_count:
            print_status("OK", "YARA Rules Content", f"Found {rule_count} rules")
        else:
            print_status("WARN", "YARA Rules File is empty or contains no rule declarations", "Add valid YARA rules")
    except OSError as exc:
        print_status("WARN", "Could not read YARA rules file", str(exc))


def check_optional_tools():
    """Check optional tools that may be useful during analysis."""
    print_header("OPTIONAL TOOLS")

    optional_tools = [
        ("docker", "--version", "Docker", "Useful for running analysis in containers"),
        ("wine", "--version", "Wine", "Useful for Windows binary analysis on Linux"),
        ("7z", "--help", "7-Zip", "Useful for extracting archives"),
    ]

    for command, flag, name, purpose in optional_tools:
        success, version_text, path = check_command(command, flag)
        if success:
            print_status("OK", f"{name} - Available", f"{path} [{version_text}]")
        else:
            print_status("INFO", f"{name} - Not installed", purpose)


def print_summary():
    """Print a summary based on the checks actually performed."""
    print_header("SUMMARY")
    total = RESULTS['ok'] + RESULTS['warn'] + RESULTS['error']

    if RESULTS['error'] == 0 and RESULTS['warn'] == 0:
        print_colored("  ✅ PERFECT! All checks passed!", GREEN, bold=True)
    elif RESULTS['error'] == 0:
        print_colored("  ⚠️  Checks completed with some warnings.", YELLOW, bold=True)
    else:
        print_colored("  ❌ Issues found. Please review the errors.", RED, bold=True)

    print_colored(f"\n  ✓ OK: {RESULTS['ok']}", GREEN)
    print_colored(f"  ⚠️  WARN: {RESULTS['warn']}", YELLOW)
    print_colored(f"  ❌ ERROR: {RESULTS['error']}", RED)
    print_colored(f"  ℹ️  Total counted checks: {total}", BLUE)


def main():
    """Run all dependency and environment checks."""
    print_colored("=" * 70, MAGENTA, bold=True)
    print_colored("🔍 MALWARE ANALYSIS TOOL - DEPENDENCY CHECKER", MAGENTA, bold=True)
    print_colored("=" * 70, MAGENTA, bold=True)
    print_colored("This script ONLY checks dependencies - nothing is installed", BLUE)
    print_colored("=" * 70, MAGENTA, bold=True)

    try:
        check_system_info()
        check_system_tools()
        check_python_packages()
        check_configuration_files()
        check_yara_rules_content()
        check_virustotal_config()
        check_disk_space()
        check_memory()
        check_network()
        check_optional_tools()

    except KeyboardInterrupt:
        print_colored("\n\n❌ Check interrupted by user", RED, bold=True)
        sys.exit(1)

    print_header("RECOMMENDATIONS")
    print_colored("To fix missing dependencies:", YELLOW)
    print("  System tools: sudo apt install <package-name>")
    print("  Python packages: python3 -m pip install <package-name>")
    print("  YARA rules: git clone https://github.com/Yara-Rules/rules")
    print("  CAPA rules: git clone https://github.com/mandiant/capa-rules")
    print_colored("\nFor complete installation guide:", CYAN)
    print("  python3 install_requirements.py --help")

    print_summary()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print_colored(f"\n❌ Error: {exc}", RED)
        sys.exit(1)
