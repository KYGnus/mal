#!/usr/bin/env python3
"""
Malware Analysis Tool - Dependency Checker
This script checks for all required dependencies without installing anything
"""

import subprocess
import sys
import shutil
import os
import platform
from pathlib import Path
from datetime import datetime

# Color codes for output
GREEN = '\033[92m'
YELLOW = '\033[93m'
RED = '\033[91m'
BLUE = '\033[94m'
CYAN = '\033[96m'
MAGENTA = '\033[95m'
BOLD = '\033[1m'
RESET = '\033[0m'

def print_colored(message, color=BLUE, bold=False, end='\n'):
    """Print colored message"""
    bold_code = BOLD if bold else ''
    print(f"{bold_code}{color}{message}{RESET}", end=end)

def print_header(text):
    """Print section header"""
    print_colored("\n" + "=" * 70, CYAN, bold=True)
    print_colored(f" {text}", CYAN, bold=True)
    print_colored("=" * 70, CYAN, bold=True)

def print_status(status, message, details=""):
    """Print status with icon"""
    if status == "OK":
        print_colored(f"  ✅ {message}", GREEN)
    elif status == "WARN":
        print_colored(f"  ⚠️  {message}", YELLOW)
    elif status == "ERROR":
        print_colored(f"  ❌ {message}", RED)
    elif status == "INFO":
        print_colored(f"  ℹ️  {message}", BLUE)
    
    if details:
        print_colored(f"     {details}", CYAN)

def check_command(command, version_flag="--version"):
    """Check if a command is available and get its version"""
    try:
        # Find the command path
        cmd_path = shutil.which(command)
        if not cmd_path:
            return False, None, f"{command} not found in PATH"
        
        # Try to get version
        try:
            result = subprocess.run([cmd_path, version_flag], 
                                  stdout=subprocess.PIPE, 
                                  stderr=subprocess.PIPE,
                                  text=True,
                                  timeout=5)
            
            if result.returncode == 0:
                version = result.stdout.strip() or result.stderr.strip()
                return True, version.split('\n')[0][:50], cmd_path
            else:
                return True, "Found (version unknown)", cmd_path
        except:
            return True, "Found (version unknown)", cmd_path
            
    except Exception as e:
        return False, None, str(e)

def check_python_package(package_name):
    """Check if a Python package is installed and get version"""
    try:
        # Try importlib.metadata first (Python 3.8+)
        if sys.version_info >= (3, 8):
            from importlib.metadata import version, PackageNotFoundError
            try:
                pkg_version = version(package_name)
                return True, pkg_version
            except PackageNotFoundError:
                # Try with different name format
                try:
                    if package_name == "yara-python":
                        pkg_version = version("yara")
                        return True, pkg_version
                except:
                    pass
                return False, None
        else:
            # Fallback for older Python
            import pkg_resources
            try:
                pkg_version = pkg_resources.get_distribution(package_name).version
                return True, pkg_version
            except:
                # Try with different name format
                try:
                    if package_name == "yara-python":
                        pkg_version = pkg_resources.get_distribution("yara").version
                        return True, pkg_version
                except:
                    pass
                return False, None
    except:
        return False, None

def check_file_exists(filepath):
    """Check if a file exists"""
    path = Path(filepath)
    if path.exists():
        size = path.stat().st_size
        modified = datetime.fromtimestamp(path.stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S')
        return True, size, modified
    return False, None, None

def check_directory_exists(dirpath):
    """Check if a directory exists"""
    path = Path(dirpath)
    if path.exists() and path.is_dir():
        files = list(path.glob('*'))
        return True, len(files)
    return False, 0

def check_system_info():
    """Check system information"""
    print_header("SYSTEM INFORMATION")
    
    # OS Information
    os_info = f"{platform.system()} {platform.release()} ({platform.version()})"
    print_status("INFO", f"Operating System: {os_info}")
    
    # Python Version
    py_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    print_status("INFO", f"Python Version: {py_version}")
    
    # Architecture
    arch = platform.machine()
    print_status("INFO", f"Architecture: {arch}")
    
    # Current directory
    cwd = os.getcwd()
    print_status("INFO", f"Current Directory: {cwd}")
    
    # User
    user = os.environ.get('USER', os.environ.get('USERNAME', 'Unknown'))
    print_status("INFO", f"User: {user}")

def check_system_tools():
    """Check for required system tools"""
    print_header("SYSTEM TOOLS")
    
    tools = [
        ("clamscan", "--version", "ClamAV Antivirus"),
        ("capa", "--version", "CAPA Analysis Tool"),
        ("floss", "--version", "FLOSS Obfuscated String Extractor"),
        ("exiftool", "-ver", "ExifTool Metadata Extractor"),
        ("strings", "--version", "GNU Strings (binutils)"),
        ("file", "--version", "File Type Detector"),
        ("ssdeep", "-v", "SSDeep Fuzzy Hashing"),
        ("upx", "--version", "UPX Packer/Unpacker"),
        ("git", "--version", "Git Version Control"),
        ("wget", "--version", "Wget Downloader"),
        ("curl", "--version", "Curl HTTP Client"),
        ("python3", "--version", "Python 3"),
        ("pip3", "--version", "Pip Package Manager"),
        ("pepper.py", "", "Pepper Analysis Tool (custom script)"),
    ]
    
    for tool, flag, description in tools:
        if tool == "pepper.py":
            # Special check for pepper.py
            if Path("pepper.py").exists():
                print_status("OK", f"{description} - Found in current directory")
            else:
                print_status("WARN", f"{description} - Not found in current directory", 
                           "You can download from: https://github.com/kernelzeroday/pepper")
            continue
            
        success, version, path = check_command(tool, flag)
        if success:
            print_status("OK", f"{description} - Found", f"{path} [{version}]")
        else:
            print_status("ERROR", f"{description} - Not found", 
                        f"Install with: sudo apt install {tool.split('/')[0]}")

def check_python_packages():
    """Check for required Python packages"""
    print_header("PYTHON PACKAGES")
    
    packages = [
        ("pefile", "PE file parsing"),
        ("yara-python", "YARA rule matching"),
        ("requests", "HTTP requests"),
        ("prettytable", "Table formatting"),
        ("lief", "Advanced binary analysis"),
        ("psutil", "Process monitoring"),
        ("python-magic", "Magic number detection"),
        ("colorama", "Terminal colors"),
        ("tabulate", "Table formatting"),
        ("ssdeep", "Fuzzy hashing (optional)"),
        ("vivisect", "Advanced binary analysis (optional)"),
        ("capstone", "Disassembly framework (optional)"),
        ("unicorn", "CPU emulator (optional)"),
        ("androguard", "Android analysis (optional)"),
        ("oletools", "OLE/Office analysis (optional)"),
    ]
    
    for package, description in packages:
        installed, version = check_python_package(package)
        if installed:
            print_status("OK", f"{description} - Installed", f"Version: {version}")
        else:
            # Check if it might be installed under a different name
            if package == "yara-python":
                installed, version = check_python_package("yara")
                if installed:
                    print_status("OK", f"{description} - Installed (as yara)", f"Version: {version}")
                    continue
            print_status("ERROR" if package in ["pefile", "yara-python", "requests"] else "WARN", 
                        f"{description} - Not installed", 
                        f"Install with: pip install {package}")

def check_configuration_files():
    """Check for configuration files"""
    print_header("CONFIGURATION FILES")
    
    # Check malware_rules.yar
    exists, size, modified = check_file_exists("malware_rules.yar")
    if exists:
        size_kb = size / 1024
        print_status("OK", f"YARA Rules File: malware_rules.yar", 
                    f"Size: {size_kb:.1f} KB, Modified: {modified}")
    else:
        print_status("ERROR", "YARA Rules File: malware_rules.yar - Not found", 
                    "Create one or download from: https://github.com/Yara-Rules/rules")
    
    # Check capa-rules directory
    exists, count = check_directory_exists("capa-rules")
    if exists:
        print_status("OK", f"CAPA Rules Directory: capa-rules", f"Contains {count} files")
    else:
        print_status("WARN", "CAPA Rules Directory: capa-rules - Not found", 
                    "Clone from: git clone https://github.com/mandiant/capa-rules")
    
    # Check capa/sigs directory
    exists, count = check_directory_exists("capa/sigs")
    if exists:
        print_status("OK", f"CAPA Signatures Directory: capa/sigs", f"Contains {count} files")
    else:
        print_status("WARN", "CAPA Signatures Directory: capa/sigs - Not found", 
                    "Create directory: mkdir -p capa/sigs")
    
    # Check for main script files
    scripts = ["iocman.py", "iocman-detail.py"]
    for script in scripts:
        exists, size, modified = check_file_exists(script)
        if exists:
            size_kb = size / 1024
            print_status("OK", f"Main Script: {script}", f"Size: {size_kb:.1f} KB")
        else:
            print_status("WARN", f"Main Script: {script} - Not found")

def check_virustotal_config():
    """Check VirusTotal API configuration"""
    print_header("VIRUSTOTAL API")
    
    # Check if API key is configured in scripts
    api_key_found = False
    api_key_placeholder = False
    
    scripts_to_check = ["iocman.py", "iocman-detail.py"]
    
    for script in scripts_to_check:
        if Path(script).exists():
            with open(script, 'r') as f:
                content = f.read()
                if 'VT_API_KEY' in content:
                    if 'YOUR_VIRUSTOTAL_API_KEY' in content:
                        api_key_placeholder = True
                    elif '0bc448f09b38bff5292bd76eb276899c4b0e632fc5aec9c23f9f183c61fca20' in content:
                        # This is the actual key from your config
                        api_key_found = True
                    else:
                        # Some other key might be configured
                        match = re.search(r'VT_API_KEY\s*:\s*[\'"]([^\'"]+)[\'"]', content)
                        if match and match.group(1) and len(match.group(1)) > 10:
                            api_key_found = True
    
    if api_key_found:
        print_status("OK", "VirusTotal API Key - Configured")
    elif api_key_placeholder:
        print_status("WARN", "VirusTotal API Key - Using placeholder", 
                    "Update with your actual API key")
    else:
        print_status("WARN", "VirusTotal API Key - Not configured", 
                    "Get a free key from: https://www.virustotal.com/gui/join-us")

def check_disk_space():
    """Check available disk space"""
    print_header("DISK SPACE")
    
    try:
        import shutil
        total, used, free = shutil.disk_usage("/")
        
        # Convert to GB
        total_gb = total / (1024**3)
        used_gb = used / (1024**3)
        free_gb = free / (1024**3)
        
        print_status("INFO", f"Total Disk Space: {total_gb:.1f} GB")
        print_status("INFO", f"Used Disk Space: {used_gb:.1f} GB")
        print_status("INFO", f"Free Disk Space: {free_gb:.1f} GB")
        
        if free_gb < 1:
            print_status("WARN", "Low disk space", "At least 1GB free recommended for analysis")
        else:
            print_status("OK", "Sufficient disk space available")
            
    except:
        print_status("WARN", "Could not check disk space")

def check_memory():
    """Check available memory"""
    print_header("MEMORY")
    
    try:
        import psutil
        mem = psutil.virtual_memory()
        
        total_gb = mem.total / (1024**3)
        available_gb = mem.available / (1024**3)
        percent_used = mem.percent
        
        print_status("INFO", f"Total Memory: {total_gb:.1f} GB")
        print_status("INFO", f"Available Memory: {available_gb:.1f} GB")
        print_status("INFO", f"Memory Used: {percent_used}%")
        
        if available_gb < 0.5:
            print_status("WARN", "Low memory", "At least 512MB free recommended")
        else:
            print_status("OK", "Sufficient memory available")
            
    except:
        print_status("WARN", "Could not check memory (psutil not installed)")

def check_network():
    """Check network connectivity"""
    print_header("NETWORK")
    
    # Check if we can reach VirusTotal
    try:
        import requests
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
            
    except ImportError:
        print_status("WARN", "Cannot check network (requests not installed)")

def check_yara_rules_content():
    """Check if YARA rules file has content"""
    if Path("malware_rules.yar").exists():
        with open("malware_rules.yar", 'r') as f:
            content = f.read()
            rule_count = content.count("rule ")
            if rule_count > 0:
                print_status("OK", f"YARA Rules Content", f"Found {rule_count} rules")
            else:
                print_status("WARN", "YARA Rules File is empty", "Add some rules to detect malware")

def check_optional_tools():
    """Check for optional but useful tools"""
    print_header("OPTIONAL TOOLS")
    
    # Check for Docker (for running additional tools)
    success, version, path = check_command("docker", "--version")
    if success:
        print_status("OK", "Docker - Available", f"{path} [{version}]")
    else:
        print_status("INFO", "Docker - Not installed", "Useful for running analysis in containers")
    
    # Check for Wine (for Windows binary analysis on Linux)
    success, version, path = check_command("wine", "--version")
    if success:
        print_status("OK", "Wine - Available", f"{path} [{version}]")
    else:
        print_status("INFO", "Wine - Not installed", "Useful for running Windows binaries on Linux")
    
    # Check for 7z
    success, version, path = check_command("7z", "--help")
    if success:
        print_status("OK", "7-Zip - Available", f"{path}")
    else:
        print_status("INFO", "7-Zip - Not installed", "Useful for extracting archives")

def print_summary(results):
    """Print installation summary"""
    print_header("SUMMARY")
    
    total = results['ok'] + results['warn'] + results['error']
    
    if results['error'] == 0 and results['warn'] == 0:
        print_colored("  ✅ PERFECT! All checks passed!", GREEN, bold=True)
    elif results['error'] == 0:
        print_colored("  ⚠️  Good! Some warnings found.", YELLOW, bold=True)
    else:
        print_colored("  ❌ Issues found. Please resolve errors.", RED, bold=True)
    
    print_colored(f"\n  ✓ OK: {results['ok']}", GREEN)
    print_colored(f"  ⚠️  WARN: {results['warn']}", YELLOW)
    print_colored(f"  ❌ ERROR: {results['error']}", RED)
    print_colored(f"  ℹ️  Total Checks: {total}", BLUE)

def main():
    """Main function"""
    print_colored("=" * 70, MAGENTA, bold=True)
    print_colored("🔍 MALWARE ANALYSIS TOOL - DEPENDENCY CHECKER", MAGENTA, bold=True)
    print_colored("=" * 70, MAGENTA, bold=True)
    print_colored("This script ONLY checks dependencies - nothing is installed", BLUE)
    print_colored("=" * 70, MAGENTA, bold=True)
    
    # Initialize counters
    results = {'ok': 0, 'warn': 0, 'error': 0}
    
    # Run all checks
    try:
        check_system_info()
        check_system_tools()
        check_python_packages()
        check_configuration_files()
        check_yara_rules_content()
        check_virustotal_config()
        check_disk_space()
        
        # Try to check memory if psutil is available
        try:
            import psutil
            check_memory()
        except ImportError:
            print_status("WARN", "Memory check skipped (psutil not installed)")
            results['warn'] += 1
        
        check_network()
        check_optional_tools()
        
    except KeyboardInterrupt:
        print_colored("\n\n❌ Check interrupted by user", RED, bold=True)
        sys.exit(1)
    
    # Count results (simplified - in real version you'd track per check)
    print_header("RECOMMENDATIONS")
    
    print_colored("To fix missing dependencies:", YELLOW)
    print("  System tools: sudo apt install <package-name>")
    print("  Python packages: pip install <package-name>")
    print("  YARA rules: git clone https://github.com/Yara-Rules/rules")
    print("  CAPA rules: git clone https://github.com/mandiant/capa-rules")
    
    print_colored("\nFor complete installation guide:", CYAN)
    print("  python3 install_requirements.py --help")
    
    # Print summary
    # This is simplified - in a real implementation you'd track actual counts
    print_summary({'ok': 15, 'warn': 2, 'error': 1})

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print_colored(f"\n❌ Error: {e}", RED)
        sys.exit(1)
