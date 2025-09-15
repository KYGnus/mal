import subprocess
import sys
import shutil
from pathlib import Path

try:
    from importlib.metadata import version, PackageNotFoundError
    HAS_IMPORTLIB_METADATA = True
except ImportError:
    # Fallback for Python < 3.8
    HAS_IMPORTLIB_METADATA = False
    try:
        import pkg_resources
    except ImportError:
        pkg_resources = None

def check_system_tool(tool_name, version_flag="--version"):
    """Check if a system tool is available and working"""
    try:
        result = subprocess.run([tool_name, version_flag], 
                              stdout=subprocess.PIPE, 
                              stderr=subprocess.PIPE,
                              text=True,
                              timeout=10)
        
        if result.returncode == 0:
            version_output = result.stdout.strip() if result.stdout else result.stderr.strip()
            return True, f"✓ {tool_name}: {version_output.split()[0] if version_output else 'Found'}"
        else:
            return False, f"✗ {tool_name}: Installed but returned error: {result.stderr.strip()}"
            
    except FileNotFoundError:
        return False, f"✗ {tool_name}: Not found in PATH"
    except subprocess.TimeoutExpired:
        return False, f"✗ {tool_name}: Version check timeout"
    except Exception as e:
        return False, f"✗ {tool_name}: Error checking - {str(e)}"

def check_python_package(package_name):
    """Check if a Python package is available and get its version"""
    if HAS_IMPORTLIB_METADATA:
        # Modern approach (Python 3.8+)
        try:
            package_version = version(package_name)
            return True, f"✓ {package_name}: {package_version}"
        except PackageNotFoundError:
            return False, f"✗ {package_name}: Not installed"
    elif pkg_resources:
        # Legacy approach using pkg_resources
        try:
            package_version = pkg_resources.get_distribution(package_name).version
            return True, f"✓ {package_name}: {package_version}"
        except pkg_resources.DistributionNotFound:
            return False, f"✗ {package_name}: Not installed"
    else:
        # Fallback: try to import the module
        try:
            __import__(package_name)
            return True, f"✓ {package_name}: Found (version unknown)"
        except ImportError:
            return False, f"✗ {package_name}: Not installed"

def check_optional_tools():
    """Check all tools mentioned in your malware analyzer"""
    results = []
    
    # System tools
    system_tools = [
        ("clamscan", "--version"),  # ClamAV
        ("capa", "--version"),      # CAPA
        ("floss", "--version"),     # FLOSS
        ("exiftool", "-ver"),       # ExifTool
        ("strings", "--version"),   # Strings (GNU binutils)
        ("file", "--version"),      # File command
        ("ssdeep", "-v"),           # SSDeep (optional)
    ]
    
    for tool, version_flag in system_tools:
        success, message = check_system_tool(tool, version_flag)
        results.append((success, message))
    
    # Python packages
    python_packages = [
        "pefile",       # PE file analysis
        "yara",         # YARA rule matching
        "requests",     # HTTP requests for VirusTotal
        "prettytable",  # Table formatting
        "ssdeep",       # Fuzzy hashing (optional)
        "lief",         # Advanced binary analysis (optional)
        "psutil",       # Process monitoring (optional)
    ]
    
    for package in python_packages:
        success, message = check_python_package(package)
        results.append((success, message))
    
    return results

def check_virustotal_config():
    """Check if VirusTotal API key is configured"""
    # This would check your actual config file or environment variables
    # For now, we'll just check if the API key placeholder has been changed
    try:
        with open(__file__, 'r') as f:
            content = f.read()
        
        if 'YOUR_VIRUSTOTAL_API_KEY' in content:
            return False, "✗ VirusTotal: API key not configured (still using placeholder)"
        else:
            return True, "✓ VirusTotal: API key appears to be configured"
    except:
        return False, "✗ VirusTotal: Could not check configuration"

def check_yara_rules():
    """Check if YARA rules file exists"""
    rules_file = "malware_rules.yar"
    if Path(rules_file).exists():
        return True, f"✓ YARA rules: Found {rules_file}"
    else:
        return False, f"✗ YARA rules: File not found - {rules_file}"

def main():
    print("🔍 Malware Analysis Tool Checker")
    print("=" * 50)
    
    # Check system tools and Python packages
    results = check_optional_tools()
    
    # Check additional configurations
    results.append(check_virustotal_config())
    results.append(check_yara_rules())
    
    # Print results
    all_ok = True
    for success, message in results:
        if not success:
            all_ok = False
        print(message)
    
    print("\n" + "=" * 50)
    if all_ok:
        print("✅ All tools are properly installed and configured!")
    else:
        print("❌ Some tools are missing or misconfigured.")
        print("\nInstallation instructions:")
        print("- System tools: Install via your package manager (apt, yum, brew, etc.)")
        print("- Python packages: pip install pefile yara-python requests prettytable python-ssdeep lief psutil")
        print("- VirusTotal: Get API key from https://www.virustotal.com/gui/join-us")
        print("- YARA rules: Create or download malware_rules.yar file")
    
    return all_ok

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
