# IOCman Malware Analysis Tool

A comprehensive, advanced malware analysis tool written in Python that performs static and behavioral analysis on executable files and directories. This tool integrates multiple analysis techniques and external tools to provide detailed malware detection and reporting capabilities.

## Features

### 🔍 Multi-Layer Analysis
- **Static Analysis**: File hashing, string extraction, PE structure analysis
- **Signature-Based Detection**: YARA rule matching, ClamAV integration
- **Behavioral Analysis**: Process monitoring, network connection tracking
- **Advanced Techniques**: CAPA capability analysis, FLOSS string deobfuscation
- **Machine Learning Ready**: Pepper feature extraction for ML-based detection

### 🛡️ Detection Capabilities
- Portable Executable (PE) file analysis with detailed findings
- Suspicious import detection (process injection, persistence, etc.)
- High entropy section identification (packing detection)
- String analysis with pattern matching (URLs, IPs, domains, executables)
- VirusTotal integration for reputation checking
- Comprehensive scoring system with configurable thresholds

### 📊 Reporting
- **HTML Reports**: Interactive, cyberpunk-themed reports with charts and collapsible sections
- **JSON Export**: Structured data for further processing
- **PrettyTable Console Output**: Clean, color-coded terminal summaries
- **Detailed Breakdown**: Score breakdown by category with severity levels

### 🔧 Integration
- Supports multiple external tools (ClamAV, CAPA, FLOSS, Pepper)
- Modular architecture with extensible analysis modules
- Configurable thresholds and analysis options
- Logging system with file and console output

## Requirements

### System Requirements
- Python 3.6+
- Linux/Windows/macOS
- Sufficient disk space for reports and temporary files

### Python Dependencies
```
prettytable>=3.0.0
yara-python>=4.0.0
pefile>=2021.5.24
requests>=2.25.0
lief>=0.11.0 (optional, for advanced PE analysis)
ssdeep>=3.4 (optional, for fuzzy hashing)
psutil>=5.8.0 (optional, for behavioral analysis)
```

### External Tools (Optional but Recommended)
- **ClamAV** (`clamscan`): Antivirus scanning
- **CAPA** (`capa`): Capability analysis
- **FLOSS** (`floss`): String deobfuscation
- **Pepper** (`pepper.py`): ML feature extraction
- **ExifTool** (`exiftool`): File metadata extraction

## Installation

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/iocman.git
cd iocman
```

### 2. Install Python Dependencies
```bash
pip install -r requirements.txt
```

### 3. Install External Tools (Recommended)

#### ClamAV
```bash
# Ubuntu/Debian
sudo apt-get install clamav clamav-daemon

# CentOS/RHEL
sudo yum install clamav clamav-update

# macOS
brew install clamav

# Update virus definitions
sudo freshclam
```

#### CAPA
```bash
# Install from GitHub releases
wget https://github.com/mandiant/capa/releases/download/v4.0.3/capa-v4.0.3-linux.zip
unzip capa-v4.0.3-linux.zip
sudo mv capa /usr/local/bin/
```

#### FLOSS
```bash
# Install from GitHub releases
wget https://github.com/mandiant/flare-floss/releases/download/v2.0.0/floss-v2.0.0-linux.zip
unzip floss-v2.0.0-linux.zip
sudo mv floss /usr/local/bin/
```

#### Pepper
```bash
# Clone and setup
git clone https://github.com/Th3Hurrican3/pepper.git
cd pepper
pip install -r requirements.txt
# Copy pepper.py to your project directory or add to PATH
```

### 4. Configure API Keys
Edit the `CONFIG` section in `iocman-html.py`:
```python
CONFIG = {
    'VT_API_KEY': 'your_virustotal_api_key_here',
    # ... other settings
}
```

## Usage

### Basic Usage

#### Analyze a Single File
```bash
python iocman-html.py /path/to/suspicious/file.exe
```

#### Analyze a Directory
```bash
python iocman-html.py /path/to/directory/
```

#### Custom Output Directory
```bash
python iocman-html.py /path/to/file.exe -o /custom/reports/directory
```

#### Adjust Detection Threshold
```bash
python iocman-html.py /path/to/file.exe -t 8
```

#### Disable Colored Output
```bash
python iocman-html.py /path/to/file.exe --no-color
```

### Advanced Usage

#### Full Analysis with All Tools
Ensure all external tools are installed and configured for maximum detection capability.

#### Batch Processing
```bash
# Analyze entire directory tree
python iocman-html.py /home/user/downloads/ -o /home/user/malware_reports/
```

#### Integration with Other Tools
```bash
# Use with find command for automated scanning
find /var/log -name "*.exe" -exec python iocman-html.py {} \;
```

## Configuration

### Main Configuration Options

```python
CONFIG = {
    'VT_API_KEY': 'your_api_key',           # VirusTotal API key
    'REPORT_DIR': 'malware_reports',        # Output directory
    'YARA_RULES_FILE': './malware_rules.yar', # YARA rules file
    'THRESHOLD_SCORE': 5,                   # Malicious score threshold
    'MAX_FILE_SIZE': 100 * 1024 * 1024,     # Max file size (100MB)
    'CLAMAV_SCAN': True,                    # Enable ClamAV
    'CAPA_SCAN': True,                      # Enable CAPA
    'FLOSS_SCAN': True,                     # Enable FLOSS
    'VT_SCAN': True,                        # Enable VirusTotal
    'PEPPER_SCAN': True,                    # Enable Pepper
    'COLOR_OUTPUT': True,                   # Colored console output
    'FLOSS_TIMEOUT': 300,                   # FLOSS timeout (seconds)
    'LOG_FILE': 'malware_analysis.log'      # Log file path
}
```

### Detection Weights

The tool uses a weighted scoring system:

```python
WEIGHTS = {
    'antivirus': {
        'clamav': 3,
        'virustotal': lambda x: min(x, 10)
    },
    'pe_analysis': {
        'high_entropy': 1,
        'suspicious_section': 1,
        'packed': 3,
        'anti_debug': 2
    },
    'behavior': {
        'capa': 2,
        'network_activity': 2,
        'process_injection': 3,
        'persistence': 2
    },
    'strings': {
        'suspicious_string': 1,
        'obfuscated_string': 2
    }
}
```

## Output Formats

### Console Output
- Real-time analysis progress
- Color-coded verdict (MALICIOUS/SUSPICIOUS/CLEAN)
- Score breakdown table
- Detection details with severity levels

### HTML Report
- Interactive cyberpunk-themed interface
- Collapsible analysis sections
- Charts and visualizations
- Export to JSON functionality
- Responsive design

### JSON Report
- Structured data for automation
- All analysis results
- Machine-readable format

## Examples

### Example 1: Basic File Analysis
```bash
$ python iocman-html.py suspicious.exe

=== Analysis Summary ===
File Info
┌─────────────┬─────────────────────────────┐
│ Filename   │ suspicious.exe              │
│ Size       │ 245760 bytes                │
│ Type       │ PE32 executable             │
└─────────────┴─────────────────────────────┘

Hashes
┌─────────┬─────────────────────────────────────────────────┐
│ MD5     │ a1b2c3d4e5f678901234567890abcdef │
│ SHA256  │ abc123def456ghi789jkl012mno345... │
└─────────┴─────────────────────────────────────────────────┘

[!] Verdict: MALICIOUS
Malicious Score: 12 (Threshold: 5)

Analysis completed in 0:00:45
```

### Example 2: Directory Scan
```bash
$ python iocman-html.py /home/user/samples/

[!] Malicious Files Detected:
┌─────────────┬───────┬─────────────────────────────┬─────────────────┐
│ Verdict    │ Score │ Path                       │ Report          │
├─────────────┼───────┼─────────────────────────────┼─────────────────┤
│ MALICIOUS  │ 15    │ /home/user/samples/bad.exe │ malware_reports │
│ SUSPICIOUS │ 7     │ /home/user/samples/weird.dll│ malware_reports │
└─────────────┴───────┴─────────────────────────────┴─────────────────┘

Total files scanned: 25
Malicious files found: 2
```

## Security Considerations

### ⚠️ Important Warnings
- **Do not run suspicious files** on production systems
- Use isolated environments (VMs, containers) for analysis
- Be cautious with network-enabled malware
- Regularly update virus definitions and analysis tools

### Safe Analysis Practices
1. Use virtual machines for dynamic analysis
2. Implement network isolation
3. Backup important data before analysis
4. Monitor system resources during analysis
5. Use appropriate permissions (avoid running as root/admin)

## Troubleshooting

### Common Issues

#### "Tool not found" errors
- Ensure external tools are installed and in PATH
- Check tool versions compatibility
- Verify executable permissions

#### Memory issues with large files
- Increase system memory
- Adjust MAX_FILE_SIZE in configuration
- Use --max-file-size option

#### API rate limits
- VirusTotal has rate limits for free API keys
- Consider upgrading to premium API
- Implement delays between requests

#### Permission errors
- Run with appropriate user permissions
- Check file access permissions
- Use sudo only when necessary

### Debug Mode
Enable detailed logging:
```python
logging.basicConfig(level=logging.DEBUG)
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

### Development Setup
```bash
# Install development dependencies
pip install -r requirements-dev.txt

```s


## Disclaimer

This tool is provided for educational and research purposes only. Users are responsible for complying with applicable laws and regulations regarding malware analysis. The authors are not responsible for any misuse or damage caused by this software.

## Credits

- Built with Python and various open-source security tools
- Inspired by Mandiant's FLARE tools (CAPA, FLOSS)
- Uses open-source antivirus engines and analysis frameworks
- Community contributions and security research

## Support

For issues, questions, or contributions:
- Create an issue on GitHub
- Check the troubleshooting section
- Review the configuration options
- Join the security research community

---

**Version**: 1.0.0
**Last Updated**: 2024
**Author**: KYGnus