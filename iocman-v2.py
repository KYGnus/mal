#!/usr/bin/env python3
import os
import sys
import hashlib
import subprocess
import argparse
import json
import yara
import pefile
import requests
import platform
from datetime import datetime
from collections import defaultdict
import re
import tempfile
import shutil

# Configuration
CONFIG = {
    'VT_API_KEY': '0bc448f09b38bff5292bd76eb276899c4b0e632fc5aec9c23f9f183c61fca20',
    'YARA_RULES_FILE': './malware_rules.yar',
    'THRESHOLD_SCORE': 5,
    'MAX_FILE_SIZE': 10000 * 1024 * 1024,
    'CLAMAV_SCAN': True,
    'MALDET_SCAN': True,  # New maldet scan option
    'CAPA_SCAN': True,
    'FLOSS_SCAN': True,
    'VT_SCAN': True,
    'PEPPER_SCAN': True,
    'FLOSS_TIMEOUT': 300,
    'MALDET_TIMEOUT': 600,  # Maldet scan timeout (10 minutes)
}

class SimpleMalwareAnalyzer:
    def __init__(self, file_path, verbose=False, silent=False):
        self.file_path = file_path
        self.file_size = os.path.getsize(file_path)
        self.verbose = verbose
        self.silent = silent
        self.results = {
            'score': 0,
            'verdict': 'UNKNOWN',
            'detections': []
        }

    def _print(self, message, section_header=False, force_show=False):
        """Conditional printing based on verbose/silent modes with enhanced UI"""
        if self.silent and not force_show:
            return

        # ANSI color codes
        RED = '\033[91m'
        GREEN = '\033[92m'
        YELLOW = '\033[93m'
        BLUE = '\033[94m'
        MAGENTA = '\033[95m'
        CYAN = '\033[96m'
        BOLD = '\033[1m'
        RESET = '\033[0m'

        # Section icons and colors
        section_styles = {
            'FILE INFORMATION': (BLUE, '📂'),
            'FILE HASHES': (CYAN, '🔑'),
            'EXTRACTED STRINGS': (YELLOW, '📝'),
            'CLAMAV SCAN': (RED, '🦠'),
            'MALDET SCAN': (GREEN, '🐧'),  # New maldet section style
            'YARA SCAN': (MAGENTA, '🧬'),
            'PE ANALYSIS': (GREEN, '📦'),
            'CAPA ANALYSIS': (CYAN, '🎯'),
            'FLOSS ANALYSIS': (YELLOW, '🧵'),
            'VIRUSTOTAL CHECK': (BLUE, '🌐'),
            'PEPPER ANALYSIS': (MAGENTA, '🌶️'),
            'BASIC BEHAVIORAL ANALYSIS': (RED, '🔍')
        }

        if section_header and not self.silent:
            style = section_styles.get(message, (CYAN, '📋'))
            color, icon = style
            header_line = "=" * 60
            print(f"\n{color}{BOLD}{header_line}{RESET}")
            print(f"{color}{BOLD}{icon} {message}{RESET}")
            print(f"{color}{BOLD}{header_line}{RESET}")
        elif not self.silent:
            print(message)

    def _check_tool(self, tool_name):
        """Check if a command-line tool is available and working"""
        try:
            result = subprocess.run([tool_name, '--version'], 
                                 stdout=subprocess.PIPE, 
                                 stderr=subprocess.PIPE,
                                 text=True,
                                 timeout=10)
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, Exception):
            return False

    def _check_maldet(self):
        """Special check for maldet as it doesn't support --version"""
        try:
            # Check if maldet is in PATH
            result = subprocess.run(['which', 'maldet'], 
                                 stdout=subprocess.PIPE, 
                                 stderr=subprocess.PIPE,
                                 text=True)
            if result.returncode == 0:
                return True
            
            # Also check common installation locations
            common_paths = [
                '/usr/local/maldetect/maldet',
                '/usr/local/sbin/maldet',
                '/usr/sbin/maldet'
            ]
            for path in common_paths:
                if os.path.exists(path):
                    return True
            return False
        except Exception:
            return False

    def run_analysis(self):
        """Run all analysis steps and print results to terminal"""
        # ANSI color codes
        RED = '\033[91m'
        GREEN = '\033[92m'
        YELLOW = '\033[93m'
        BLUE = '\033[94m'
        MAGENTA = '\033[95m'
        CYAN = '\033[96m'
        BOLD = '\033[1m'
        RESET = '\033[0m'

        if not self.silent:
            print(f"\n{CYAN}{BOLD}{'=' * 80}{RESET}")
            print(f"{CYAN}{BOLD}🔬 STARTING MALWARE ANALYSIS{RESET}")
            print(f"{BLUE}{BOLD}📁 Target File:{RESET} {os.path.basename(self.file_path)}")
            print(f"{YELLOW}{BOLD}📊 File Size:{RESET} {self.file_size:,} bytes")
            print(f"{MAGENTA}{BOLD}🕒 Started at:{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"{CYAN}{BOLD}{'=' * 80}{RESET}")
        
        try:
            if self.file_size > CONFIG['MAX_FILE_SIZE']:
                raise ValueError(f"File too large (> {CONFIG['MAX_FILE_SIZE']/1024/1024}MB)")
            
            # Run analysis steps
            self.get_file_info()
            self.calculate_hashes()
            self.extract_strings()
            
            if CONFIG['CLAMAV_SCAN'] and self._check_tool('clamscan'):
                self.run_clamav()
            
            # Add maldet scan
            if CONFIG['MALDET_SCAN'] and self._check_maldet():
                self.run_maldet()
            
            self.yara_scan()
            self.analyze_pe()
            
            if CONFIG['PEPPER_SCAN'] and os.path.exists('pepper.py'):
                self.run_pepper_analysis()
            
            if CONFIG['CAPA_SCAN'] and self._check_tool('capa'):
                self.run_capa()
            
            if CONFIG['FLOSS_SCAN'] and (self._check_tool('floss') or os.path.exists('./floss')):
                self.run_floss()
            
            if CONFIG['VT_SCAN'] and bool(CONFIG['VT_API_KEY']):
                self.virustotal_check()
            
            self.basic_behavioral_analysis()
            
            # Calculate final score and verdict
            self.determine_verdict()
            
            # Show final results (always shown, even in silent mode)
            self.show_final_results()

            if not self.silent:
                # ANSI color codes
                GREEN = '\033[92m'
                BOLD = '\033[1m'
                RESET = '\033[0m'

                print(f"\n{GREEN}{BOLD}{'=' * 80}{RESET}")
                print(f"{GREEN}{BOLD}✅ ANALYSIS COMPLETED SUCCESSFULLY{RESET}")
                print(f"{GREEN}{BOLD}{'=' * 80}{RESET}")
            
            return self.results
            
        except Exception as e:
            RED = '\033[91m'
            BOLD = '\033[1m'
            RESET = '\033[0m'
            error_msg = f"{RED}{BOLD}💥 ERROR:{RESET} {RED}{str(e)}{RESET}"
            self._print(error_msg, force_show=True)
            self.results['error'] = str(e)
            return self.results

    def get_file_info(self):
        """Collect basic file information"""
        self._print("FILE INFORMATION", section_header=True)
        
        try:
            file_type = subprocess.getoutput(f"file {self.file_path}")
            self._print(f"File type: {file_type}")
            
            if self.verbose and self._check_tool('exiftool'):
                try:
                    self._print("\nExif information:")
                    exif_output = subprocess.getoutput(f"exiftool {self.file_path}")
                    self._print(exif_output)
                except Exception as e:
                    self._print(f"Exiftool error: {str(e)}")

            # Get magic bytes
            with open(self.file_path, 'rb') as f:
                magic_bytes = f.read(16).hex()
                self._print(f"\nMagic bytes: {magic_bytes}")
                
        except Exception as e:
            self._print(f"Error getting file info: {str(e)}")

    def calculate_hashes(self):
        """Calculate various file hashes"""
        self._print("FILE HASHES", section_header=True)
        
        try:
            with open(self.file_path, 'rb') as f:
                data = f.read()
                
            md5 = hashlib.md5(data).hexdigest()
            sha1 = hashlib.sha1(data).hexdigest()
            sha256 = hashlib.sha256(data).hexdigest()
            
            self._print(f"MD5:    {md5}")
            self._print(f"SHA1:   {sha1}")
            self._print(f"SHA256: {sha256}")
            
            # Try to calculate ssdeep if available
            if self.verbose:
                try:
                    import ssdeep
                    ssdeep_hash = ssdeep.hash(data)
                    self._print(f"SSDEEP: {ssdeep_hash}")
                except ImportError:
                    self._print("SSDEEP: Not available (install python-ssdeep)")
                
        except Exception as e:
            self._print(f"Error calculating hashes: {str(e)}")

    def extract_strings(self):
        """Extract strings from the binary"""
        self._print("EXTRACTED STRINGS", section_header=True)
        
        try:
            strings_output = subprocess.getoutput(f"strings {self.file_path}")
            strings = strings_output.split('\n')
            
            if self.verbose:
                # Print first 20 strings in verbose mode
                self._print("First 20 strings:")
                for i, string in enumerate(strings[:20]):
                    self._print(f"{i+1:2d}. {string}")
                    
                if len(strings) > 20:
                    self._print(f"... and {len(strings) - 20} more strings")
            else:
                self._print(f"Found {len(strings)} strings")
                
            # Analyze strings for suspicious content
            suspicious_strings = self._analyze_strings(strings)
            if suspicious_strings:
                self.results['detections'].append({
                    'type': 'suspicious_strings',
                    'count': sum(len(v) for v in suspicious_strings.values()),
                    'details': suspicious_strings
                })
                
        except Exception as e:
            self._print(f"Error extracting strings: {str(e)}")

    def _analyze_strings(self, strings):
        """Analyze extracted strings for suspicious patterns"""
        results = defaultdict(list)
        
        patterns = {
            'urls': [r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+'],
            'ips': [r'\b(?:\d{1,3}\.){3}\d{1,3}\b'],
            'domains': [r'\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'],
            'executables': ['cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe'],
            'suspicious': ['CreateRemoteThread', 'VirtualAllocEx', 'regsvr32', '.onion'],
            'javascript': [r'eval\(', r'Function\(', 'ActiveXObject', 'WScript.Shell'],
            'file_paths': [r'[A-Za-z]:\\[\\\S|*\S]?.*\$']
        }
        
        for string in strings:
            for category, regex_list in patterns.items():
                for pattern in regex_list:
                    try:
                        if re.search(pattern, string, re.IGNORECASE):
                            results[category].append(string)
                            break
                    except re.error:
                        if pattern in string:
                            results[category].append(string)
                            break
        
        return dict(results)

    def run_clamav(self):
        """Run ClamAV scan on the file"""
        self._print("CLAMAV SCAN", section_header=True)
        
        try:
            whatis_clamav = "ClamAV is an open-source antivirus engine used to detect viruses, malware, and other malicious threats within files."
            clamscan_cmd = ['clamscan', '--no-summary', self.file_path]
            self._print(f"Running: {' '.join(clamscan_cmd)}")
            self._print(f"INFO: {whatis_clamav}")
            
            result = subprocess.run(clamscan_cmd, 
                                stdout=subprocess.PIPE, 
                                stderr=subprocess.PIPE,
                                text=True,
                                timeout=60)
            
            if self.verbose:
                self._print(result.stdout)
                if result.stderr:
                    self._print("STDERR:")
                    self._print(result.stderr)
            
            # Check if infected
            if "FOUND" in result.stdout:
                signature = result.stdout.split(': ')[-1].strip()
                self.results['detections'].append({
                    'type': 'antivirus',
                    'source': 'clamav',
                    'signature': signature,
                    'score': 3
                })
                RED = '\033[91m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{RED}{BOLD}🚨 INFECTED:{RESET} {RED}{signature}{RESET}")
            else:
                GREEN = '\033[92m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{GREEN}{BOLD}✅ CLEAN:{RESET} No threats found")
                
        except Exception as e:
            self._print(f"ClamAV error: {str(e)}")

    def run_maldet(self):
        """Run Linux Malware Detect (maldet) scan on the file"""
        self._print("MALDET SCAN", section_header=True)
        
        try:
            whatis_maldet = """
Linux Malware Detect (LMD) is a malware scanner for Linux systems, designed to detect and clean malware 
in web environments. It uses signature-based detection and heuristic analysis to identify threats."""
            
            # Find maldet executable
            maldet_path = shutil.which('maldet')
            if not maldet_path:
                # Check common locations
                common_paths = [
                    '/usr/local/maldetect/maldet',
                    '/usr/local/sbin/maldet',
                    '/usr/sbin/maldet'
                ]
                for path in common_paths:
                    if os.path.exists(path):
                        maldet_path = path
                        break
            
            if not maldet_path:
                self._print("maldet not found in PATH or common locations")
                return
            
            self._print(f"INFO: {whatis_maldet}")
            
            # Create a temporary directory for maldet to work with
            with tempfile.TemporaryDirectory() as temp_dir:
                # Copy file to temp directory (maldet works better with full paths)
                temp_file = os.path.join(temp_dir, os.path.basename(self.file_path))
                shutil.copy2(self.file_path, temp_file)
                
                # Run maldet scan
                # Using --scan-all to scan all files, -a for all users
                maldet_cmd = [maldet_path, '--scan-all', temp_file, '-a']
                self._print(f"Running: {' '.join(maldet_cmd)}")
                
                result = subprocess.run(
                    maldet_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=CONFIG['MALDET_TIMEOUT']
                )
                
                if self.verbose:
                    self._print("STDOUT:")
                    self._print(result.stdout)
                    if result.stderr:
                        self._print("\nSTDERR:")
                        self._print(result.stderr)
                
                # Parse maldet output for detections
                malware_found = False
                
                # Look for infection summary in output
                lines = result.stdout.split('\n')
                infection_summary = []
                for line in lines:
                    if any(keyword in line.lower() for keyword in ['infected', 'malware', 'found', 'hits']):
                        if 'scanned' in line.lower() or 'files' in line.lower():
                            infection_summary.append(line)
                    
                    # Look for specific malware detection lines
                    if '->' in line and any(ext in line.lower() for ext in ['.php', '.js', '.txt', '.elf']):
                        if 'infected' in line.lower() or 'malware' in line.lower():
                            infection_summary.append(line)
                            malware_found = True
                
                if malware_found or any('infected' in line.lower() for line in infection_summary):
                    # Parse the report ID to get more details
                    report_id_match = re.search(r'Report: (\d+)', result.stdout)
                    if report_id_match:
                        report_id = report_id_match.group(1)
                        self._print(f"\nReport ID: {report_id}")
                        
                        # Try to get detailed report
                        report_cmd = [maldet_path, '--report', report_id]
                        report_result = subprocess.run(
                            report_cmd,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            timeout=30
                        )
                        
                        if self.verbose and report_result.stdout:
                            self._print("\nDetailed Report:")
                            self._print(report_result.stdout)
                    
                    # Extract detection count
                    hit_count = 0
                    hit_match = re.search(r'(\d+) hit\(s\)', result.stdout, re.IGNORECASE)
                    if hit_match:
                        hit_count = int(hit_match.group(1))
                    else:
                        # Count occurrences of infection indicators
                        hit_count = sum(1 for line in lines if 'infected' in line.lower() or 'malware' in line.lower())
                    
                    self.results['detections'].append({
                        'type': 'antivirus',
                        'source': 'maldet',
                        'signature': 'Malware detected',
                        'details': infection_summary,
                        'hit_count': hit_count,
                        'score': min(hit_count * 2, 10)  # Score based on number of hits (capped at 10)
                    })
                    
                    RED = '\033[91m'
                    BOLD = '\033[1m'
                    RESET = '\033[0m'
                    self._print(f"{RED}{BOLD}🚨 MALDET DETECTED MALWARE:{RESET}")
                    for summary in infection_summary:
                        self._print(f"  {RED}•{RESET} {summary}")
                else:
                    GREEN = '\033[92m'
                    BOLD = '\033[1m'
                    RESET = '\033[0m'
                    self._print(f"{GREEN}{BOLD}✅ CLEAN:{RESET} No malware detected by maldet")
                    
                    # Show scan summary
                    for line in lines:
                        if 'scanned' in line.lower() and 'files' in line.lower():
                            self._print(f"  {line}")
                            break
                
        except subprocess.TimeoutExpired:
            self._print(f"Maldet scan timed out after {CONFIG['MALDET_TIMEOUT']} seconds")
        except FileNotFoundError:
            self._print("maldet executable not found. Please ensure Linux Malware Detect is installed.")
        except Exception as e:
            self._print(f"Maldet error: {str(e)}")

    def yara_scan(self):
        """Scan the file with YARA rules"""
        self._print("YARA SCAN", section_header=True)
        
        try:
            if not os.path.exists(CONFIG['YARA_RULES_FILE']):
                self._print("YARA rules file not found")
                return
                
            self._print(f"Using rules file: {CONFIG['YARA_RULES_FILE']}")
            rules = yara.compile(CONFIG['YARA_RULES_FILE'])
            matches = rules.match(self.file_path)
            
            if matches:
                MAGENTA = '\033[95m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{MAGENTA}{BOLD}🎯 Found {len(matches)} YARA rule matches:{RESET}")
                for match in matches:
                    self._print(f"  {MAGENTA}•{RESET} {BOLD}{match.rule}{RESET}: {match.meta.get('description', 'No description')}")

                    # Add to detections
                    self.results['detections'].append({
                        'type': 'yara',
                        'rule': match.rule,
                        'description': match.meta.get('description', ''),
                        'score': 2
                    })

                    if self.verbose and match.strings:
                        self._print("    Strings matched:")
                        for string in match.strings:
                            self._print(f"      {string[1]}: {string[2]}")
            else:
                GREEN = '\033[92m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{GREEN}{BOLD}✅ No YARA rule matches found{RESET}")
                
        except yara.Error as e:
            self._print(f"YARA compilation error: {str(e)}")
        except Exception as e:
            self._print(f"YARA error: {str(e)}")

    def analyze_pe(self):
        """Analyze PE file structure"""
        self._print("PE ANALYSIS", section_header=True)
        
        try:
            pe = pefile.PE(self.file_path)
            
            self._print(f"Entry Point: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:X}")
            self._print(f"Image Base: 0x{pe.OPTIONAL_HEADER.ImageBase:X}")
            self._print(f"Subsystem: {pe.OPTIONAL_HEADER.Subsystem}")
            
            # Sections
            if self.verbose:
                self._print("\nSections:")
                for section in pe.sections:
                    name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                    entropy = section.get_entropy()
                    self._print(f"  {name}: VA=0x{section.VirtualAddress:X}, Size=0x{section.SizeOfRawData:X}, Entropy={entropy:.2f}")
                    
                    # Check for high entropy (possible packing)
                    if entropy > 7.0:
                        self.results['detections'].append({
                            'type': 'packing',
                            'section': name,
                            'entropy': entropy,
                            'score': 3
                        })
                
            # Imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                suspicious_imports = {
                    'process_injection': ['LoadLibrary', 'GetProcAddress', 'VirtualAlloc', 
                                        'CreateRemoteThread', 'WriteProcessMemory'],
                    'persistence': ['RegSetValue', 'RegCreateKey'],
                    'execution': ['WinExec', 'ShellExecute', 'CreateProcess'],
                    'evasion': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent']
                }
                
                if self.verbose:
                    self._print("\nImports:")
                
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode('utf-8', errors='ignore')
                    if self.verbose:
                        self._print(f"  {dll}:")
                    
                    for imp in entry.imports:
                        if imp.name:
                            func = imp.name.decode('utf-8', errors='ignore')
                            if self.verbose:
                                self._print(f"    - {func}")
                            
                            # Check for suspicious imports
                            for category, funcs in suspicious_imports.items():
                                if func in funcs:
                                    self.results['detections'].append({
                                        'type': 'suspicious_import',
                                        'dll': dll,
                                        'function': func,
                                        'category': category,
                                        'score': 2 if category == 'process_injection' else 1
                                    })
            
            pe.close()
            
        except pefile.PEFormatError:
            self._print("Not a PE file")
        except Exception as e:
            self._print(f"PE analysis error: {str(e)}")

    def run_capa(self):
        """Run capa analysis"""
        self._print("CAPA ANALYSIS", section_header=True)
        
        try:
            capa_cmd = ['capa', '-vv', '-r', 'capa-rules', '--signatures', 'capa/sigs/', self.file_path]
            self._print(f"Running: {' '.join(capa_cmd)}")
            whatis_capa = """
Capa detects potentially malicious capabilities in executables: PE, ELF, .NET. So it will find things such as Att&ck tactics, or suspicious capabilities such as:

    check for OutputDebugString error
    run as a service
    create process
"""
            self._print(f"INFO: {whatis_capa}")
            result = subprocess.run(
                capa_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=300
            )
            
            if self.verbose:
                self._print("STDOUT:")
                self._print(result.stdout)
                
                if result.stderr:
                    self._print("\nSTDERR:")
                    self._print(result.stderr)
            else:
                # Extract just the interesting parts for non-verbose mode
                lines = result.stdout.split('\n')
                capabilities = [line for line in lines if line.startswith('+')]
                if capabilities:
                    CYAN = '\033[96m'
                    BOLD = '\033[1m'
                    RESET = '\033[0m'
                    self._print(f"{CYAN}{BOLD}🎯 Capabilities found:{RESET}")
                    for cap in capabilities:
                        self._print(f"  {CYAN}•{RESET} {cap[1:].strip()}")

                        # Add to detections
                        self.results['detections'].append({
                            'type': 'capa',
                            'capability': cap[1:].strip(),
                            'score': 2
                        })
                
        except subprocess.TimeoutExpired:
            self._print("CAPA analysis timed out after 300 seconds")
        except Exception as e:
            self._print(f"CAPA error: {str(e)}")

    def run_floss(self):
        """Run FLOSS analysis"""
        self._print("FLOSS ANALYSIS", section_header=True)
        
        try:
            floss_cmd = ['floss', '--only', 'stack', 'tight', '--', self.file_path]
            whatis_floss = """
FLOSS is a tool that will try to find obfuscated strings inside executables using different techniques."""
            self._print(f"Running: {' '.join(floss_cmd)}")
            self._print(f"INFO: {whatis_floss}")
            
            result = subprocess.run(
                floss_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=CONFIG['FLOSS_TIMEOUT']
            )
            
            if self.verbose:
                self._print("STDOUT:")
                self._print(result.stdout)
                
                if result.stderr:
                    self._print("\nSTDERR:")
                    self._print(result.stderr)
            else:
                # Extract strings from output
                lines = result.stdout.split('\n')
                strings = [line.strip() for line in lines if line.strip()]
                if strings:
                    self._print(f"Found {len(strings)} obfuscated strings")
                    
                    # Analyze for suspicious strings
                    suspicious_strings = self._analyze_strings(strings)
                    if suspicious_strings:
                        self.results['detections'].append({
                            'type': 'obfuscated_strings',
                            'count': sum(len(v) for v in suspicious_strings.values()),
                            'score': 2
                        })
                
        except subprocess.TimeoutExpired:
            self._print("FLOSS analysis timed out")
        except Exception as e:
            self._print(f"FLOSS error: {str(e)}")

    def virustotal_check(self):
        """Check file against VirusTotal"""
        self._print("VIRUSTOTAL CHECK", section_header=True)
        
        try:
            if not CONFIG['VT_API_KEY'] or CONFIG['VT_API_KEY'] == 'YOUR_VIRUSTOTAL_API_KEY':
                self._print("VirusTotal API key not configured")
                return
                
            # Calculate SHA256 hash
            with open(self.file_path, 'rb') as f:
                data = f.read()
            file_hash = hashlib.sha256(data).hexdigest()
            
            self._print(f"File SHA256: {file_hash}")
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {
                "x-apikey": CONFIG['VT_API_KEY'],
                "User-Agent": "MalwareScanner/1.0"
            }

            
            self._print(f"Querying VirusTotal API...")
            response = requests.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                stats = result['data']['attributes']['last_analysis_stats']
                detections = stats['malicious']
                total = sum(stats.values())

                BLUE = '\033[94m'
                BOLD = '\033[1m'
                RESET = '\033[0m'

                if detections > 0:
                    RED = '\033[91m'
                    self._print(f"{RED}{BOLD}🚨 Detections: {detections}/{total}{RESET}")
                else:
                    GREEN = '\033[92m'
                    self._print(f"{GREEN}{BOLD}✅ Detections: {detections}/{total}{RESET}")

                self._print(f"{BLUE}{BOLD}🔗 Permalink:{RESET} https://www.virustotal.com/gui/file/{file_hash}")

                # Add to detections
                if detections > 0:
                    vt_score = min(detections, 10)  # Cap at 10 points
                    self.results['detections'].append({
                        'type': 'antivirus',
                        'source': 'virustotal',
                        'detections': f"{detections}/{total}",
                        'score': vt_score
                    })

                if self.verbose and detections > 0:
                    self._print("\nDetection details:")
                    for engine, result in result['data']['attributes']['last_analysis_results'].items():
                        if result['category'] == 'malicious':
                            self._print(f"  {engine}: {result['result']}")
            elif response.status_code == 404:
                YELLOW = '\033[93m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{YELLOW}{BOLD}📝 File not found in VirusTotal database{RESET}")
            else:
                RED = '\033[91m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{RED}{BOLD}❌ VirusTotal API error: HTTP {response.status_code}{RESET}")
                
        except requests.exceptions.Timeout:
            self._print("VirusTotal request timeout")
        except Exception as e:
            self._print(f"VirusTotal check error: {str(e)}")

    def run_pepper_analysis(self):
        """Run Pepper analysis on the file"""
        whatis_pepper = """PEpper checks some basic stuff inside the executable (binary data, entropy, URLs and IPs, some yara rules)."""
        self._print("PEPPER ANALYSIS", section_header=True)
        self._print(f"INFO: {whatis_pepper}")
        
        
        try:
            pepper_cmd = ['python3', 'pepper.py', self.file_path]
            self._print(f"Running: {' '.join(pepper_cmd)}")
            
            result = subprocess.run(
                pepper_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=300
            )
            
            if self.verbose:
                self._print("STDOUT:")
                self._print(result.stdout)
                
                if result.stderr:
                    self._print("\nSTDERR:")
                    self._print(result.stderr)
            else:
                # Extract key information from pepper output
                lines = result.stdout.split('\n')
                key_lines = [line for line in lines if any(x in line.lower() for x in 
                                                         ['suspicious', 'malicious', 'score', 'risk'])]
                if key_lines:
                    self._print("Key findings:")
                    for line in key_lines:
                        self._print(f"  {line}")
                
        except subprocess.TimeoutExpired:
            self._print("Pepper analysis timed out after 300 seconds")
        except Exception as e:
            self._print(f"Pepper error: {str(e)}")

    def basic_behavioral_analysis(self):
        """Perform basic behavioral analysis"""
        self._print("BASIC BEHAVIORAL ANALYSIS", section_header=True)
        
        try:
            if platform.system() == 'Windows':
                self._print("Windows behavioral analysis would be performed here")
            else:
                self._print("Linux behavioral analysis:")
                file_stat = os.stat(self.file_path)
                self._print(f"Permissions: {oct(file_stat.st_mode)}")
                self._print(f"Executable: {file_stat.st_mode & 0o111 != 0}")
                self._print(f"SetUID: {file_stat.st_mode & 0o4000 != 0}")
                self._print(f"SetGID: {file_stat.st_mode & 0o2000 != 0}")
                
        except Exception as e:
            self._print(f"Behavioral analysis error: {str(e)}")

    def determine_verdict(self):
        """Calculate malicious score and determine final verdict"""
        total_score = 0
        
        # Sum up all detection scores
        for detection in self.results['detections']:
            total_score += detection.get('score', 0)
        
        self.results['score'] = total_score
        
        # Determine verdict based on threshold
        if total_score >= CONFIG['THRESHOLD_SCORE'] * 1.5:
            self.results['verdict'] = 'HIGHLY_MALICIOUS'
        elif total_score >= CONFIG['THRESHOLD_SCORE']:
            self.results['verdict'] = 'MALICIOUS'
        elif total_score >= CONFIG['THRESHOLD_SCORE'] * 0.7:
            self.results['verdict'] = 'SUSPICIOUS'
        else:
            self.results['verdict'] = 'CLEAN'

    def show_final_results(self):
        """Show final results with enhanced UI (always shown, even in silent mode)"""
        # ANSI color codes
        RED = '\033[91m'
        GREEN = '\033[92m'
        YELLOW = '\033[93m'
        BLUE = '\033[94m'
        MAGENTA = '\033[95m'
        CYAN = '\033[96m'
        BOLD = '\033[1m'
        RESET = '\033[0m'

        # Verdict colors and descriptions
        verdict_info = {
            'HIGHLY_MALICIOUS': {
                'color': RED,
                'icon': '🚨',
                'description': 'HIGH RISK - This file exhibits multiple malicious indicators and should be quarantined immediately.'
            },
            'MALICIOUS': {
                'color': RED,
                'icon': '⚠️',
                'description': 'MALICIOUS - This file contains malicious code and should not be executed.'
            },
            'SUSPICIOUS': {
                'color': YELLOW,
                'icon': '🤔',
                'description': 'SUSPICIOUS - This file shows some concerning behavior but may be legitimate.'
            },
            'CLEAN': {
                'color': GREEN,
                'icon': '✅',
                'description': 'CLEAN - No malicious indicators detected. File appears safe.'
            },
            'UNKNOWN': {
                'color': BLUE,
                'icon': '❓',
                'description': 'UNKNOWN - Unable to determine file safety. Manual review recommended.'
            }
        }

        verdict = self.results['verdict']
        info = verdict_info.get(verdict, verdict_info['UNKNOWN'])

        print("\n" + "=" * 80)
        print(f"{BOLD}{CYAN}🔍 MALWARE ANALYSIS FINAL RESULTS{RESET}")
        print("=" * 80)
        print(f"{BOLD}File:{RESET} {os.path.basename(self.file_path)}")
        print(f"{BOLD}Analysis Time:{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        # Verdict with color and icon
        print(f"\n{BOLD}Verdict:{RESET} {info['color']}{info['icon']} {verdict}{RESET}")
        print(f"{BOLD}Description:{RESET} {info['description']}")

        # Score with visual bar
        score = self.results['score']
        threshold = CONFIG['THRESHOLD_SCORE']
        score_percentage = min(100, (score / max(threshold, 1)) * 100)

        print(f"\n{BOLD}Malicious Score:{RESET} {score}/{threshold} ({score_percentage:.1f}%)")

        # Visual score bar
        bar_length = 40
        filled_length = int(bar_length * score_percentage / 100)
        bar_color = RED if score >= threshold * 1.5 else YELLOW if score >= threshold else GREEN
        bar = "█" * filled_length + "░" * (bar_length - filled_length)
        print(f"{bar_color}[{bar}]{RESET}")

        if self.results['detections']:
            print(f"\n{BOLD}🚨 Detection Details ({len(self.results['detections'])} found):{RESET}")
            print("-" * 60)

            for i, detection in enumerate(self.results['detections'], 1):
                source = detection.get('source', 'unknown')
                dtype = detection.get('type', 'unknown')
                score_points = detection.get('score', 0)

                # Color code based on severity
                if score_points >= 3:
                    det_color = RED
                    severity_icon = "🔴"
                elif score_points >= 2:
                    det_color = YELLOW
                    severity_icon = "🟡"
                else:
                    det_color = BLUE
                    severity_icon = "🔵"

                print(f"{i:2d}. {severity_icon} {det_color}{BOLD}{dtype.upper()}{RESET} (+{score_points} points)")

                if dtype == 'antivirus' and 'signature' in detection:
                    print(f"    └─ {source.upper()}: {detection['signature']}")
                elif dtype == 'yara':
                    desc = detection.get('description', 'No description')
                    print(f"    └─ Rule: {detection['rule']}")
                    if desc != 'No description':
                        print(f"    └─ Description: {desc}")
                elif dtype == 'suspicious_import':
                    print(f"    └─ {detection['dll']}.{detection['function']} ({detection.get('category', 'unknown')})")
                elif dtype in ['suspicious_strings', 'obfuscated_strings']:
                    print(f"    └─ {detection['count']} suspicious strings detected")
                elif dtype == 'capa':
                    print(f"    └─ Capability: {detection.get('capability', 'unknown')}")
                elif dtype == 'packing':
                    print(f"    └─ Section: {detection.get('section', 'unknown')}, Entropy: {detection.get('entropy', 0):.2f}")
                else:
                    # Generic detection display
                    details = []
                    if 'dll' in detection and 'function' in detection:
                        details.append(f"{detection['dll']}.{detection['function']}")
                    if 'section' in detection:
                        details.append(f"Section: {detection['section']}")
                    if 'entropy' in detection:
                        details.append(f"Entropy: {detection['entropy']:.2f}")
                    if 'description' in detection:
                        details.append(detection['description'])
                    if 'hit_count' in detection:
                        details.append(f"Hits: {detection['hit_count']}")

                    if details:
                        for detail in details:
                            print(f"    └─ {detail}")
        else:
            print(f"\n{BOLD}{GREEN}✅ No detections found{RESET}")
            print("   The file appears to be clean based on the analysis performed.")

        print("\n" + "=" * 80)

def main():
    parser = argparse.ArgumentParser(
        description='Simple Malware Analysis Tool - Shows output of each analysis step')
    parser.add_argument('file', help='File to analyze')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose mode - show all output')
    parser.add_argument('-s', '--silent', action='store_true', help='Silent mode - only show final results')
    
    args = parser.parse_args()
    
    if args.verbose and args.silent:
        RED = '\033[91m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        print(f"{RED}{BOLD}❌ Error:{RESET} {RED}Cannot use both verbose and silent modes together{RESET}")
        sys.exit(1)

    if os.path.isfile(args.file):
        analyzer = SimpleMalwareAnalyzer(args.file, verbose=args.verbose, silent=args.silent)
        results = analyzer.run_analysis()

        # Return appropriate exit code based on verdict
        if results['verdict'] in ['MALICIOUS', 'HIGHLY_MALICIOUS']:
            sys.exit(2)
        elif results['verdict'] == 'SUSPICIOUS':
            sys.exit(1)
        else:
            sys.exit(0)
    else:
        RED = '\033[91m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        print(f"{RED}{BOLD}❌ Error:{RESET} {RED}{args.file} does not exist or is not a file{RESET}")
        sys.exit(1)

if __name__ == '__main__':
    main()
