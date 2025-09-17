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

# Configuration
CONFIG = {
    'VT_API_KEY': '0bc448f09b38bff5292bd76eb276899c4b0e632fc5aec9c23f9f183c61fca20',
    'YARA_RULES_FILE': './malware_rules.yar',
    'THRESHOLD_SCORE': 5,
    'MAX_FILE_SIZE': 100 * 1024 * 1024,
    'CLAMAV_SCAN': True,
    'CAPA_SCAN': True,
    'FLOSS_SCAN': True,
    'VT_SCAN': True,
    'PEPPER_SCAN': True,
    'FLOSS_TIMEOUT': 300,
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
        """Conditional printing based on verbose/silent modes"""
        if self.silent and not force_show:
            return
            
        if section_header and not self.silent:
            print("\n" + "-" * 40)
            print(message)
            print("-" * 40)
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

    def run_analysis(self):
        """Run all analysis steps and print results to terminal"""
        if not self.silent:
            print("=" * 80)
            print(f"STARTING ANALYSIS OF: {os.path.basename(self.file_path)}")
            print("=" * 80)
        
        try:
            if self.file_size > CONFIG['MAX_FILE_SIZE']:
                raise ValueError(f"File too large (> {CONFIG['MAX_FILE_SIZE']/1024/1024}MB)")
            
            # Run analysis steps
            self.get_file_info()
            self.calculate_hashes()
            self.extract_strings()
            
            if CONFIG['CLAMAV_SCAN'] and self._check_tool('clamscan'):
                self.run_clamav()
            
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
                print("\n" + "=" * 80)
                print("ANALYSIS COMPLETED")
                print("=" * 80)
            
            return self.results
            
        except Exception as e:
            error_msg = f"ERROR: {str(e)}"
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
            clamscan_cmd = ['clamscan', '--no-summary', self.file_path]
            self._print(f"Running: {' '.join(clamscan_cmd)}")
            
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
                self._print(f"INFECTED: {signature}")
            else:
                self._print("CLEAN: No threats found")
                
        except Exception as e:
            self._print(f"ClamAV error: {str(e)}")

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
                self._print(f"Found {len(matches)} YARA rule matches:")
                for match in matches:
                    self._print(f"  - {match.rule}: {match.meta.get('description', 'No description')}")
                    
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
                self._print("No YARA rule matches found")
                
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
                    self._print("Capabilities found:")
                    for cap in capabilities:
                        self._print(f"  {cap}")
                        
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
            self._print(f"Running: {' '.join(floss_cmd)}")
            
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
                
                self._print(f"Detections: {detections}/{total}")
                self._print(f"Permalink: https://www.virustotal.com/gui/file/{file_hash}")
                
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
                self._print("File not found in VirusTotal database")
            else:
                self._print(f"VirusTotal API error: HTTP {response.status_code}")
                
        except requests.exceptions.Timeout:
            self._print("VirusTotal request timeout")
        except Exception as e:
            self._print(f"VirusTotal check error: {str(e)}")

    def run_pepper_analysis(self):
        """Run Pepper analysis on the file"""
        self._print("PEPPER ANALYSIS", section_header=True)
        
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
        """Show final results (always shown, even in silent mode)"""
        print("\n" + "=" * 60)
        print("FINAL RESULTS")
        print("=" * 60)
        print(f"File: {os.path.basename(self.file_path)}")
        print(f"Verdict: {self.results['verdict']}")
        print(f"Malicious Score: {self.results['score']} (Threshold: {CONFIG['THRESHOLD_SCORE']})")
        
        if self.results['detections']:
            print("\nDetections found:")
            for detection in self.results['detections']:
                source = detection.get('source', 'unknown')
                dtype = detection.get('type', 'unknown')
                score = detection.get('score', 0)
                
                if dtype == 'antivirus' and 'signature' in detection:
                    print(f"  - {source}: {detection['signature']} (+{score})")
                elif dtype == 'yara':
                    print(f"  - YARA: {detection['rule']} (+{score})")
                elif dtype == 'suspicious_import':
                    print(f"  - Import: {detection['dll']}.{detection['function']} (+{score})")
                elif dtype in ['suspicious_strings', 'obfuscated_strings']:
                    print(f"  - {dtype}: {detection['count']} found (+{score})")
                else:
                    print(f"  - {dtype}: (+{score})")
        else:
            print("No detections found")
        
        print("=" * 60)

def main():
    parser = argparse.ArgumentParser(
        description='Simple Malware Analysis Tool - Shows output of each analysis step')
    parser.add_argument('file', help='File to analyze')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose mode - show all output')
    parser.add_argument('-s', '--silent', action='store_true', help='Silent mode - only show final results')
    
    args = parser.parse_args()
    
    if args.verbose and args.silent:
        print("Error: Cannot use both verbose and silent modes together")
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
        print(f"Error: {args.file} does not exist or is not a file")
        sys.exit(1)

if __name__ == '__main__':
    main()