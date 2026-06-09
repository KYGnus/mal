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
import math
import tempfile
import time

# Try to import ssdeep
try:
    import ssdeep
    SSDEEP_AVAILABLE = True
except ImportError:
    SSDEEP_AVAILABLE = False

# Configuration
CONFIG = {
    'VT_API_KEY': '0bc448f09b38bff5292bd76eb276899c4b0e632fc5aec9c23f9f183c61fca20',
    'YARA_RULES_FILE': './malware_rules.yar',
    'MAX_SCORE': 10,  # Maximum possible score (capped)
    'MALICIOUS_THRESHOLD': 7,
    'SUSPICIOUS_THRESHOLD': 4,
    'MAX_FILE_SIZE': 10000 * 1024 * 1024,
    'CLAMAV_SCAN': True,
    'CAPA_SCAN': True,
    'FLOSS_SCAN': True,
    'VT_SCAN': True,
    'PEPPER_SCAN': True,
    'MALDET_SCAN': True,
    'SSDEEP_SCAN': True,  # New configuration for ssdeep
    'SEMANTICS_AV_SCAN': True,  # New configuration for semantics-av
    'FLOSS_TIMEOUT': 300,
    'CONFIDENCE_LEVELS': {
        'high': 0.9,
        'medium': 0.6,
        'low': 0.3
    }
}

class EnhancedMalwareAnalyzer:
    def __init__(self, file_path, verbose=False, silent=False):
        self.file_path = file_path
        self.file_size = os.path.getsize(file_path)
        self.verbose = verbose
        self.silent = silent
        self.file_hash = None
        self.results = {
            'raw_score': 0,  # Unbounded raw score
            'normalized_score': 0,  # Score normalized to MAX_SCORE
            'score_percentage': 0,  # Percentage of max score
            'verdict': 'UNKNOWN',
            'detections': [],
            'context': {},
            'comparative_analysis': {},
            'api_intent_breakdown': {},
            'threat_model': {},
            'detection_recommendations': [],
            'confidence_score': 0,
            'limitations': [],
            'file_info': {},
            'hashes': {}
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
            'SSDEEP HASH': (MAGENTA, '🔍'),
            'EXTRACTED STRINGS': (YELLOW, '📝'),
            'CLAMAV SCAN': (RED, '🦠'),
            'MALDET SCAN': (MAGENTA, '🔬'),
            'SEMANTICS-AV SCAN': (RED, '🧠'),  # New section style
            'YARA SCAN': (MAGENTA, '🧬'),
            'PE ANALYSIS': (GREEN, '📦'),
            'CAPA ANALYSIS': (CYAN, '🎯'),
            'FLOSS ANALYSIS': (YELLOW, '🧵'),
            'VIRUSTOTAL CHECK': (BLUE, '🌐'),
            'PEPPER ANALYSIS': (MAGENTA, '🌶️'),
            'BASIC BEHAVIORAL ANALYSIS': (RED, '🔍'),
            'CONTEXT ANALYSIS': (CYAN, '📊'),
            'COMPARATIVE ANALYSIS': (GREEN, '📈'),
            'API INTENT BREAKDOWN': (BLUE, '🔧'),
            'THREAT MODELING': (RED, '⚠️'),
            'DETECTION RECOMMENDATIONS': (YELLOW, '💡'),
            'CONFIDENCE SCORING': (MAGENTA, '🎯'),
            'LIMITATIONS': (CYAN, '⚠️')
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

    def _normalize_score(self, raw_score):
        """
        Normalize raw score to a 0-MAX_SCORE scale.
        Uses logarithmic scaling to prevent scores from exceeding MAX_SCORE.
        """
        if raw_score <= 0:
            return 0
        
        MAX_SCORE = CONFIG['MAX_SCORE']
        
        # Use logarithmic scaling: score = MAX_SCORE * (log(raw_score + 1) / log(MAX_RAW + 1))
        # This ensures scores gradually approach but never exceed MAX_SCORE
        # We'll use a max expected raw score of 30 (very high detection count)
        MAX_EXPECTED_RAW = 30
        
        # Calculate normalized score using logarithmic scaling
        normalized = MAX_SCORE * (math.log(raw_score + 1) / math.log(MAX_EXPECTED_RAW + 1))
        
        # Cap at MAX_SCORE
        return min(round(normalized, 2), MAX_SCORE)

    def calculate_ssdeep(self):
        """Calculate ssdeep fuzzy hash of the file"""
        self._print("SSDEEP HASH", section_header=True)
        
        try:
            if not SSDEEP_AVAILABLE:
                self._print("⚠️ ssdeep Python module not installed. Install with: pip install ssdeep")
                self.results['limitations'].append("ssdeep not available - install python-ssdeep for fuzzy hashing")
                return
            
            with open(self.file_path, 'rb') as f:
                data = f.read()
            
            ssdeep_hash = ssdeep.hash(data)
            self.results['hashes']['ssdeep'] = ssdeep_hash
            self._print(f"SSDEEP: {ssdeep_hash}")
            
            # Optional: Compare with known malware database if available
            # This is a placeholder for future enhancement
            if self.verbose:
                self._print("\nSSDEEP can be used to find similar files in malware databases")
                
        except Exception as e:
            self._print(f"Error calculating ssdeep hash: {str(e)}")

    def run_semantics_av_scan(self):
        """Run semantics-av scan on the file"""
        self._print("SEMANTICS-AV SCAN", section_header=True)
        
        # Define color codes at the beginning of the method
        RED = '\033[91m'
        GREEN = '\033[92m'
        YELLOW = '\033[93m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        
        try:
            # Check if semantics-av is available
            if not self._check_tool('semantics-av'):
                self._print("⚠️ semantics-av not found in PATH. Install from: https://github.com/")
                self.results['limitations'].append("semantics-av not available - install for AI-powered detection")
                return
            
            # Run semantics-av scan command
            semantics_cmd = ['semantics-av', 'scan', self.file_path]
            self._print(f"Running: {' '.join(semantics_cmd)}")
            
            result = subprocess.run(
                semantics_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=120  # 2 minute timeout for semantics-av
            )
            
            semantics_findings = []
            detection_found = False
            
            if self.verbose:
                self._print("STDOUT:")
                self._print(result.stdout)
                if result.stderr:
                    self._print("\nSTDERR:")
                    self._print(result.stderr)
            else:
                # Parse semantics-av output
                # Expected output format (example):
                # [INFO] Scanning file: /path/to/file
                # [DETECTION] Malware.Sample (99.5% confidence)
                # [CLEAN] No threats detected
                
                output_lines = result.stdout.split('\n')
                detection_pattern = re.compile(r'\[DETECTION\]\s+(.+?)(?:\s+\((\d+(?:\.\d+)?)%\))?', re.IGNORECASE)
                clean_pattern = re.compile(r'\[CLEAN\]', re.IGNORECASE)
                error_pattern = re.compile(r'\[ERROR\]', re.IGNORECASE)
                
                for line in output_lines:
                    # Check for detection
                    detection_match = detection_pattern.search(line)
                    if detection_match:
                        detection_found = True
                        malware_name = detection_match.group(1).strip()
                        confidence = detection_match.group(2) if detection_match.group(2) else "Unknown"
                        
                        self._print(f"🚨 {RED}DETECTION FOUND:{RESET} {RED}{malware_name}{RESET} (Confidence: {confidence}%)")
                        
                        # Add to detections
                        detection_score = 4  # Higher score for semantics-av as it's AI-powered
                        if confidence != "Unknown":
                            # Scale score based on confidence percentage
                            try:
                                conf_float = float(confidence) / 100
                                detection_score = min(5, 2 + (conf_float * 3))  # Score between 2-5 based on confidence
                            except:
                                detection_score = 3
                        
                        self.results['detections'].append({
                            'type': 'antivirus',
                            'source': 'semantics-av',
                            'signature': malware_name,
                            'confidence': confidence,
                            'score': round(detection_score, 2)
                        })
                        
                        semantics_findings.append({
                            'malware': malware_name,
                            'confidence': confidence
                        })
                        
                        # Add to context
                        if 'av_detections' not in self.results['context']:
                            self.results['context']['av_detections'] = []
                        self.results['context']['av_detections'].append({
                            'source': 'semantics-av',
                            'signature': malware_name,
                            'confidence': confidence
                        })
                        
                    # Check for clean status
                    elif clean_pattern.search(line):
                        self._print(f"{GREEN}{BOLD}✅ SEMANTICS-AV CLEAN:{RESET} No threats detected")
                        
                    # Check for errors
                    elif error_pattern.search(line):
                        self._print(f"{YELLOW}⚠️ semantics-av error: {line}{RESET}")
                
                # If no detection pattern found but exit code is 0, assume clean
                if not detection_found and result.returncode == 0 and 'DETECTION' not in result.stdout:
                    self._print(f"{GREEN}{BOLD}✅ SEMANTICS-AV CLEAN:{RESET} No threats detected")
            
            # Check return code for additional status
            if result.returncode == 0 and not detection_found:
                # Clean file
                pass
            elif result.returncode == 1 and detection_found:
                # Malicious file detected (common convention)
                pass
            elif result.returncode != 0 and not detection_found:
                # Error occurred
                self._print(f"{YELLOW}⚠️ semantics-av returned non-zero exit code: {result.returncode}{RESET}")
                if result.stderr:
                    self._print(f"{YELLOW}Error details: {result.stderr}{RESET}")
                self.results['limitations'].append(f"semantics-av scan error (exit code: {result.returncode})")
            
            # Add findings to context
            if semantics_findings:
                self.results['context']['semantics_av_findings'] = semantics_findings
                
        except subprocess.TimeoutExpired:
            self._print(f"{YELLOW}⚠️ semantics-av analysis timed out after 120 seconds{RESET}")
            self.results['limitations'].append("semantics-av scan timed out")
        except FileNotFoundError:
            self._print("⚠️ semantics-av command not found. Make sure it's installed and in PATH")
            self.results['limitations'].append("semantics-av not installed - AI-powered detection unavailable")
        except Exception as e:
            self._print(f"{YELLOW}⚠️ semantics-av error: {str(e)}{RESET}")
            self.results['limitations'].append(f"semantics-av scan failed: {str(e)}")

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
            print(f"{CYAN}{BOLD}🔬 STARTING ENHANCED MALWARE ANALYSIS{RESET}")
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
            
            # Calculate ssdeep hash if enabled
            if CONFIG['SSDEEP_SCAN']:
                self.calculate_ssdeep()
            
            self.extract_strings()
            
            if CONFIG['CLAMAV_SCAN'] and self._check_tool('clamscan'):
                self.run_clamav()
            
            # Add Maldet scan
            if CONFIG['MALDET_SCAN'] and os.path.exists('/usr/local/sbin/maldet'):
                self.run_maldet()
            
            # Add semantics-av scan (new)
            if CONFIG['SEMANTICS_AV_SCAN']:
                self.run_semantics_av_scan()
            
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
            
            # New enhanced analysis sections
            self.perform_context_analysis()
            self.perform_comparative_analysis()
            self.analyze_api_intent()
            self.perform_threat_modeling()
            self.generate_detection_recommendations()
            self.calculate_confidence_score()
            self.identify_limitations()
            
            # Calculate final score and verdict
            self.determine_verdict()
            
            # Show final results (always shown, even in silent mode)
            self.show_final_results()

            if not self.silent:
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
            self.results['file_info']['type'] = file_type
            
            if self.verbose and self._check_tool('exiftool'):
                try:
                    self._print("\nExif information:")
                    exif_output = subprocess.getoutput(f"exiftool {self.file_path}")
                    self._print(exif_output)
                    self.results['file_info']['exif'] = exif_output
                except Exception as e:
                    self._print(f"Exiftool error: {str(e)}")

            # Get magic bytes
            with open(self.file_path, 'rb') as f:
                magic_bytes = f.read(16).hex()
                self._print(f"\nMagic bytes: {magic_bytes}")
                self.results['file_info']['magic_bytes'] = magic_bytes
                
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
            self.file_hash = sha256
            
            self.results['hashes'] = {
                'md5': md5,
                'sha1': sha1,
                'sha256': sha256
            }
            
            self._print(f"MD5:    {md5}")
            self._print(f"SHA1:   {sha1}")
            self._print(f"SHA256: {sha256}")
            
            # Note about ssdeep - will be calculated separately
            if self.verbose and not CONFIG['SSDEEP_SCAN']:
                self._print("SSDEEP: Not calculated (enable SSDEEP_SCAN in config)")
                
        except Exception as e:
            self._print(f"Error calculating hashes: {str(e)}")

    def extract_strings(self):
        """Extract strings from the binary"""
        self._print("EXTRACTED STRINGS", section_header=True)
        
        try:
            strings_output = subprocess.getoutput(f"strings {self.file_path}")
            strings = strings_output.split('\n')
            self.results['strings_count'] = len(strings)
            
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
                total_suspicious = sum(len(v) for v in suspicious_strings.values())
                # Scale score based on number of suspicious strings (max 2 points)
                string_score = min(2, total_suspicious / 50)  # 100+ strings = 2 points
                self.results['detections'].append({
                    'type': 'suspicious_strings',
                    'count': total_suspicious,
                    'details': suspicious_strings,
                    'score': round(string_score, 2)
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
            'file_paths': [r'[A-Za-z]:\\[\\\S|*\S]?.*\$'],
            'registry': [r'HKEY_', r'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'],
            'crypto': [r'RSA', r'AES', r'DES', r'MD5', r'SHA']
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
                    'score': 3  # Max 3 points for AV detection
                })
                RED = '\033[91m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{RED}{BOLD}🚨 INFECTED:{RESET} {RED}{signature}{RESET}")
                
                # Add to context
                if 'av_detections' not in self.results['context']:
                    self.results['context']['av_detections'] = []
                self.results['context']['av_detections'].append({
                    'source': 'clamav',
                    'signature': signature
                })
            else:
                GREEN = '\033[92m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{GREEN}{BOLD}✅ CLEAN:{RESET} No threats found")
                
        except Exception as e:
            self._print(f"ClamAV error: {str(e)}")

    def run_maldet(self):
        """Run Linux Malware Detect (Maldet) scan"""
        self._print("MALDET SCAN", section_header=True)
        
        try:
            # Check if maldet exists and is executable
            maldet_path = '/usr/local/sbin/maldet'
            if not os.path.exists(maldet_path):
                self._print("⚠️ Maldet not found at /usr/local/sbin/maldet")
                self.results['limitations'].append("Linux Malware Detect not installed")
                return
            
            # Run maldet scan directly on the file (no temp file needed)
            maldet_cmd = [maldet_path, '--scan-all', self.file_path]
            self._print(f"Running: {' '.join(maldet_cmd)}")
            
            result = subprocess.run(
                maldet_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=300
            )
            
            if self.verbose:
                self._print("STDOUT:")
                self._print(result.stdout)
                if result.stderr:
                    self._print("STDERR:")
                    self._print(result.stderr)
            
            # Parse results - look for infection indicators
            # Maldet output typically shows: "FILE SCAN: /path/to/file {malware_name}"
            # or "{} /path/to/file" with hit count
            output = result.stdout.lower()
            
            # Check if file is infected
            infected = False
            signature = None
            
            # Look for infection patterns in output
            lines = result.stdout.split('\n')
            for line in lines:
                # Check if line contains the file path and indicates infection
                if self.file_path in line:
                    # Look for malware name patterns
                    if 'found' in line.lower() or 'infected' in line.lower() or 'hit' in line.lower():
                        infected = True
                        # Try to extract malware name
                        # Common patterns: "FOUND: Malware.Name" or "hit: Malware.Name"
                        import re
                        patterns = [
                            r'FOUND:\s*(.+)',
                            r'hit:\s*(.+)',
                            r'infected:\s*(.+)',
                            r'malware:\s*(.+)'
                        ]
                        for pattern in patterns:
                            match = re.search(pattern, line, re.IGNORECASE)
                            if match:
                                signature = match.group(1).strip()
                                break
                        
                        if not signature:
                            # If no specific pattern, take the line after the file path
                            parts = line.split(self.file_path)
                            if len(parts) > 1:
                                signature = parts[1].strip(': ').strip()
                            else:
                                signature = "Unknown malware detected"
                        break
            
            # Also check summary lines
            if not infected:
                # Look for summary lines like "Infected files: 1"
                for line in lines:
                    if 'infected files:' in line.lower():
                        # Extract number
                        parts = line.split(':')
                        if len(parts) > 1:
                            try:
                                count = int(parts[1].strip())
                                if count > 0:
                                    infected = True
                                    signature = f"Detected in summary ({count} infected files)"
                            except:
                                pass
                        break
            
            if infected:
                self.results['detections'].append({
                    'type': 'antivirus',
                    'source': 'maldet',
                    'signature': signature if signature else "Malware detected",
                    'score': 3
                })
                RED = '\033[91m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{RED}{BOLD}🚨 MALDET DETECTED:{RESET} {RED}{signature if signature else 'Malware found'}{RESET}")
                
                # Add to context
                if 'av_detections' not in self.results['context']:
                    self.results['context']['av_detections'] = []
                self.results['context']['av_detections'].append({
                    'source': 'maldet',
                    'signature': signature if signature else "Malware detected"
                })
            else:
                GREEN = '\033[92m'
                BOLD = '\033[1m'
                RESET = '\033[0m'
                self._print(f"{GREEN}{BOLD}✅ MALDET CLEAN:{RESET} No threats found")
                
        except subprocess.TimeoutExpired:
            YELLOW = '\033[93m'
            self._print(f"{YELLOW}⚠️ Maldet scan timed out after 300 seconds{RESET}")
            self.results['limitations'].append("Maldet scan timed out")
        except Exception as e:
            YELLOW = '\033[93m'
            self._print(f"{YELLOW}⚠️ Maldet error: {str(e)}{RESET}")
            self.results['limitations'].append(f"Maldet scan failed: {str(e)}")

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
                
                yara_matches = []
                for match in matches:
                    self._print(f"  {MAGENTA}•{RESET} {BOLD}{match.rule}{RESET}: {match.meta.get('description', 'No description')}")

                    detection = {
                        'type': 'yara',
                        'rule': match.rule,
                        'description': match.meta.get('description', ''),
                        'score': 2  # Each YARA match = 2 points
                    }
                    
                    # Add tags if available
                    if 'tags' in match.meta:
                        detection['tags'] = match.meta['tags']
                    
                    self.results['detections'].append(detection)
                    yara_matches.append({
                        'rule': match.rule,
                        'description': match.meta.get('description', ''),
                        'tags': match.meta.get('tags', [])
                    })

                    if self.verbose and match.strings:
                        self._print("    Strings matched:")
                        for string in match.strings:
                            self._print(f"      {string[1]}: {string[2]}")
                
                # Add to context
                self.results['context']['yara_matches'] = yara_matches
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
            
            entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            image_base = pe.OPTIONAL_HEADER.ImageBase
            subsystem = pe.OPTIONAL_HEADER.Subsystem
            
            self._print(f"Entry Point: 0x{entry_point:X}")
            self._print(f"Image Base: 0x{image_base:X}")
            self._print(f"Subsystem: {subsystem}")
            
            pe_info = {
                'entry_point': hex(entry_point),
                'image_base': hex(image_base),
                'subsystem': subsystem,
                'sections': [],
                'imports': [],
                'suspicious_imports': []
            }
            
            # Sections
            if self.verbose:
                self._print("\nSections:")
                for section in pe.sections:
                    name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                    entropy = section.get_entropy()
                    self._print(f"  {name}: VA=0x{section.VirtualAddress:X}, Size=0x{section.SizeOfRawData:X}, Entropy={entropy:.2f}")
                    
                    section_info = {
                        'name': name,
                        'virtual_address': hex(section.VirtualAddress),
                        'size': section.SizeOfRawData,
                        'entropy': entropy
                    }
                    pe_info['sections'].append(section_info)
                    
                    # Check for high entropy (possible packing)
                    if entropy > 7.0:
                        detection = {
                            'type': 'packing',
                            'section': name,
                            'entropy': entropy,
                            'score': 3  # High entropy packing = 3 points
                        }
                        self.results['detections'].append(detection)
                
            # Imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                suspicious_imports = {
                    'process_injection': ['LoadLibrary', 'GetProcAddress', 'VirtualAlloc', 
                                        'CreateRemoteThread', 'WriteProcessMemory', 
                                        'OpenProcess', 'VirtualProtectEx', 'WriteProcessMemory'],
                    'persistence': ['RegSetValue', 'RegCreateKey', 'RegOpenKey', 
                                   'RegSetValueEx', 'RegCreateKeyEx'],
                    'execution': ['WinExec', 'ShellExecute', 'CreateProcess', 
                                'system', 'execve'],
                    'evasion': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
                              'NtQueryInformationProcess', 'OutputDebugString'],
                    'network': ['WSAStartup', 'socket', 'connect', 'send', 'recv',
                              'URLDownloadToFile', 'InternetOpen'],
                    'crypto': ['CryptEncrypt', 'CryptDecrypt', 'CryptHashData'],
                    'keylogging': ['GetAsyncKeyState', 'GetKeyState', 'SetWindowsHookEx'],
                    'anti_vm': ['cpuid', 'rdtsc', 'vmware', 'vbox']
                }
                
                if self.verbose:
                    self._print("\nImports:")
                
                suspicious_found = []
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
                                    # Score based on category severity
                                    score = 3 if category in ['process_injection', 'keylogging'] else 2
                                    detection = {
                                        'type': 'suspicious_import',
                                        'dll': dll,
                                        'function': func,
                                        'category': category,
                                        'score': score
                                    }
                                    self.results['detections'].append(detection)
                                    suspicious_found.append({
                                        'dll': dll,
                                        'function': func,
                                        'category': category
                                    })
                
                pe_info['suspicious_imports'] = suspicious_found
            
            # Add PE info to context
            self.results['context']['pe_analysis'] = pe_info
            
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
            
            capa_findings = []
            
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
                        capability = cap[1:].strip()
                        self._print(f"  {CYAN}•{RESET} {capability}")

                        detection = {
                            'type': 'capa',
                            'capability': capability,
                            'score': 2  # Each capa capability = 2 points
                        }
                        self.results['detections'].append(detection)
                        capa_findings.append(capability)
            
            # Add to context
            if capa_findings:
                self.results['context']['capa_capabilities'] = capa_findings
                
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
            
            floss_strings = []
            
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
                    floss_strings = strings[:20]  # Store first 20 for context
                    
                    # Analyze for suspicious strings
                    suspicious_strings = self._analyze_strings(strings)
                    if suspicious_strings:
                        total_suspicious = sum(len(v) for v in suspicious_strings.values())
                        # Score based on number of suspicious obfuscated strings (max 2 points)
                        obfuscated_score = min(2, total_suspicious / 10)  # 20+ strings = 2 points
                        detection = {
                            'type': 'obfuscated_strings',
                            'count': total_suspicious,
                            'score': round(obfuscated_score, 2)
                        }
                        self.results['detections'].append(detection)
                        
                        # Add to context
                        self.results['context']['obfuscated_strings'] = dict(suspicious_strings)
            
            # Add to context
            if floss_strings:
                self.results['context']['floss_strings'] = floss_strings
                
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
                
            # Calculate SHA256 hash if not already done
            if not self.file_hash:
                with open(self.file_path, 'rb') as f:
                    data = f.read()
                self.file_hash = hashlib.sha256(data).hexdigest()
            
            self._print(f"File SHA256: {self.file_hash}")
            url = f"https://www.virustotal.com/api/v3/files/{self.file_hash}"
            headers = {
                "x-apikey": CONFIG['VT_API_KEY'],
                "User-Agent": "MalwareScanner/1.0"
            }

            self._print(f"Querying VirusTotal API...")
            response = requests.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                attributes = result['data']['attributes']
                stats = attributes['last_analysis_stats']
                detections = stats['malicious']
                total = sum(stats.values())

                BLUE = '\033[94m'
                BOLD = '\033[1m'
                RESET = '\033[0m'

                if detections > 0:
                    RED = '\033[91m'
                    self._print(f"{RED}{BOLD}🚨 Detections: {detections}/{total}{RESET}")
                    
                    # Get detection names for context
                    detection_names = []
                    for engine, result_data in attributes['last_analysis_results'].items():
                        if result_data['category'] == 'malicious':
                            detection_names.append({
                                'engine': engine,
                                'result': result_data['result']
                            })
                    
                    self.results['context']['vt_detections'] = {
                        'count': detections,
                        'total': total,
                        'detection_names': detection_names[:10]  # First 10 for context
                    }
                else:
                    GREEN = '\033[92m'
                    self._print(f"{GREEN}{BOLD}✅ Detections: {detections}/{total}{RESET}")

                self._print(f"{BLUE}{BOLD}🔗 Permalink:{RESET} https://www.virustotal.com/gui/file/{self.file_hash}")

                # Add to detections - scale score based on detection count (max 5 points)
                if detections > 0:
                    vt_score = min(5, detections / 10)  # 50+ detections = 5 points
                    self.results['detections'].append({
                        'type': 'antivirus',
                        'source': 'virustotal',
                        'detections': f"{detections}/{total}",
                        'score': round(vt_score, 2)
                    })

                if self.verbose and detections > 0:
                    self._print("\nDetection details:")
                    for engine, result_data in attributes['last_analysis_results'].items():
                        if result_data['category'] == 'malicious':
                            self._print(f"  {engine}: {result_data['result']}")
                            
                # Store VT data for comparative analysis
                self.results['comparative_analysis']['virustotal'] = {
                    'detections': detections,
                    'total': total,
                    'scan_date': attributes.get('last_analysis_date', '')
                }
                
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
            
            pepper_findings = []
            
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
                        pepper_findings.append(line)
            
            # Add to context
            if pepper_findings:
                self.results['context']['pepper_findings'] = pepper_findings
                
        except subprocess.TimeoutExpired:
            self._print("Pepper analysis timed out after 300 seconds")
        except Exception as e:
            self._print(f"Pepper error: {str(e)}")

    def basic_behavioral_analysis(self):
        """Perform basic behavioral analysis"""
        self._print("BASIC BEHAVIORAL ANALYSIS", section_header=True)
        
        behavioral_info = {}
        
        try:
            if platform.system() == 'Windows':
                self._print("Windows behavioral analysis would be performed here")
                # Add Windows-specific analysis
                behavioral_info['platform'] = 'windows'
            else:
                self._print("Linux behavioral analysis:")
                file_stat = os.stat(self.file_path)
                is_executable = file_stat.st_mode & 0o111 != 0
                is_setuid = file_stat.st_mode & 0o4000 != 0
                is_setgid = file_stat.st_mode & 0o2000 != 0
                
                self._print(f"Permissions: {oct(file_stat.st_mode)}")
                self._print(f"Executable: {is_executable}")
                self._print(f"SetUID: {is_setuid}")
                self._print(f"SetGID: {is_setgid}")
                
                behavioral_info = {
                    'platform': 'linux',
                    'permissions': oct(file_stat.st_mode),
                    'executable': is_executable,
                    'setuid': is_setuid,
                    'setgid': is_setgid
                }
                
                # Check for suspicious permissions
                if is_setuid or is_setgid:
                    self.results['detections'].append({
                        'type': 'suspicious_permissions',
                        'details': f"SetUID: {is_setuid}, SetGID: {is_setgid}",
                        'score': 2
                    })
                
        except Exception as e:
            self._print(f"Behavioral analysis error: {str(e)}")
        
        self.results['context']['behavioral'] = behavioral_info

    def perform_context_analysis(self):
        """Perform context analysis - understanding the environment and circumstances"""
        self._print("CONTEXT ANALYSIS", section_header=True)
        
        context = {
            'file_origin': self._determine_file_origin(),
            'execution_environment': self._analyze_execution_environment(),
            'threat_landscape': self._assess_threat_landscape(),
            'target_profile': self._identify_target_profile()
        }
        
        self.results['context'].update(context)
        
        # Print context summary
        CYAN = '\033[96m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        
        self._print(f"{CYAN}{BOLD}📋 File Origin:{RESET} {context['file_origin']}")
        self._print(f"{CYAN}{BOLD}💻 Execution Environment:{RESET} {context['execution_environment']}")
        self._print(f"{CYAN}{BOLD}🌍 Threat Landscape:{RESET} {context['threat_landscape']}")
        self._print(f"{CYAN}{BOLD}🎯 Target Profile:{RESET} {context['target_profile']}")

    def _determine_file_origin(self):
        """Determine possible file origin based on metadata"""
        origin_indicators = []
        
        # Check file type
        file_type = self.results['file_info'].get('type', '')
        if 'PE32' in file_type:
            origin_indicators.append('Windows executable')
        elif 'ELF' in file_type:
            origin_indicators.append('Linux executable')
        elif 'PDF' in file_type:
            origin_indicators.append('PDF document - common phishing vector')
        elif 'Office' in file_type:
            origin_indicators.append('Office document - potential macro malware')
        
        # Check strings for origin indicators
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_strings' and 'details' in detection:
                strings_details = detection['details']
                if 'urls' in strings_details:
                    origin_indicators.append('Contains URLs - possible downloader')
                if 'ips' in strings_details:
                    origin_indicators.append('Contains IP addresses - possible C2 communication')
        
        return ' | '.join(origin_indicators) if origin_indicators else 'Unknown origin'

    def _analyze_execution_environment(self):
        """Analyze what environment the file is designed for"""
        env_indicators = []
        
        # Check for specific indicators
        import_categories = set()
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_import' and 'category' in detection:
                import_categories.add(detection['category'])
        
        if 'process_injection' in import_categories:
            env_indicators.append('Process injection capabilities')
        if 'persistence' in import_categories:
            env_indicators.append('Persistence mechanisms')
        if 'evasion' in import_categories:
            env_indicators.append('Evasion techniques')
        if 'network' in import_categories:
            env_indicators.append('Network communication')
        
        # Check for packers
        if any(detection['type'] == 'packing' for detection in self.results['detections']):
            env_indicators.append('Packed/obfuscated')
        
        return ' | '.join(env_indicators) if env_indicators else 'Standard execution environment'

    def _assess_threat_landscape(self):
        """Assess current threat landscape based on detections"""
        threat_level = 'Low'
        
        # Count detections by severity (using normalized scores)
        high_sev = sum(1 for detection in self.results['detections'] if detection.get('score', 0) >= 2.5)
        med_sev = sum(1 for detection in self.results['detections'] if 1.5 <= detection.get('score', 0) < 2.5)
        
        if high_sev >= 2:
            threat_level = 'Critical'
        elif high_sev >= 1:
            threat_level = 'High'
        elif med_sev >= 3:
            threat_level = 'Medium'
        elif med_sev >= 1:
            threat_level = 'Low'
        
        # Check for specific threat families
        threat_families = []
        for detection in self.results['detections']:
            if detection['type'] == 'antivirus' and 'signature' in detection:
                threat_families.append(detection['signature'].split('.')[0])
        
        if threat_families:
            return f"{threat_level} - Potential families: {', '.join(set(threat_families[:3]))}"
        
        return threat_level

    def _identify_target_profile(self):
        """Identify potential targets based on file characteristics"""
        targets = []
        
        # Check for system-level interactions
        if any(detection['type'] == 'suspicious_import' and detection.get('category') in ['process_injection', 'persistence'] 
               for detection in self.results['detections']):
            targets.append('System-level')
        
        # Check for data theft capabilities
        crypto_imports = any(detection['type'] == 'suspicious_import' and detection.get('category') == 'crypto' 
                            for detection in self.results['detections'])
        if crypto_imports:
            targets.append('Data theft')
        
        # Check for keylogging
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'keylogging' 
               for detection in self.results['detections']):
            targets.append('Credential harvesting')
        
        # Check for network capabilities
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'network' 
               for detection in self.results['detections']):
            targets.append('Network propagation')
        
        return ' | '.join(targets) if targets else 'General purpose'

    def perform_comparative_analysis(self):
        """Compare with known malware families and patterns"""
        self._print("COMPARATIVE ANALYSIS", section_header=True)
        
        comparative = {
            'known_families': self._compare_with_families(),
            'similar_indicators': self._find_similar_indicators(),
            'evolution_patterns': self._identify_evolution_patterns(),
            'false_positive_risk': self._assess_fp_risk()
        }
        
        self.results['comparative_analysis'].update(comparative)
        
        # Print summary
        GREEN = '\033[92m'
        YELLOW = '\033[93m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        
        if comparative['known_families']:
            self._print(f"{YELLOW}{BOLD}🔍 Potential known families:{RESET} {', '.join(comparative['known_families'])}")
        self._print(f"{GREEN}{BOLD}📊 False positive risk:{RESET} {comparative['false_positive_risk']}")

    def _compare_with_families(self):
        """Compare with known malware families"""
        families = []
        
        # Common malware family indicators
        family_patterns = {
            'Emotet': ['Emotet', 'powershell', 'macro'],
            'Trickbot': ['Trickbot', 'injection', 'banking'],
            'Ryuk': ['Ryuk', 'ransomware', 'encryption'],
            'CobaltStrike': ['beacon', 'injection', 'C2'],
            'Mimikatz': ['mimikatz', 'credential', 'lsass']
        }
        
        # Check detections against family patterns
        all_strings = []
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_strings' and 'details' in detection:
                for category, strings in detection['details'].items():
                    all_strings.extend(strings)
            elif detection['type'] == 'antivirus' and 'signature' in detection:
                all_strings.append(detection['signature'].lower())
        
        all_text = ' '.join(all_strings).lower()
        
        for family, indicators in family_patterns.items():
            if any(indicator.lower() in all_text for indicator in indicators):
                families.append(family)
        
        return families

    def _find_similar_indicators(self):
        """Find similar indicators across different detection sources"""
        similar = []
        
        # Group detections by type
        detections_by_type = defaultdict(list)
        for detection in self.results['detections']:
            detections_by_type[detection['type']].append(detection)
        
        # Look for overlapping indicators
        if len(detections_by_type) >= 3:
            similar.append('Multiple detection sources - increased confidence')
        
        # Check if multiple AV engines detected
        av_detections = [detection for detection in self.results['detections'] if detection['type'] == 'antivirus']
        if len(av_detections) >= 2:
            similar.append(f"Detected by {len(av_detections)} antivirus engines")
        
        return similar

    def _identify_evolution_patterns(self):
        """Identify potential malware evolution patterns"""
        patterns = []
        
        # Check for obfuscation techniques
        if any(detection['type'] == 'packing' for detection in self.results['detections']):
            patterns.append('Uses packing - common evasion technique')
        
        if any(detection['type'] == 'obfuscated_strings' for detection in self.results['detections']):
            patterns.append('Uses string obfuscation')
        
        # Check for anti-analysis techniques
        evasion_imports = [detection for detection in self.results['detections'] 
                          if detection['type'] == 'suspicious_import' and detection.get('category') == 'evasion']
        if evasion_imports:
            patterns.append('Includes anti-debugging techniques')
        
        return patterns

    def _assess_fp_risk(self):
        """Assess false positive risk"""
        fp_risk_factors = 0
        
        # Check for legitimate software indicators
        legit_indicators = ['microsoft', 'windows', 'system32', 'driver', 'service']
        all_text = str(self.results['detections']).lower()
        
        if any(indicator in all_text for indicator in legit_indicators):
            fp_risk_factors += 1
        
        # Check if only one detection source
        if len([detection for detection in self.results['detections'] if detection.get('score', 0) > 0]) == 1:
            fp_risk_factors += 2
        
        # Check for generic detections
        generic_terms = ['generic', 'heuristic', 'suspicious']
        if any(term in all_text for term in generic_terms):
            fp_risk_factors += 1
        
        risk_levels = {
            0: 'Very Low',
            1: 'Low',
            2: 'Medium',
            3: 'High'
        }
        
        return risk_levels.get(fp_risk_factors, 'Unknown')

    def analyze_api_intent(self):
        """Break down API calls by intent and capability"""
        self._print("API INTENT BREAKDOWN", section_header=True)
        
        api_breakdown = {
            'process_manipulation': [],
            'persistence': [],
            'evasion': [],
            'network': [],
            'crypto': [],
            'data_theft': [],
            'execution': [],
            'privilege_escalation': []
        }
        
        # Extended API categorization
        api_categories = {
            'process_manipulation': ['CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory', 
                                    'ReadProcessMemory', 'OpenProcess', 'VirtualProtectEx',
                                    'NtCreateThreadEx', 'RtlCreateUserThread'],
            'persistence': ['RegSetValue', 'RegCreateKey', 'RegOpenKey', 'RegSetValueEx', 
                        'RegCreateKeyEx', 'CreateService', 'StartService', 'SchTasks'],
            'evasion': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'NtQueryInformationProcess',
                    'OutputDebugString', 'GetTickCount', 'rdtsc', 'Sleep'],
            'network': ['WSAStartup', 'socket', 'connect', 'send', 'recv', 'URLDownloadToFile',
                    'InternetOpen', 'InternetConnect', 'HttpOpenRequest', 'WinHttpOpen'],
            'crypto': ['CryptEncrypt', 'CryptDecrypt', 'CryptHashData', 'CryptAcquireContext',
                    'BCryptEncrypt', 'BCryptDecrypt'],
            'data_theft': ['GetAsyncKeyState', 'GetKeyState', 'SetWindowsHookEx', 'GetClipboardData',
                        'OpenClipboard', 'FindFirstFile', 'FindNextFile'],
            'execution': ['WinExec', 'ShellExecute', 'CreateProcess', 'system', 'execve',
                        'NtCreateProcess', 'NtCreateUserProcess'],
            'privilege_escalation': ['AdjustTokenPrivileges', 'OpenProcessToken', 'LookupPrivilegeValue',
                                    'SetTokenInformation', 'NtSetInformationProcess']
        }
        
        # Categorize suspicious imports
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_import' and 'function' in detection:
                func = detection['function']
                category = detection.get('category', 'unknown')
                
                # Find the correct category based on function name
                for cat, functions in api_categories.items():
                    if func in functions:
                        api_breakdown[cat].append(f"{detection.get('dll', '')}.{func}")
                        break
                else:
                    # If not found in extended list, use original category
                    if category in api_breakdown:
                        api_breakdown[category].append(f"{detection.get('dll', '')}.{func}")
        
        self.results['api_intent_breakdown'] = api_breakdown
        
        # Print summary
        BLUE = '\033[94m'
        CYAN = '\033[96m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        
        found_any = False
        for category, apis in api_breakdown.items():
            if apis:
                found_any = True
                self._print(f"{BLUE}{BOLD}{category.replace('_', ' ').title()}:{RESET} {len(apis)} APIs")
                if self.verbose:
                    for api in apis[:5]:
                        self._print(f"  {CYAN}•{RESET} {api}")
                    if len(apis) > 5:
                        self._print(f"  {CYAN}•{RESET} ... and {len(apis) - 5} more")
        
        if not found_any:
            self._print(f"{BLUE}No API intents detected{RESET}")

    def perform_threat_modeling(self):
        """Perform threat modeling based on MITRE ATT&CK framework"""
        self._print("THREAT MODELING", section_header=True)
        
        threat_model = {
            'tactics': self._map_to_mitre_tactics(),
            'techniques': self._map_to_mitre_techniques(),
            'impact_assessment': self._assess_impact(),
            'propagation_methods': self._identify_propagation_methods()
        }
        
        self.results['threat_model'] = threat_model
        
        # Print summary
        RED = '\033[91m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        
        self._print(f"{RED}{BOLD}🎯 MITRE ATT&CK Tactics:{RESET}")
        for tactic in threat_model['tactics']:
            self._print(f"  • {tactic}")
        
        self._print(f"{RED}{BOLD}💥 Impact Assessment:{RESET} {threat_model['impact_assessment']}")

    def _map_to_mitre_tactics(self):
        """Map detected capabilities to MITRE ATT&CK tactics"""
        tactics = set()
        
        # Map imports to tactics
        tactic_mapping = {
            'process_injection': 'Defense Evasion, Privilege Escalation',
            'persistence': 'Persistence',
            'evasion': 'Defense Evasion',
            'network': 'Command and Control',
            'crypto': 'Defense Evasion',
            'keylogging': 'Credential Access',
            'execution': 'Execution'
        }
        
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_import' and 'category' in detection:
                category = detection['category']
                if category in tactic_mapping:
                    for tactic in tactic_mapping[category].split(', '):
                        tactics.add(tactic)
        
        # Add tactics based on YARA matches
        yara_matches = self.results['context'].get('yara_matches', [])
        for match in yara_matches:
            if 'tags' in match:
                for tag in match.get('tags', []):
                    if tag in ['ransomware', 'banker', 'downloader']:
                        tactics.add('Impact' if tag == 'ransomware' else 'Execution')
        
        return list(tactics)

    def _map_to_mitre_techniques(self):
        """Map to specific MITRE techniques"""
        techniques = []
        
        # Common technique mappings
        technique_mapping = {
            'CreateRemoteThread': 'T1055 - Process Injection',
            'VirtualAllocEx': 'T1055 - Process Injection',
            'RegSetValue': 'T1112 - Modify Registry',
            'IsDebuggerPresent': 'T1622 - Debugger Evasion',
            'URLDownloadToFile': 'T1105 - Ingress Tool Transfer'
        }
        
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_import' and 'function' in detection:
                func = detection['function']
                if func in technique_mapping:
                    techniques.append(technique_mapping[func])
        
        return techniques

    def _assess_impact(self):
        """Assess potential impact if malware executes"""
        impact_score = 0
        impact_factors = []
        
        # Check for destructive capabilities
        if any(detection['type'] == 'packing' for detection in self.results['detections']):
            impact_score += 1
            impact_factors.append('Code obfuscation')
        
        # Check for persistence
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'persistence' 
               for detection in self.results['detections']):
            impact_score += 2
            impact_factors.append('Persistence mechanisms')
        
        # Check for data theft
        if any(detection['type'] == 'suspicious_import' and detection.get('category') in ['keylogging', 'crypto'] 
               for detection in self.results['detections']):
            impact_score += 2
            impact_factors.append('Data theft capabilities')
        
        # Check for network propagation
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'network' 
               for detection in self.results['detections']):
            impact_score += 2
            impact_factors.append('Network propagation')
        
        # Determine impact level
        if impact_score >= 5:
            impact = 'CRITICAL - Severe damage expected'
        elif impact_score >= 3:
            impact = 'HIGH - Significant damage expected'
        elif impact_score >= 1:
            impact = 'MODERATE - Limited damage expected'
        else:
            impact = 'LOW - Minimal impact expected'
        
        if impact_factors:
            impact += f" (Factors: {', '.join(impact_factors)})"
        
        return impact

    def _identify_propagation_methods(self):
        """Identify how the malware might propagate"""
        propagation = []
        
        # Check for worm-like behavior
        worm_indicators = ['email', 'mail', 'smtp', 'network share', 'removable']
        all_text = str(self.results['detections']).lower()
        
        for indicator in worm_indicators:
            if indicator in all_text:
                propagation.append(f"Potential {indicator} propagation")
        
        # Check for exploit capabilities
        exploit_imports = ['CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory']
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_import' and detection.get('function') in exploit_imports:
                propagation.append('Process injection/exploitation')
                break
        
        return propagation if propagation else ['Unknown propagation method']

    def generate_detection_recommendations(self):
        """Generate specific detection recommendations"""
        self._print("DETECTION RECOMMENDATIONS", section_header=True)
        
        # Define colors locally for this method
        RED = '\033[91m'
        YELLOW = '\033[93m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        
        recommendations = []
        
        # YARA rules
        if any(detection['type'] == 'packing' for detection in self.results['detections']):
            recommendations.append({
                'type': 'yara',
                'rule': 'Create YARA rule for packed sections with high entropy',
                'priority': 'High'
            })
        
        # Behavioral detection
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'process_injection' 
            for detection in self.results['detections']):
            recommendations.append({
                'type': 'behavioral',
                'rule': 'Monitor for CreateRemoteThread and WriteProcessMemory calls',
                'priority': 'High'
            })
        
        # Network detection
        network_indicators = []
        for detection in self.results['detections']:
            if detection['type'] == 'suspicious_strings' and 'details' in detection:
                if 'urls' in detection['details']:
                    network_indicators.extend(detection['details']['urls'])
                if 'ips' in detection['details']:
                    network_indicators.extend(detection['details']['ips'])
        
        if network_indicators:
            recommendations.append({
                'type': 'network',
                'rule': f"Block/alert on connections to: {', '.join(network_indicators[:3])}",
                'priority': 'Medium'
            })
        
        # Endpoint detection
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'persistence' 
            for detection in self.results['detections']):
            recommendations.append({
                'type': 'endpoint',
                'rule': 'Monitor registry Run keys and scheduled tasks',
                'priority': 'Medium'
            })
        
        # Keylogging detection
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'keylogging' 
            for detection in self.results['detections']):
            recommendations.append({
                'type': 'endpoint',
                'rule': 'Monitor for keyboard hooks and GetAsyncKeyState calls',
                'priority': 'High'
            })
        
        # Process injection detection
        if any(detection['type'] == 'suspicious_import' and detection.get('category') == 'process_injection' 
            for detection in self.results['detections']):
            recommendations.append({
                'type': 'endpoint',
                'rule': 'Enable process creation auditing and monitor cross-process memory allocation',
                'priority': 'High'
            })
        
        self.results['detection_recommendations'] = recommendations
        
        # Print recommendations
        for rec in recommendations:
            priority_color = RED if rec['priority'] == 'High' else YELLOW
            self._print(f"{priority_color}{BOLD}[{rec['priority']}]{RESET} {rec['type'].upper()}: {rec['rule']}")

    def calculate_confidence_score(self):
        """Calculate confidence score based on multiple factors"""
        self._print("CONFIDENCE SCORING", section_header=True)
        
        confidence_factors = {
            'multiple_sources': 0.0,
            'severity_consistency': 0.0,
            'false_positive_indicators': 0.0,
            'tool_coverage': 0.0
        }
        
        # Multiple detection sources
        source_types = set(detection['type'] for detection in self.results['detections'])
        confidence_factors['multiple_sources'] = min(len(source_types) * 0.2, 0.8)
        
        # Severity consistency (using normalized scores)
        high_sev = sum(1 for detection in self.results['detections'] if detection.get('score', 0) >= 2.5)
        med_sev = sum(1 for detection in self.results['detections'] if 1.5 <= detection.get('score', 0) < 2.5)
        
        if high_sev > 0:
            confidence_factors['severity_consistency'] = 0.8
        elif med_sev > 2:
            confidence_factors['severity_consistency'] = 0.6
        elif med_sev > 0:
            confidence_factors['severity_consistency'] = 0.4
        
        # False positive indicators (from comparative analysis)
        fp_risk = self.results['comparative_analysis'].get('false_positive_risk', 'Unknown')
        if fp_risk == 'Very Low':
            confidence_factors['false_positive_indicators'] = 0.9
        elif fp_risk == 'Low':
            confidence_factors['false_positive_indicators'] = 0.7
        elif fp_risk == 'Medium':
            confidence_factors['false_positive_indicators'] = 0.4
        else:
            confidence_factors['false_positive_indicators'] = 0.2        
        # Tool coverage
        tools_used = []
        if CONFIG['CLAMAV_SCAN']:
            tools_used.append('clamav')
        if CONFIG['MALDET_SCAN']:
            tools_used.append('maldet')
        if CONFIG['SEMANTICS_AV_SCAN']:
            tools_used.append('semantics-av')
        if CONFIG['CAPA_SCAN']:
            tools_used.append('capa')
        if CONFIG['FLOSS_SCAN']:
            tools_used.append('floss')
        if CONFIG['VT_SCAN']:
            tools_used.append('virustotal')
        if CONFIG['PEPPER_SCAN']:
            tools_used.append('pepper')
        if CONFIG['SSDEEP_SCAN'] and SSDEEP_AVAILABLE:
            tools_used.append('ssdeep')
        
        tool_count = len(tools_used)
        confidence_factors['tool_coverage'] = min(tool_count * 0.15, 0.9)
        
        # Calculate overall confidence
        total_confidence = sum(confidence_factors.values()) / len(confidence_factors)
        self.results['confidence_score'] = round(total_confidence * 100, 2)
        
        # Determine confidence level
        if self.results['confidence_score'] >= 80:
            level = 'HIGH'
            level_color = '\033[92m'  # Green
        elif self.results['confidence_score'] >= 60:
            level = 'MEDIUM'
            level_color = '\033[93m'  # Yellow
        elif self.results['confidence_score'] >= 40:
            level = 'LOW'
            level_color = '\033[91m'  # Red
        else:
            level = 'VERY LOW'
            level_color = '\033[91m'  # Red
        
        BOLD = '\033[1m'
        RESET = '\033[0m'
        
        self._print(f"{level_color}{BOLD}Confidence Score: {self.results['confidence_score']}% - {level}{RESET}")
        self._print(f"  • Multiple sources: {confidence_factors['multiple_sources']*100:.0f}%")
        self._print(f"  • Severity consistency: {confidence_factors['severity_consistency']*100:.0f}%")
        self._print(f"  • FP risk assessment: {confidence_factors['false_positive_indicators']*100:.0f}%")
        self._print(f"  • Tool coverage: {confidence_factors['tool_coverage']*100:.0f}%")

    def identify_limitations(self):
        """Identify limitations of the current analysis"""
        self._print("LIMITATIONS", section_header=True)
        
        limitations = []
        
        # Static analysis limitations
        limitations.append("Static analysis only - no dynamic/behavioral analysis in sandbox")
        
        # Tool availability
        if not self._check_tool('clamscan'):
            limitations.append("ClamAV not available")
        if not os.path.exists('/usr/local/sbin/maldet'):
            limitations.append("Linux Malware Detect not installed")
        if not self._check_tool('capa'):
            limitations.append("CAPA not available")
        if not (self._check_tool('floss') or os.path.exists('./floss')):
            limitations.append("FLOSS not available")
        if not self._check_tool('semantics-av'):
            limitations.append("semantics-av not available - AI-powered detection not used")
        if not SSDEEP_AVAILABLE and CONFIG['SSDEEP_SCAN']:
            limitations.append("ssdeep not available - install python-ssdeep for fuzzy hashing")
        
        # Network limitations
        if not CONFIG['VT_API_KEY'] or CONFIG['VT_API_KEY'] == 'YOUR_VIRUSTOTAL_API_KEY':
            limitations.append("VirusTotal API key not configured")
        
        # YARA rules
        if not os.path.exists(CONFIG['YARA_RULES_FILE']):
            limitations.append("YARA rules file not found")
        
        # File size limitations
        if self.file_size > 100 * 1024 * 1024:  # 100MB
            limitations.append("Large file size may affect analysis performance")
        
        # Packed/obfuscated code
        if any(detection['type'] == 'packing' for detection in self.results['detections']):
            limitations.append("File appears packed - static analysis may miss hidden behaviors")
        
        self.results['limitations'] = limitations
        
        # Print limitations
        CYAN = '\033[96m'
        RESET = '\033[0m'
        
        for limitation in limitations:
            self._print(f"{CYAN}⚠️ {limitation}{RESET}")

    def determine_verdict(self):
        """Calculate malicious score and determine final verdict"""
        # Sum up all detection scores (raw unbounded score)
        raw_score = 0
        for detection in self.results['detections']:
            raw_score += detection.get('score', 0)
        
        # Store raw score
        self.results['raw_score'] = round(raw_score, 2)
        
        # Normalize score to 0-MAX_SCORE scale
        normalized_score = self._normalize_score(raw_score)
        self.results['normalized_score'] = normalized_score
        
        # Calculate percentage of max score
        score_percentage = (normalized_score / CONFIG['MAX_SCORE']) * 100
        self.results['score_percentage'] = round(score_percentage, 1)
        
        # Adjust based on confidence
        confidence = self.results.get('confidence_score', 50) / 100
        adjusted_score = normalized_score * confidence
        
        self.results['score'] = round(adjusted_score, 2)
        
        # Determine verdict based on normalized score
        MAX_SCORE = CONFIG['MAX_SCORE']
        MALICIOUS_THRESHOLD = CONFIG['MALICIOUS_THRESHOLD']
        SUSPICIOUS_THRESHOLD = CONFIG['SUSPICIOUS_THRESHOLD']
        
        if normalized_score >= MALICIOUS_THRESHOLD:
            self.results['verdict'] = 'MALICIOUS'
        elif normalized_score >= SUSPICIOUS_THRESHOLD:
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
        print(f"{BOLD}{CYAN}🔍 ENHANCED MALWARE ANALYSIS FINAL RESULTS{RESET}")
        print("=" * 80)
        print(f"{BOLD}File:{RESET} {os.path.basename(self.file_path)}")
        print(f"{BOLD}Analysis Time:{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{BOLD}Confidence:{RESET} {self.results.get('confidence_score', 0)}%")

        # Verdict with color and icon
        print(f"\n{BOLD}Verdict:{RESET} {info['color']}{info['icon']} {verdict}{RESET}")
        print(f"{BOLD}Description:{RESET} {info['description']}")

        # Score with visual bar (using normalized score)
        normalized_score = self.results['normalized_score']
        raw_score = self.results['raw_score']
        max_score = CONFIG['MAX_SCORE']
        score_percentage = self.results['score_percentage']

        print(f"\n{BOLD}Malicious Score:{RESET} {normalized_score}/{max_score} (Raw: {raw_score}) ({score_percentage:.1f}%)")

        # Visual score bar
        bar_length = 40
        filled_length = int(bar_length * normalized_score / max_score)
        
        # Choose color based on score
        if normalized_score >= CONFIG['MALICIOUS_THRESHOLD']:
            bar_color = RED
        elif normalized_score >= CONFIG['SUSPICIOUS_THRESHOLD']:
            bar_color = YELLOW
        else:
            bar_color = GREEN
            
        bar = "█" * filled_length + "░" * (bar_length - filled_length)
        print(f"{bar_color}[{bar}]{RESET}")

        # Show ssdeep hash if available
        if 'ssdeep' in self.results['hashes']:
            print(f"\n{BOLD}🔍 SSDEEP Fuzzy Hash:{RESET}")
            print(f"  {self.results['hashes']['ssdeep']}")

        # Context summary
        print(f"\n{BOLD}{CYAN}📊 Context Summary:{RESET}")
        print(f"  • File Origin: {self.results['context'].get('file_origin', 'Unknown')}")
        print(f"  • Execution Environment: {self.results['context'].get('execution_environment', 'Unknown')}")
        print(f"  • Threat Landscape: {self.results['context'].get('threat_landscape', 'Unknown')}")
        print(f"  • Target Profile: {self.results['context'].get('target_profile', 'Unknown')}")

        # MITRE ATT&CK Tactics
        tactics = self.results['threat_model'].get('tactics', [])
        if tactics:
            print(f"\n{BOLD}{RED}🎯 MITRE ATT&CK Tactics:{RESET}")
            for tactic in tactics:
                print(f"  • {tactic}")

        if self.results['detections']:
            print(f"\n{BOLD}🚨 Detection Details ({len(self.results['detections'])} found):{RESET}")
            print("-" * 60)

            # Group detections by type for cleaner display
            detections_by_type = defaultdict(list)
            for detection in self.results['detections']:
                detections_by_type[detection['type']].append(detection)

            for det_type, detections in detections_by_type.items():
                # Determine severity icon and color based on average score
                avg_score = sum(d.get('score', 0) for d in detections) / len(detections)
                severity_icon = "🔴" if avg_score >= 2.5 else "🟡" if avg_score >= 1.5 else "🔵"
                det_color = RED if avg_score >= 2.5 else YELLOW if avg_score >= 1.5 else BLUE
                
                total_score = sum(d.get('score', 0) for d in detections)
                print(f"\n{severity_icon} {det_color}{BOLD}{det_type.upper()}{RESET} (+{total_score:.1f} points, {len(detections)} instances)")

                for detection in detections[:3]:  # Show first 3 of each type
                    if det_type == 'antivirus':
                        source = detection.get('source', 'unknown')
                        if source == 'semantics-av':
                            confidence = detection.get('confidence', 'Unknown')
                            print(f"    └─ {source}: {detection.get('signature', detection.get('detections', 'Unknown'))} (confidence: {confidence}%)")
                        else:
                            print(f"    └─ {source}: {detection.get('signature', detection.get('detections', 'Unknown'))}")
                    elif det_type == 'yara':
                        print(f"    └─ Rule: {detection['rule']}")
                        if detection.get('description'):
                            print(f"       └─ {detection['description'][:50]}...")
                    elif det_type == 'suspicious_import':
                        print(f"    └─ {detection.get('dll', '')}.{detection.get('function', '')} ({detection.get('category', 'unknown')}) [score: {detection.get('score', 0)}]")
                    elif det_type == 'packing':
                        print(f"    └─ Section: {detection.get('section', 'unknown')} (Entropy: {detection.get('entropy', 0):.2f}) [score: {detection.get('score', 0)}]")
                    else:
                        details = detection.get('details', 'No details')
                        if isinstance(details, dict):
                            details = str(details)[:50] + "..."
                        print(f"    └─ {details} [score: {detection.get('score', 0)}]")

                if len(detections) > 3:
                    print(f"    └─ ... and {len(detections) - 3} more")

        # Detection Recommendations
        if self.results['detection_recommendations']:
            print(f"\n{BOLD}{YELLOW}💡 Detection Recommendations:{RESET}")
            for rec in self.results['detection_recommendations']:
                priority_color = RED if rec['priority'] == 'High' else YELLOW
                print(f"  {priority_color}[{rec['priority']}]{RESET} {rec['type'].upper()}: {rec['rule']}")

        # Limitations
        if self.results['limitations']:
            print(f"\n{BOLD}{CYAN}⚠️ Analysis Limitations:{RESET}")
            for limitation in self.results['limitations'][:5]:  # Show first 5
                print(f"  • {limitation}")
            if len(self.results['limitations']) > 5:
                print(f"  • ... and {len(self.results['limitations']) - 5} more")

        print("\n" + "=" * 80)

def main():
    parser = argparse.ArgumentParser(
        description='Enhanced Malware Analysis Tool - Comprehensive malware analysis with context and recommendations')
    parser.add_argument('file', help='File to analyze')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose mode - show all output')
    parser.add_argument('-s', '--silent', action='store_true', help='Silent mode - only show final results')
    parser.add_argument('-o', '--output', help='Output results to JSON file')
    
    args = parser.parse_args()
    
    if args.verbose and args.silent:
        RED = '\033[91m'
        BOLD = '\033[1m'
        RESET = '\033[0m'
        print(f"{RED}{BOLD}❌ Error:{RESET} {RED}Cannot use both verbose and silent modes together{RESET}")
        sys.exit(1)

    if os.path.isfile(args.file):
        analyzer = EnhancedMalwareAnalyzer(args.file, verbose=args.verbose, silent=args.silent)
        results = analyzer.run_analysis()

        # Save to JSON if output specified
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            if not args.silent:
                print(f"\n📁 Results saved to: {args.output}")

        # Return appropriate exit code based on verdict
        if results['verdict'] in ['MALICIOUS']:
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