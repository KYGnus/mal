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
import logging
from datetime import datetime
from collections import defaultdict
from prettytable import PrettyTable
import re
import threading


"""
Enhanced EXE Analyzer with:
1. PrettyTable for clean result presentation
2. Detailed malicious action explanations
3. Improved logging system
4. Fixed all known errors and issues
"""

# Configuration
CONFIG = {
    'VT_API_KEY': '0bc448f09b38bff5292bd76eb276899c4b0e632fc5aec9c23f9f183c61fca20',
    'REPORT_DIR': 'malware_reports',
    'YARA_RULES_FILE': './malware_rules.yar',
    'THRESHOLD_SCORE': 5,
    'MAX_FILE_SIZE': 100 * 1024 * 1024,
    'CLAMAV_SCAN': True,
    'CAPA_SCAN': True,
    'FLOSS_SCAN': True,
    'VT_SCAN': True,
    'PEPPER_SCAN': True,  
    'COLOR_OUTPUT': True,
    'FLOSS_TIMEOUT': 300,  # 5 minutes timeout
    'FLOSS_MAX_SIZE': 500 * 1024 * 1024,  # 50MB max file size for FLOSS
    'LOG_FILE': 'malware_analysis.log'
}

# Detection weights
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

# Setup logging
def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(CONFIG['LOG_FILE']),
            logging.StreamHandler()
        ]
    )

class MalwareAnalyzer:
    def __init__(self, file_path):
        self.file_path = file_path
        self.file_size = os.path.getsize(file_path)
        self.logger = logging.getLogger(__name__)
        self.results = {
            'file_info': {},
            'hashes': {},
            'strings': [],
            'yara_matches': [],
            'clamav': {},
            'pe_analysis': {
                'sections': [],
                'imports': {},
                'findings': []
            },
            'capa_results': {},
            'floss_results': {},
            'virustotal': {},
            'behavioral': {},
            'pepper': {},
            'verdict': 'UNKNOWN',
            'score': 0,
            'score_breakdown': {},
            'detection_details': [],
            'timestamp': datetime.now().isoformat(),
            'analysis_time': None
        }
        
        os.makedirs(CONFIG['REPORT_DIR'], exist_ok=True)
        self.check_tools_availability()
        self.logger.info(f"Initialized analyzer for {file_path}")

    def check_tools_availability(self):
        """Check which analysis tools are available"""
        self.tools = {
            'clamav': CONFIG['CLAMAV_SCAN'] and self._check_tool('clamscan'),
            'capa': CONFIG['CAPA_SCAN'] and self._check_tool('capa'),
            'floss': CONFIG['FLOSS_SCAN'] and (self._check_tool('floss') or os.path.exists('./floss')),
            'exiftool': self._check_tool('exiftool'),
            'pepper': CONFIG['PEPPER_SCAN'] and os.path.exists('pepper.py'),
            'pefile': True,
            'yara': True,
            'virustotal': CONFIG['VT_SCAN'] and bool(CONFIG['VT_API_KEY'])
        }
        self.logger.debug(f"Available tools: {self.tools}")

    def _check_tool(self, tool_name):
        """Check if a command-line tool is available and working"""
        try:
            result = subprocess.run([tool_name, '--version'], 
                                 stdout=subprocess.PIPE, 
                                 stderr=subprocess.PIPE,
                                 text=True,
                                 timeout=10)
            
            if result.returncode == 0:
                self.logger.debug(f"Tool available: {tool_name}")
                return True
            else:
                self.logger.warning(f"Tool {tool_name} returned non-zero exit code: {result.stderr}")
                return False
                
        except FileNotFoundError:
            self.logger.warning(f"Tool not found: {tool_name}")
            return False
        except subprocess.TimeoutExpired:
            self.logger.warning(f"Tool check timeout: {tool_name}")
            return False
        except Exception as e:
            self.logger.warning(f"Tool check error for {tool_name}: {str(e)}")
            return False

    def run_analysis(self):
        """Run all analysis steps and determine verdict"""
        start_time = datetime.now()
        
        try:
            if self.file_size > CONFIG['MAX_FILE_SIZE']:
                raise ValueError(f"File too large (> {CONFIG['MAX_FILE_SIZE']/1024/1024}MB)")
            
            self.logger.info(f"Starting analysis of {os.path.basename(self.file_path)}")
            
            # Run analysis steps
            self.get_file_info()
            self.calculate_hashes()
            self.extract_strings()
            
            if self.tools['clamav']:
                self.run_clamav()
            
            self.yara_scan()
            self.analyze_pe()
            if CONFIG['PEPPER_SCAN']:
                self.run_pepper_analysis()
            
            if self.tools['capa']:
                self.run_capa()
            
            if self.tools['floss']:
                self.run_floss()
            
            if self.tools['virustotal']:
                self.virustotal_check()
            
            self.basic_behavioral_analysis()
            self.determine_verdict()
            
            report_path = self.generate_report()
            self.results['analysis_time'] = str(datetime.now() - start_time)
            
            self.print_summary()
            self.logger.info(f"Analysis completed. Verdict: {self.results['verdict']}")
            
            return {
                'verdict': self.results['verdict'],
                'score': self.results['score'],
                'report_path': report_path
            }
            
        except Exception as e:
            self.results['error'] = str(e)
            self.logger.error(f"Analysis failed: {str(e)}", exc_info=True)
            return {
                'verdict': 'ERROR',
                'error': str(e)
            }

    def get_file_info(self):
        """Collect basic file information"""
        try:
            file_type = subprocess.getoutput(f"file {self.file_path}")
            
            exif_info = []
            if self.tools['exiftool']:
                try:
                    exif_output = subprocess.getoutput(f"exiftool {self.file_path}")
                    exif_info = exif_output.split('\n')
                except Exception as e:
                    self.logger.warning(f"Exiftool error: {str(e)}")

            self.results['file_info'] = {
                'filename': os.path.basename(self.file_path),
                'file_path': os.path.abspath(self.file_path),
                'file_size': self.file_size,
                'file_type': file_type,
                'exif_info': exif_info,
                'magic_bytes': self._get_magic_bytes()
            }
            self.logger.debug("File info collected successfully")
        except Exception as e:
            self.results['file_info']['error'] = str(e)
            self.logger.error(f"Error getting file info: {str(e)}")

    def _get_magic_bytes(self):
        """Get first 16 bytes as hex"""
        try:
            with open(self.file_path, 'rb') as f:
                return f.read(16).hex()
        except Exception as e:
            self.logger.warning(f"Error reading magic bytes: {str(e)}")
            return "Error reading magic bytes"

    def calculate_hashes(self):
        """Calculate various file hashes"""
        try:
            with open(self.file_path, 'rb') as f:
                data = f.read()
                
            self.results['hashes'] = {
                'md5': hashlib.md5(data).hexdigest(),
                'sha1': hashlib.sha1(data).hexdigest(),
                'sha256': hashlib.sha256(data).hexdigest(),
                'ssdeep': self._calculate_ssdeep(data)
            }
            self.logger.debug("Hashes calculated successfully")
        except Exception as e:
            self.results['hashes']['error'] = str(e)
            self.logger.error(f"Error calculating hashes: {str(e)}")

    def _calculate_ssdeep(self, data):
        """Calculate ssdeep hash if available"""
        try:
            import ssdeep
            return ssdeep.hash(data)
        except ImportError:
            self.logger.warning("ssdeep not available")
            return "ssdeep not available"

    def extract_strings(self):
        """Extract strings from the binary"""
        try:
            strings_output = subprocess.getoutput(f"strings {self.file_path}")
            self.results['strings'] = strings_output.split('\n')
            
            interesting_strings = self._analyze_strings(self.results['strings'])
            if interesting_strings:
                self.results['strings_analysis'] = interesting_strings
                self.logger.info(f"Found {sum(len(v) for v in interesting_strings.values())} suspicious strings")
        except Exception as e:
            self.results['strings'] = [f"Error extracting strings: {str(e)}"]
            self.logger.error(f"Error extracting strings: {str(e)}")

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
                        # If regex fails, do simple string matching
                        if pattern in string:
                            results[category].append(string)
                            break
        
        return dict(results)

    def run_clamav(self):
        """Run ClamAV scan on the file"""
        try:
            clamscan_cmd = ['clamscan', '--no-summary', self.file_path]
            self.logger.info(f"Running ClamAV command: {' '.join(clamscan_cmd)}")
            
            result = subprocess.run(clamscan_cmd, 
                                stdout=subprocess.PIPE, 
                                stderr=subprocess.PIPE,
                                text=True,
                                timeout=60)
            
            clamscan_output = result.stdout
            if result.stderr:
                clamscan_output += "\n" + result.stderr
                
            self.results['clamav'] = {
                'output': clamscan_output.split('\n'),
                'infected': "FOUND" in clamscan_output,
                'signature': clamscan_output.split(': ')[-1].strip() if "FOUND" in clamscan_output else None
            }
            if self.results['clamav']['infected']:
                self.logger.warning(f"ClamAV detection: {self.results['clamav']['signature']}")
        except Exception as e:
            self.results['clamav'] = {'error': str(e)}
            self.logger.error(f"ClamAV error: {str(e)}")

    def yara_scan(self):
        """Scan the file with YARA rules"""
        try:
            if not os.path.exists(CONFIG['YARA_RULES_FILE']):
                self.results['yara_matches'] = "YARA rules file not found"
                self.logger.warning("YARA rules file not found")
                return
                
            rules = yara.compile(CONFIG['YARA_RULES_FILE'])
            matches = rules.match(self.file_path)
            
            yara_results = []
            for match in matches:
                try:
                    yara_results.append({
                        'rule': match.rule,
                        'description': match.meta.get('description', ''),
                        'tags': list(match.tags),
                        'strings': [{'offset': s[0], 'identifier': s[1], 'data': s[2].decode('utf-8', errors='ignore') if isinstance(s[2], bytes) else str(s[2])} for s in match.strings]
                    })
                except Exception as e:
                    # If detailed parsing fails, just record the rule name
                    yara_results.append(f"Rule: {match.rule} (parse error: {str(e)})")
                    self.logger.warning(f"Error parsing YARA match {match.rule}: {str(e)}")
            
            self.results['yara_matches'] = yara_results
            
            if matches:
                self.logger.info(f"Found {len(matches)} YARA rule matches")
        except yara.Error as e:
            self.results['yara_matches'] = f"YARA compilation error: {str(e)}"
            self.logger.error(f"YARA compilation error: {str(e)}")
        except Exception as e:
            self.results['yara_matches'] = f"YARA error: {str(e)}"
            self.logger.error(f"YARA error: {str(e)}")

    def analyze_pe(self):
        """Analyze PE file structure with detailed findings"""
        try:
            pe = pefile.PE(self.file_path)
            
            pe_info = {
                'entry_point': pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                'image_base': hex(pe.OPTIONAL_HEADER.ImageBase),
                'subsystem': pe.OPTIONAL_HEADER.Subsystem,
                'dll_characteristics': self._parse_dll_characteristics(pe),
                'sections': [],
                'imports': {},
                'exports': [],
                'resources': []
            }
            
            # Analyze sections
            for section in pe.sections:
                section_data = {
                    'name': section.Name.decode('utf-8', errors='ignore').strip('\x00'),
                    'virtual_address': hex(section.VirtualAddress),
                    'virtual_size': hex(section.Misc_VirtualSize),
                    'raw_size': hex(section.SizeOfRawData),
                    'entropy': section.get_entropy(),
                    'characteristics': self._parse_section_characteristics(section.Characteristics)
                }
                pe_info['sections'].append(section_data)
                
                # Check for packed sections
                if section_data['entropy'] > 7.0 and 'executable' in section_data['characteristics']:
                    finding = {
                        'type': 'high_entropy',
                        'severity': 'high',
                        'section': section_data['name'],
                        'entropy': section_data['entropy'],
                        'description': f"High entropy ({section_data['entropy']:.2f}) in executable section {section_data['name']} - possible packing"
                    }
                    self.results['pe_analysis']['findings'].append(finding)
                    self.logger.warning(finding['description'])
            
            # Analyze imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                suspicious_imports = {
                    'process_injection': ['LoadLibrary', 'GetProcAddress', 'VirtualAlloc', 
                                        'CreateRemoteThread', 'WriteProcessMemory'],
                    'persistence': ['RegSetValue', 'RegCreateKey'],
                    'execution': ['WinExec', 'ShellExecute', 'CreateProcess'],
                    'evasion': ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent']
                }
                
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode('utf-8', errors='ignore')
                    pe_info['imports'][dll] = []
                    for imp in entry.imports:
                        if imp.name:
                            func = imp.name.decode('utf-8', errors='ignore')
                            pe_info['imports'][dll].append(func)
                            
                            # Check for suspicious imports
                            for category, funcs in suspicious_imports.items():
                                if func in funcs:
                                    finding = {
                                        'type': 'suspicious_import',
                                        'severity': 'high' if category == 'process_injection' else 'medium',
                                        'dll': dll,
                                        'function': func,
                                        'category': category,
                                        'description': f"Suspicious import: {dll}.{func} (indicates {category.replace('_', ' ')})"
                                    }
                                    self.results['pe_analysis']['findings'].append(finding)
                                    self.logger.warning(finding['description'])
            
            # Analyze exports
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if exp.name:
                        pe_info['exports'].append(exp.name.decode('utf-8', errors='ignore'))
            
            # Analyze resources
            if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    if resource_type.name is not None:
                        name = str(resource_type.name)
                    else:
                        name = pefile.RESOURCE_TYPE.get(resource_type.struct.Id, resource_type.struct.Id)
                    
                    for resource_id in resource_type.directory.entries:
                        if resource_id.name is not None:
                            res_name = str(resource_id.name)
                        else:
                            res_name = str(resource_id.struct.Id)
                            
                        for resource_lang in resource_id.directory.entries:
                            data = pe.get_data(
                                resource_lang.data.struct.OffsetToData,
                                resource_lang.data.struct.Size)
                            
                            pe_info['resources'].append({
                                'type': name,
                                'name': res_name,
                                'size': resource_lang.data.struct.Size,
                                'md5': hashlib.md5(data).hexdigest()
                            })
            
            self.results['pe_analysis'].update(pe_info)
            pe.close()
            
            self._lief_analysis()
            self.logger.info("PE analysis completed")
            
        except pefile.PEFormatError:
            self.results['pe_analysis'] = "Not a PE file"
            self.logger.warning("File is not a valid PE file")
        except Exception as e:
            self.results['pe_analysis'] = f"PE analysis error: {str(e)}"
            self.logger.error(f"PE analysis error: {str(e)}")

    def _parse_dll_characteristics(self, pe):
        """Parse DLL characteristics flags"""
        flags = []
        dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
        
        if dll_chars & 0x0040: flags.append("ASLR")
        if dll_chars & 0x0080: flags.append("DEP")
        if dll_chars & 0x0100: flags.append("Force integrity checking")
        if dll_chars & 0x0400: flags.append("No SEH")
        if dll_chars & 0x0800: flags.append("No bind")
        if dll_chars & 0x1000: flags.append("WDM driver")
        if dll_chars & 0x2000: flags.append("Terminal server aware")
            
        return flags if flags else "No special characteristics"

    def _parse_section_characteristics(self, chars):
        """Parse section characteristics flags"""
        flags = []
        if chars & 0x00000020: flags.append("CODE")
        if chars & 0x00000040: flags.append("INITIALIZED_DATA")
        if chars & 0x00000080: flags.append("UNINITIALIZED_DATA")
        if chars & 0x00000200: flags.append("EXECUTE")
        if chars & 0x00000400: flags.append("READ")
        if chars & 0x00000800: flags.append("WRITE")
        if chars & 0x02000000: flags.append("DISCARDABLE")
        if chars & 0x10000000: flags.append("SHARED")
        return flags if flags else "No special characteristics"

    def _lief_analysis(self):
        """Perform additional analysis using LIEF"""
        try:
            import lief
            binary = lief.parse(self.file_path)
            
            if binary:
                lief_results = {}
                
                # Check if it's a PE file and has the expected attributes
                if hasattr(binary, 'has_signatures') and binary.has_signatures:
                    try:
                        signatures = binary.signatures
                        lief_results['authenticode'] = {
                            'signature_count': len(signatures),
                            'certificates': []
                        }
                        
                        for sig in signatures:
                            if hasattr(sig, 'certificates') and sig.certificates:
                                lief_results['authenticode']['certificates'].append({
                                    'issuer': str(sig.certificates[0].issuer) if sig.certificates else "Unknown",
                                    'subject': str(sig.certificates[0].subject) if sig.certificates else "Unknown"
                                })
                    except Exception as e:
                        lief_results['authenticode'] = f"Error parsing signatures: {str(e)}"
                
                # Load configuration
                if hasattr(binary, 'has_configuration') and binary.has_configuration:
                    try:
                        config = binary.load_configuration
                        lief_results['load_config'] = {
                            'security_cookie': hex(config.security_cookie) if hasattr(config, 'security_cookie') else "N/A",
                            'se_handler_table': hex(config.se_handler_table) if hasattr(config, 'se_handler_table') else "N/A",
                            'se_handler_count': config.se_handler_count if hasattr(config, 'se_handler_count') else "N/A"
                        }
                    except Exception as e:
                        lief_results['load_config'] = f"Error parsing load config: {str(e)}"
                
                # Delay imports
                if hasattr(binary, 'has_delay_imports') and binary.has_delay_imports:
                    try:
                        lief_results['delay_imports'] = [
                            str(imp.name) for imp in binary.delay_imports
                        ]
                    except Exception as e:
                        lief_results['delay_imports'] = f"Error parsing delay imports: {str(e)}"
                
                if lief_results:
                    self.results['pe_analysis']['lief'] = lief_results
                    self.logger.debug("LIEF analysis completed")
                    
        except ImportError:
            self.results['pe_analysis']['lief'] = "LIEF not installed"
            self.logger.warning("LIEF not installed for advanced analysis")
        except Exception as e:
            self.results['pe_analysis']['lief'] = f"LIEF error: {str(e)}"
            self.logger.error(f"LIEF error: {str(e)}")

    def run_capa(self):
        """Run capa analysis if available"""
        try:
            # First check if capa is actually available
            if not self._check_tool('capa'):
                self.results['capa_results'] = "CAPA not available"
                self.logger.warning("CAPA tool not found")
                return

            # Build the capa command with explicit paths based on your directory structure
            capa_cmd = ['capa']
            
            # Add verbose flag
            capa_cmd.extend(['-vv'])
            
            # Add rules directory (based on your structure)
            rules_path = './capa-rules'
            if os.path.exists(rules_path) and os.path.isdir(rules_path):
                capa_cmd.extend(['-r', rules_path])
                self.logger.info(f"Using CAPA rules from: {rules_path}")
            else:
                self.logger.warning("CAPA rules not found at ./capa-rules")
                # Try to use system-installed rules
                capa_cmd.extend(['-r', '/usr/local/share/capa/rules'])
            
            # Add signatures directory
            sigs_path = './capa/sigs'
            if os.path.exists(sigs_path) and os.path.isdir(sigs_path):
                capa_cmd.extend(['--signatures', sigs_path])
                self.logger.info(f"Using CAPA signatures from: {sigs_path}")
            
            # Add JSON output and file path
            capa_cmd.extend(['-j', self.file_path])
            
            # Run capa with timeout
            try:
                self.logger.info(f"Running CAPA command: {' '.join(capa_cmd)}")
                result = subprocess.run(capa_cmd, 
                                    stdout=subprocess.PIPE, 
                                    stderr=subprocess.PIPE,
                                    text=True,
                                    timeout=120)
                
                capa_output = result.stdout
                capa_error = result.stderr
                
                if result.returncode != 0:
                    self.results['capa_results'] = f"CAPA execution error (return code {result.returncode}): {capa_error}"
                    self.logger.error(f"CAPA execution failed: {capa_error}")
                    return
                    
                try:
                    capa_json = json.loads(capa_output)
                    self.results['capa_results'] = capa_json
                    
                    # Extract interesting capabilities
                    interesting = []
                    rules = capa_json.get('rules', {})
                    
                    for rule_name, rule_data in rules.items():
                        if rule_data.get('meta', {}).get('attack', []) or rule_data.get('meta', {}).get('malware', []):
                            interesting.append({
                                'name': rule_data['meta'].get('name', rule_name),
                                'description': rule_data['meta'].get('description', ''),
                                'attack': rule_data['meta'].get('attack', []),
                                'malware': rule_data['meta'].get('malware', []),
                                'count': len(rule_data.get('matches', {}))
                            })
                    
                    if interesting:
                        self.results['capa_results']['interesting'] = interesting
                        self.logger.info(f"Found {len(interesting)} interesting CAPA capabilities")
                        
                except json.JSONDecodeError as e:
                    self.logger.warning(f"Could not parse CAPA JSON output: {str(e)}")
                    self.results['capa_results'] = {
                        'raw_output': capa_output.split('\n'),
                        'error': f"JSON parse error: {str(e)}"
                    }
                    
            except subprocess.TimeoutExpired:
                self.results['capa_results'] = "CAPA analysis timed out after 120 seconds"
                self.logger.error("CAPA analysis timed out")
            except Exception as e:
                self.results['capa_results'] = f"CAPA execution error: {str(e)}"
                self.logger.error(f"CAPA execution error: {str(e)}")
                
        except Exception as e:
            self.results['capa_results'] = f"CAPA error: {str(e)}"
            self.logger.error(f"CAPA error: {str(e)}")

    def check_capa_version(self):
        """Check CAPA version and capabilities"""
        try:
            result = subprocess.run(['capa', '--version'], 
                                 stdout=subprocess.PIPE, 
                                 stderr=subprocess.PIPE,
                                 text=True,
                                 timeout=10)
            
            if result.returncode == 0:
                version_output = result.stdout.strip()
                self.logger.info(f"CAPA version: {version_output}")
                
                # Check if JSON output is supported (v2.0+)
                if 'v1.' in version_output:
                    self.logger.warning("CAPA v1.x detected - JSON output may not be supported")
                    return False
                else:
                    return True
            return False
            
        except Exception as e:
            self.logger.warning(f"Could not determine CAPA version: {str(e)}")
            return False
    
    
    def _find_capa_rules(self):
        """Try to find CAPA rules directory"""
        possible_paths = [
            # Common installation paths
            "/usr/local/share/capa/rules",
            "/opt/capa/rules",
            "/usr/share/capa/rules",
            # Windows paths
            "C:\\Program Files\\capa\\rules",
            "C:\\Tools\\capa\\rules",
            # User directories
            os.path.expanduser("~/.capa/rules"),
            os.path.expanduser("~/capa/rules"),
            # Current directory
            "./rules",
            "./capa/rules",
        ]
        
        # Also check if CAPA is installed via pip and might have rules embedded
        try:
            import capa
            # Try to find rules in capa package
            capa_path = os.path.dirname(capa.__file__)
            possible_paths.insert(0, os.path.join(capa_path, "rules"))
        except ImportError:
            pass
        
        for path in possible_paths:
            if os.path.exists(path) and os.path.isdir(path):
                # Check if there are .yml files in the directory
                yaml_files = [f for f in os.listdir(path) if f.endswith(('.yml', '.yaml'))]
                if yaml_files:
                    return path
        
        return None
    def _parse_capa_text_output(self, capa_output):
        """Parse CAPA text output when JSON is not available"""
        try:
            text_results = {
                'output': capa_output.split('\n'),
                'capabilities': [],
                'summary': {}
            }
            
            # Simple parsing of text output
            lines = capa_output.split('\n')
            capabilities = []
            current_capability = None
            
            for line in lines:
                line = line.strip()
                if line.startswith('+'):
                    # This is a capability
                    if current_capability:
                        capabilities.append(current_capability)
                    current_capability = {'name': line[1:].strip(), 'matches': []}
                elif line.startswith('  - ') and current_capability:
                    current_capability['matches'].append(line[3:].strip())
                elif line.startswith('md5:'):
                    text_results['summary']['md5'] = line.split(':', 1)[1].strip()
                elif line.startswith('sha1:'):
                    text_results['summary']['sha1'] = line.split(':', 1)[1].strip()
                elif line.startswith('sha256:'):
                    text_results['summary']['sha256'] = line.split(':', 1)[1].strip()
            
            if current_capability:
                capabilities.append(current_capability)
            
            text_results['capabilities'] = capabilities
            self.results['capa_results'] = text_results
            
            if capabilities:
                self.logger.info(f"Found {len(capabilities)} CAPA capabilities in text output")
                
        except Exception as e:
            self.results['capa_results'] = {
                'raw_output': capa_output.split('\n'),
                'parse_error': str(e)
            }
            self.logger.warning(f"Error parsing CAPA text output: {str(e)}")

    def run_floss(self):
        """Run FLOSS asynchronously with timeout handling"""
        if not CONFIG['FLOSS_SCAN']:
            self.results['floss_results'] = "FLOSS analysis disabled"
            return
            
        def floss_worker():
            try:
                floss_cmd = ['./floss', '-j', self.file_path]
                if not os.path.exists('./floss'):
                    floss_cmd = ['floss', '-j', self.file_path]
                    
                result = subprocess.run(floss_cmd, 
                                    stdout=subprocess.PIPE, 
                                    stderr=subprocess.PIPE,
                                    text=True,
                                    timeout=CONFIG['FLOSS_TIMEOUT'])
                
                if result.returncode == 0:
                    try:
                        floss_json = json.loads(result.stdout)
                        self.results['floss_results'] = floss_json
                        # ... process results
                    except json.JSONDecodeError:
                        self._parse_floss_text_output(result.stdout)
                else:
                    self.results['floss_results'] = f"FLOSS error: {result.stderr}"
                    
            except subprocess.TimeoutExpired:
                self.results['floss_results'] = "FLOSS analysis timed out"
            except Exception as e:
                self.results['floss_results'] = f"FLOSS error: {str(e)}"
        
        # Run in a thread with timeout
        thread = threading.Thread(target=floss_worker)
        thread.start()
        thread.join(CONFIG['FLOSS_TIMEOUT'] + 10)  # Extra 10 seconds grace period
        
        if thread.is_alive():
            self.results['floss_results'] = "FLOSS analysis thread timed out"

    def _parse_floss_text_output(self, floss_output):
        """Parse FLOSS text output when JSON is not available"""
        try:
            text_results = {
                'output': floss_output.split('\n'),
                'strings': []
            }
            
            lines = floss_output.split('\n')
            for line in lines:
                if line.strip() and not line.startswith('FLOSS') and not line.startswith('Runtime'):
                    text_results['strings'].append(line.strip())
            
            self.results['floss_results'] = text_results
            self.logger.info(f"Found {len(text_results['strings'])} strings in FLOSS output")
            
        except Exception as e:
            self.results['floss_results'] = {
                'raw_output': floss_output.split('\n'),
                'parse_error': str(e)
            }
            self.logger.warning(f"Error parsing FLOSS text output: {str(e)}")

    def virustotal_check(self):
        """Check file against VirusTotal"""
        try:
            if not CONFIG['VT_API_KEY'] or CONFIG['VT_API_KEY'] == 'YOUR_VIRUSTOTAL_API_KEY':
                self.results['virustotal'] = "VirusTotal API key not configured"
                self.logger.warning("VirusTotal API key not configured")
                return
                
            file_hash = self.results['hashes']['sha256']
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {
                "x-apikey": CONFIG['VT_API_KEY'],
                "User-Agent": "MalwareScanner/1.0"
            }
            
            response = requests.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                try:
                    result = response.json()
                    stats = result['data']['attributes']['last_analysis_stats']
                    self.results['virustotal'] = {
                        'positives': stats['malicious'],
                        'total': sum(stats.values()),
                        'permalink': f"https://www.virustotal.com/gui/file/{file_hash}",
                        'scan_date': result['data']['attributes'].get('last_analysis_date', 'N/A'),
                        'scanners': {
                            k: v['result'] 
                            for k, v in result['data']['attributes']['last_analysis_results'].items() 
                            if v['category'] == 'malicious'
                        }
                    }
                    if stats['malicious'] > 0:
                        self.logger.warning(f"VirusTotal detections: {stats['malicious']}/{sum(stats.values())}")
                except json.JSONDecodeError:
                    self.results['virustotal'] = "VirusTotal returned invalid JSON response"
                    self.logger.error("VirusTotal returned invalid JSON response")
            elif response.status_code == 403:
                self.results['virustotal'] = "VirusTotal API access forbidden (invalid key or quota exceeded)"
                self.logger.error("VirusTotal API access forbidden")
            elif response.status_code == 404:
                self.results['virustotal'] = "File not found in VirusTotal database"
                self.logger.info("File not found in VirusTotal database")
            else:
                self.results['virustotal'] = f"VirusTotal error: HTTP {response.status_code}"
                self.logger.error(f"VirusTotal API error: HTTP {response.status_code}")
                
        except requests.exceptions.Timeout:
            self.results['virustotal'] = "VirusTotal request timeout"
            self.logger.error("VirusTotal request timeout")
        except Exception as e:
            self.results['virustotal'] = f"VirusTotal check error: {str(e)}"
            self.logger.error(f"VirusTotal error: {str(e)}")

    def basic_behavioral_analysis(self):
        """Perform basic behavioral analysis"""
        try:
            if platform.system() == 'Windows':
                self._windows_behavioral_analysis()
            else:
                self._linux_behavioral_analysis()
                
        except Exception as e:
            self.results['behavioral'] = f"Behavioral analysis error: {str(e)}"
            self.logger.error(f"Behavioral analysis error: {str(e)}")

    def _linux_behavioral_analysis(self):
        """Basic behavioral analysis for Linux"""
        results = {
            'process_analysis': [],
            'file_analysis': [],
            'permissions': [],
            'capabilities': [],
            'errors': []
        }
        
        try:
            # Check file permissions and capabilities
            file_stat = os.stat(self.file_path)
            results['permissions'] = {
                'mode': oct(file_stat.st_mode),
                'is_executable': file_stat.st_mode & 0o111 != 0,
                'is_setuid': file_stat.st_mode & 0o4000 != 0,
                'is_setgid': file_stat.st_mode & 0o2000 != 0
            }
            
            # Check for ELF characteristics
            with open(self.file_path, 'rb') as f:
                magic = f.read(4)
                
            if magic == b'\x7fELF':
                results['file_type'] = 'elf_executable'
                # Basic ELF analysis could be added here
                
            self.results['behavioral'] = results
            self.logger.info("Basic Linux behavioral analysis completed")
            
        except Exception as e:
            results['errors'].append(str(e))
            self.results['behavioral'] = results


    def run_pepper_analysis(self):
        """Run Pepper analysis on the file and save results to text file"""
        self.logger.info("Starting Pepper analysis")
        try:
            if not CONFIG['PEPPER_SCAN']:
                self.results['pepper'] = {"error": "Pepper analysis disabled"}
                self.logger.info("Pepper analysis disabled in configuration")
                return

            # Check if pepper.py exists
            if not os.path.exists('pepper.py'):
                self.results['pepper'] = {"error": "Pepper script (pepper.py) not found"}
                self.logger.error("Pepper script (pepper.py) not found")
                return

            # Check if this is a PE file
            try:
                pefile.PE(self.file_path)
            except pefile.PEFormatError as e:
                self.results['pepper'] = {"error": f"Not a valid PE file: {str(e)}"}
                self.logger.warning(f"Skipping Pepper analysis - not a valid PE file: {str(e)}")
                return
            except Exception as e:
                self.results['pepper'] = {"error": f"PE file check error: {str(e)}"}
                self.logger.error(f"PE file check error: {str(e)}")
                return

            # Create pepper text output file path
            safe_name = "".join(c if c.isalnum() else "_" for c in os.path.basename(self.file_path))
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            pepper_text_file = f"{CONFIG['REPORT_DIR']}/{safe_name}_pepper_{timestamp}.txt"
            self.results['pepper_text_file'] = pepper_text_file

            # Run pepper analysis and save to text file
            pepper_cmd = ['python3', 'pepper.py', self.file_path]
            self.logger.info(f"Running Pepper command: {' '.join(pepper_cmd)}")

            try:
                with open(pepper_text_file, 'w') as output_file:
                    result = subprocess.run(
                        pepper_cmd,
                        stdout=output_file,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=300,
                        cwd=os.path.dirname(os.path.abspath(__file__))
                    )
                    
                if result.returncode != 0:
                    error_msg = f"Pepper execution failed (exit code {result.returncode}): {result.stderr}"
                    self.results['pepper'] = {"error": error_msg}
                    self.logger.error(error_msg)
                    
                    # Write error to text file as well
                    with open(pepper_text_file, 'a') as f:
                        f.write(f"\n\nERROR: {error_msg}")
                    return

                # Read the pepper output from text file for parsing
                with open(pepper_text_file, 'r') as f:
                    pepper_output = f.read()
                
                # Parse Pepper output for structured data
                parsed_results = self._parse_pepper_output(pepper_output)
                self.results['pepper'] = parsed_results
                
                self.logger.info(f"Pepper analysis completed successfully. Results saved to: {pepper_text_file}")

            except subprocess.TimeoutExpired:
                error_msg = "Pepper analysis timed out after 300 seconds"
                self.results['pepper'] = {"error": error_msg}
                self.logger.error(error_msg)
                
                # Write timeout error to text file
                with open(pepper_text_file, 'a') as f:
                    f.write(f"\n\nERROR: {error_msg}")
                    
            except Exception as e:
                error_msg = f"Pepper execution error: {str(e)}"
                self.results['pepper'] = {"error": error_msg}
                self.logger.error(error_msg)
                
                # Write error to text file
                with open(pepper_text_file, 'a') as f:
                    f.write(f"\n\nERROR: {error_msg}")

        except Exception as e:
            error_msg = f"Unexpected Pepper error: {str(e)}"
            self.results['pepper'] = {"error": error_msg}
            self.logger.error(error_msg)

    def _parse_pepper_output(self, output):
        """Parse Pepper output into structured data"""
        try:
            # Remove any leading/trailing whitespace
            output = output.strip()
            if not output:
                return {"error": "Empty Pepper output"}

            # Split into lines
            lines = output.split('\n')
            if len(lines) < 2:
                return {"error": "Invalid Pepper output format: insufficient lines", "raw_output": output}

            # Parse CSV-like output
            headers = lines[0].split(',')
            values = lines[1].split(',')

            if len(headers) != len(values):
                return {
                    "error": f"Mismatched headers ({len(headers)}) and values ({len(values)})",
                    "raw_output": output
                }

            # Create dictionary of results
            result = {}
            for header, value in zip(headers, values):
                # Try to convert numeric values
                try:
                    value = float(value) if value.replace('.', '', 1).isdigit() else value
                except ValueError:
                    pass
                result[header.strip()] = value.strip()

            return result

        except Exception as e:
            return {
                "error": f"Failed to parse Pepper output: {str(e)}",
                "raw_output": output
            }


    def _windows_behavioral_analysis(self):
        """Windows-specific behavioral analysis"""
        try:
            temp_dir = os.path.join(CONFIG['REPORT_DIR'], 'sandbox')
            os.makedirs(temp_dir, exist_ok=True)
            
            temp_file = os.path.join(temp_dir, os.path.basename(self.file_path))
            with open(self.file_path, 'rb') as src, open(temp_file, 'wb') as dst:
                dst.write(src.read())
            
            monitor = ProcessMonitor(temp_file)
            monitor.run(timeout=30)
            
            self.results['behavioral'] = monitor.results
            
            if monitor.results.get('processes', []):
                self.logger.info(f"Behavioral analysis: {len(monitor.results['processes'])} processes created")
            if monitor.results.get('connections', []):
                self.logger.warning(f"Behavioral analysis: {len(monitor.results['connections'])} network connections")
            
        except Exception as e:
            self.results['behavioral'] = f"Behavioral analysis error: {str(e)}"
            self.logger.error(f"Behavioral analysis error: {str(e)}")

    def determine_verdict(self):
        """Calculate malicious score and determine final verdict with detailed breakdown"""
        score = 0
        score_breakdown = defaultdict(int)
        detection_details = []
        
        # ClamAV detection
        if self.results['clamav'].get('infected', False):
            points = WEIGHTS['antivirus']['clamav']
            score += points
            score_breakdown['antivirus'] += points
            detection_details.append({
                'type': 'antivirus',
                'source': 'clamav',
                'description': f"Antivirus detection: {self.results['clamav']['signature']}",
                'severity': 'high',
                'points': points
            })
        
        # YARA rule matches - FIXED HANDLING
        yara_matches = self.results.get('yara_matches', [])
        if isinstance(yara_matches, list) and yara_matches:
            points = WEIGHTS['behavior']['capa'] * len(yara_matches)
            score += points
            score_breakdown['signature'] += points
            for match in yara_matches:
                if isinstance(match, dict):
                    # Handle dictionary format matches
                    rule_name = match.get('rule', 'unknown_rule')
                    description = match.get('description', '')
                    detection_details.append({
                        'type': 'signature',
                        'source': 'yara',
                        'description': f"YARA rule match: {rule_name} - {description}",
                        'severity': 'medium',
                        'points': WEIGHTS['behavior']['capa']
                    })
                elif isinstance(match, str):
                    # Handle string format matches (error cases)
                    detection_details.append({
                        'type': 'signature',
                        'source': 'yara',
                        'description': f"YARA rule match: {match}",
                        'severity': 'medium',
                        'points': WEIGHTS['behavior']['capa']
                    })
        
        # PE analysis findings
        if isinstance(self.results['pe_analysis'], dict):
            pe = self.results['pe_analysis']
            
            # High entropy sections
            high_entropy = [s for s in pe.get('sections', []) if s.get('entropy', 0) > 7.0]
            if high_entropy:
                points = WEIGHTS['pe_analysis']['high_entropy'] * len(high_entropy)
                score += points
                score_breakdown['pe_analysis'] += points
                for section in high_entropy:
                    detection_details.append({
                        'type': 'packing',
                        'source': 'pe_analysis',
                        'description': f"High entropy section ({section['entropy']:.2f}): {section['name']}",
                        'severity': 'medium',
                        'points': WEIGHTS['pe_analysis']['high_entropy']
                    })
            
            # Suspicious imports and other findings
            for finding in pe.get('findings', []):
                if finding['type'] == 'suspicious_import':
                    points = WEIGHTS['behavior']['process_injection'] if 'injection' in finding['category'] else 2
                    score += points
                    score_breakdown['behavior'] += points
                    detection_details.append({
                        'type': finding['category'],
                        'source': 'pe_analysis',
                        'description': finding['description'],
                        'severity': finding['severity'],
                        'points': points
                    })
        
        # CAPA suspicious capabilities
        if isinstance(self.results['capa_results'], dict):
            if self.results['capa_results'].get('interesting', []):
                for item in self.results['capa_results']['interesting']:
                    points = WEIGHTS['behavior']['capa']
                    score += points
                    score_breakdown['behavior'] += points
                    
                    # Handle different attack value formats safely
                    attack_info = item.get('attack', [])
                    attack_str = str(attack_info)  # Convert to string to avoid join errors
                    
                    detection_details.append({
                        'type': 'capability',
                        'source': 'capa',
                        'description': f"{item['name']} ({attack_str})",
                        'severity': 'high' if 'execution' in attack_str.lower() else 'medium',
                        'points': points
                    })
        elif isinstance(self.results['capa_results'], str):
            # CAPA returned error string
            if "error" in self.results['capa_results'].lower():
                detection_details.append({
                    'type': 'analysis_error',
                    'source': 'capa',
                    'description': f"CAPA analysis failed: {self.results['capa_results']}",
                    'severity': 'low',
                    'points': 0
                })
        
        # FLOSS suspicious strings
        if isinstance(self.results['floss_results'], dict):
            if self.results['floss_results'].get('interesting', []):
                points = WEIGHTS['strings']['obfuscated_string'] * len(self.results['floss_results']['interesting'])
                score += points
                score_breakdown['strings'] += points
                detection_details.append({
                    'type': 'obfuscation',
                    'source': 'floss',
                    'description': f"{len(self.results['floss_results']['interesting'])} obfuscated strings found",
                    'severity': 'medium',
                    'points': points
                })
        elif isinstance(self.results['floss_results'], str):
            # FLOSS returned error string
            if "error" in self.results['floss_results'].lower():
                detection_details.append({
                    'type': 'analysis_error',
                    'source': 'floss',
                    'description': f"FLOSS analysis failed: {self.results['floss_results']}",
                    'severity': 'low',
                    'points': 0
                })
        
        # VirusTotal detections
        if isinstance(self.results['virustotal'], dict):
            vt = self.results['virustotal']
            if vt.get('positives', 0) > 0:
                vt_score = WEIGHTS['antivirus']['virustotal'](vt['positives'])
                score += vt_score
                score_breakdown['antivirus'] += vt_score
                detection_details.append({
                    'type': 'antivirus',
                    'source': 'virustotal',
                    'description': f"{vt['positives']}/{vt['total']} VirusTotal detections",
                    'severity': 'high' if vt['positives'] > 5 else 'medium',
                    'points': vt_score
                })
        elif isinstance(self.results['virustotal'], str):
            # VirusTotal returned error string
            if "error" in self.results['virustotal'].lower() or "forbidden" in self.results['virustotal'].lower():
                detection_details.append({
                    'type': 'analysis_error',
                    'source': 'virustotal',
                    'description': f"VirusTotal check failed: API error or invalid key",
                    'severity': 'low',
                    'points': 0
                })
        
        # Suspicious strings
        if self.results.get('strings_analysis', {}):
            suspicious_strings = sum(len(v) for v in self.results['strings_analysis'].values())
            if suspicious_strings > 0:
                points = WEIGHTS['strings']['suspicious_string'] * suspicious_strings
                score += points
                score_breakdown['strings'] += points
                detection_details.append({
                    'type': 'suspicious_strings',
                    'source': 'strings',
                    'description': f"{suspicious_strings} suspicious strings found",
                    'severity': 'low',
                    'points': points
                })
        
        # Behavioral analysis
        if isinstance(self.results['behavioral'], dict):
            if self.results['behavioral'].get('processes', []):
                points = len(self.results['behavioral']['processes'])
                score += points
                score_breakdown['behavior'] += points
                detection_details.append({
                    'type': 'behavior',
                    'source': 'sandbox',
                    'description': f"Created {len(self.results['behavioral']['processes'])} processes",
                    'severity': 'medium',
                    'points': points
                })
            
            if self.results['behavioral'].get('connections', []):
                points = WEIGHTS['behavior']['network_activity'] * len(self.results['behavioral']['connections'])
                score += points
                score_breakdown['behavior'] += points
                detection_details.append({
                    'type': 'network',
                    'source': 'sandbox',
                    'description': f"Made {len(self.results['behavioral']['connections'])} network connections",
                    'severity': 'medium',
                    'points': points
                })
        elif isinstance(self.results['behavioral'], str):
            # Behavioral analysis returned error string
            detection_details.append({
                'type': 'analysis_error',
                'source': 'behavioral',
                'description': f"Behavioral analysis: {self.results['behavioral']}",
                'severity': 'low',
                'points': 0
            })
        
        # Update results
        self.results['score'] = score
        self.results['score_breakdown'] = dict(score_breakdown)
        self.results['detection_details'] = detection_details
        
        # Determine verdict based on threshold
        if score >= CONFIG['THRESHOLD_SCORE'] * 1.5:
            self.results['verdict'] = 'HIGHLY_MALICIOUS'
        elif score >= CONFIG['THRESHOLD_SCORE']:
            self.results['verdict'] = 'MALICIOUS'
        elif score >= CONFIG['THRESHOLD_SCORE'] * 0.7:
            self.results['verdict'] = 'SUSPICIOUS'
        else:
            self.results['verdict'] = 'CLEAN'

    def print_summary(self):
        """Print analysis summary to console with PrettyTable"""
        if CONFIG['COLOR_OUTPUT']:
            RED = '\033[91m'
            GREEN = '\033[92m'
            YELLOW = '\033[93m'
            BLUE = '\033[94m'
            MAGENTA = '\033[95m'
            CYAN = '\033[96m'
            RESET = '\033[0m'
            
            VERDICT_COLORS = {
                'HIGHLY_MALICIOUS': RED,
                'MALICIOUS': RED,
                'SUSPICIOUS': YELLOW,
                'CLEAN': GREEN,
                'ERROR': RED
            }
        else:
            RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = RESET = ''
            VERDICT_COLORS = defaultdict(lambda: '')
        
        # File Info Table
        file_table = PrettyTable()
        file_table.field_names = ["File Info", "Value"]
        file_table.align["File Info"] = "l"
        file_table.align["Value"] = "l"
        file_table.add_row(["Filename", self.results['file_info']['filename']])
        file_table.add_row(["Size", f"{self.results['file_info']['file_size']} bytes"])
        file_table.add_row(["Type", self.results['file_info']['file_type'].split(',')[0]])
        
        # Hashes Table
        hash_table = PrettyTable()
        hash_table.field_names = ["Algorithm", "Hash"]
        hash_table.align["Algorithm"] = "l"
        hash_table.align["Hash"] = "l"
        hash_table.add_row(["MD5", self.results['hashes']['md5']])
        hash_table.add_row(["SHA1", self.results['hashes']['sha1']])
        hash_table.add_row(["SHA256", self.results['hashes']['sha256']])
        
        # Score Breakdown Table
        score_table = PrettyTable()
        score_table.field_names = ["Category", "Points", "Max Possible"]
        score_table.align["Category"] = "l"
        score_table.align["Points"] = "r"
        score_table.align["Max Possible"] = "r"
        
        max_scores = {
            'antivirus': 13,  # ClamAV (3) + VT (10)
            'pe_analysis': 10,
            'behavior': 15,
            'strings': 10,
            'signature': 10
        }
        
        for category, points in self.results['score_breakdown'].items():
            score_table.add_row([category.capitalize(), points, max_scores.get(category, '?')])
        
        # Detection Details Table
        detection_table = PrettyTable()
        detection_table.field_names = ["Source", "Type", "Description", "Severity", "Points"]
        detection_table.align["Description"] = "l"
        detection_table.align["Source"] = "l"
        detection_table.align["Type"] = "l"
        detection_table.align["Severity"] = "l"
        detection_table.align["Points"] = "r"
        
        for detail in self.results['detection_details']:
            detection_table.add_row([
                detail['source'],
                detail['type'],
                detail['description'],
                detail['severity'],
                detail['points']
            ])
        
        # Print summary
        print("\n=== Analysis Summary ===")
        print(file_table)
        
        # Print verdict with color
        verdict_color = VERDICT_COLORS[self.results['verdict']]
        print(f"\n[!] Verdict: {verdict_color}{self.results['verdict']}{RESET}")
        print(f"Malicious Score: {self.results['score']} (Threshold: {CONFIG['THRESHOLD_SCORE']})")
        
        print("\n" + hash_table.get_string())
        
        if isinstance(self.results['virustotal'], dict) and self.results['virustotal'].get('permalink'):
            print(f"\nVirusTotal: {BLUE}{self.results['virustotal']['permalink']}{RESET}")
        
        print("\n=== Score Breakdown ===")
        print(score_table)
        
        if self.results['detection_details']:
            print("\n=== Detection Details ===")
            print(detection_table)
        
        if self.results.get('analysis_time'):
            print(f"\nAnalysis completed in {self.results['analysis_time']}")

    def generate_report(self):
        """Generate analysis report in JSON and HTML formats"""
        try:
            safe_name = "".join(c if c.isalnum() else "_" for c in os.path.basename(self.file_path))
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            report_dir = CONFIG['REPORT_DIR']
            json_file = f"{report_dir}/{safe_name}_{timestamp}.json"
            html_file = f"{report_dir}/{safe_name}_{timestamp}.html"

            # Generate JSON report
            with open(json_file, 'w') as f:
                json.dump(self.results, f, indent=4)

            # Read pepper text content if available
            pepper_text_content = ""
            if self.results.get('pepper_text_file') and os.path.exists(self.results['pepper_text_file']):
                try:
                    with open(self.results['pepper_text_file'], 'r') as f:
                        pepper_text_content = f.read()
                    # Store the content for direct embedding
                    self.results['pepper_text_content'] = pepper_text_content
                except Exception as e:
                    self.logger.error(f"Error reading pepper text file: {str(e)}")
                    self.results['pepper_text_content'] = f"Error reading file: {str(e)}"

            # HTML template - MODIFIED SECTION
            html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Malware Analysis Report</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
    <style>
        :root {
            --primary-color: #4f46e5;
            --danger-color: #ef4444;
            --warning-color: #eab308;
            --success-color: #22c55e;
            --gray-900: #111827;
            --gray-800: #1f2937;
            --gray-700: #374151;
        }

        body {
            background-color: var(--gray-900);
            color: #e5e7eb;
            line-height: 1.6;
        }

        .severity-high { 
            background-color: rgba(239, 68, 68, 0.15); 
            color: var(--danger-color); 
            border-left: 4px solid var(--danger-color);
        }

        .severity-medium { 
            background-color: rgba(234, 179, 8, 0.15); 
            color: var(--warning-color); 
            border-left: 4px solid var(--warning-color);
        }

        .severity-low { 
            background-color: rgba(34, 197, 94, 0.15); 
            color: var(--success-color); 
            border-left: 4px solid var(--success-color);
        }

        .verdict-malicious { 
            background-color: var(--danger-color); 
            color: white; 
        }

        .verdict-suspicious { 
            background-color: var(--warning-color); 
            color: #111827; 
        }

        .verdict-clean { 
            background-color: var(--success-color); 
            color: white; 
        }

        .verdict-error { 
            background-color: #6b7280; 
            color: white; 
        }

        .collapsible-header {
            cursor: pointer;
            transition: background-color 0.3s ease;
        }

        .collapsible-header:hover { 
            background-color: var(--gray-700); 
        }

        .table-container { 
            max-height: 500px; 
            overflow-y: auto; 
            scrollbar-width: thin;
            scrollbar-color: var(--primary-color) var(--gray-800);
        }

        .transition-collapse {
            transition: all 0.3s ease;
            max-height: 0;
            overflow: hidden;
        }

        .transition-collapse.active {
            max-height: 2000px; /* Large enough to accommodate content */
        }

        .clamav-infected { 
            background-color: rgba(239, 68, 68, 0.2); 
            border-left: 4px solid var(--danger-color); 
        }

        .clamav-clean { 
            background-color: rgba(34, 197, 94, 0.2); 
            border-left: 4px solid var(--success-color); 
        }

        .clamav-error { 
            background-color: rgba(107, 114, 128, 0.2); 
            border-left: 4px solid #6b7280; 
        }

        .vt-infected { 
            background-color: rgba(239, 68, 68, 0.1); 
        }

        .vt-neutral { 
            background-color: rgba(107, 114, 128, 0.1); 
        }

        .pepper-feature { 
            background-color: rgba(79, 70, 229, 0.1); 
            border-left: 4px solid var(--primary-color); 
        }

        @media (prefers-reduced-motion: reduce) {
            .transition-collapse {
                transition: none;
            }
        }

        /* Custom scrollbar for Webkit browsers */
        .table-container::-webkit-scrollbar {
            width: 8px;
        }

        .table-container::-webkit-scrollbar-track {
            background: var(--gray-800);
        }

        .table-container::-webkit-scrollbar-thumb {
            background: var(--primary-color);
            border-radius: 4px;
        }
    </style>
</head>
<body class="font-sans antialiased">
    <div class="container mx-auto p-4 sm:p-6 lg:p-8 max-w-7xl">
        <!-- Header -->
        <header class="bg-gradient-to-r from-indigo-900 to-indigo-700 text-white p-6 rounded-2xl shadow-2xl mb-8">
            <h1 class="text-3xl sm:text-4xl font-bold tracking-tight">🔍 Malware Analysis Report</h1>
            <p class="text-base sm:text-lg mt-2 opacity-90">Generated on <span id="timestamp" class="font-medium"></span></p>
            <button id="export-json" class="mt-4 px-4 py-2 bg-indigo-500 hover:bg-indigo-600 rounded-lg text-sm font-semibold transition-colors">
                Export JSON Report
            </button>
        </header>

        <!-- Summary -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6 border-l-4 border-indigo-600">
            <h2 class="text-2xl font-semibold mb-4">📊 Summary</h2>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4 mb-4">
                <div class="flex items-center">
                    <span class="font-bold mr-2">Verdict:</span>
                    <span id="verdict" class="px-3 py-1 rounded-full text-sm font-semibold shadow-md"></span>
                </div>
                <div class="flex items-center">
                    <span class="font-bold mr-2">Malicious Score:</span>
                    <span id="score" class="mr-1"></span> / <span id="threshold"></span>
                </div>
            </div>
            <div class="w-full bg-gray-700 rounded-full h-4 overflow-hidden">
                <div id="risk-bar" class="h-4 rounded-full transition-all duration-500"></div>
            </div>
            <p class="mt-3"><a id="vt-link" href="#" class="text-indigo-400 font-medium hover:underline">View VirusTotal Report</a></p>
        </section>

        <!-- File Info -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4">📂 File Information</h2>
            <div class="table-container">
                <table class="w-full text-left border-collapse text-sm sm:text-base">
                    <thead>
                        <tr class="bg-gray-800 text-gray-300">
                            <th class="p-3">Attribute</th>
                            <th class="p-3">Value</th>
                        </tr>
                    </thead>
                    <tbody id="file-info-table"></tbody>
                </table>
            </div>
        </section>

        <!-- Hashes -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4">🔑 Hashes</h2>
            <div class="table-container">
                <table class="w-full text-left border-collapse text-sm sm:text-base">
                    <thead>
                        <tr class="bg-gray-800 text-gray-300">
                            <th class="p-3">Algorithm</th>
                            <th class="p-3">Hash</th>
                        </tr>
                    </thead>
                    <tbody id="hashes-table"></tbody>
                </table>
            </div>
        </section>

        <!-- Antivirus Results -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4">🛡️ Antivirus Results</h2>
            
            <!-- ClamAV Results -->
            <div class="mb-6">
                <h3 class="text-xl font-semibold mb-3 collapsible-header" onclick="toggleSection('clamav-section')">🦠 ClamAV Scan</h3>
                <div id="clamav-section" class="transition-collapse">
                    <div id="clamav-results"></div>
                </div>
            </div>

            <!-- VirusTotal Results -->
            <div>
                <h3 class="text-xl font-semibold mb-3 collapsible-header" onclick="toggleSection('virustotal-section')">🌐 VirusTotal</h3>
                <div id="virustotal-section" class="transition-collapse">
                    <div id="virustotal-results"></div>
                </div>
            </div>
        </section>

        <!-- Score Breakdown -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4">📈 Score Breakdown</h2>
            <canvas id="scoreChart" class="w-full h-64 mb-4"></canvas>
            <div class="table-container">
                <table class="w-full text-left border-collapse text-sm sm:text-base">
                    <thead>
                        <tr class="bg-gray-800 text-gray-300">
                            <th class="p-3">Category</th>
                            <th class="p-3 text-right">Points</th>
                            <th class="p-3 text-right">Max Possible</th>
                        </tr>
                    </thead>
                    <tbody id="score-breakdown-table"></tbody>
                </table>
            </div>
        </section>

        <!-- Detection Details -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4">🚨 Detection Details</h2>
            <div class="table-container">
                <table class="w-full text-left border-collapse text-sm sm:text-base">
                    <thead>
                        <tr class="bg-gray-800 text-gray-300">
                            <th class="p-3">Source</th>
                            <th class="p-3">Type</th>
                            <th class="p-3">Description</th>
                            <th class="p-3">Severity</th>
                            <th class="p-3 text-right">Points</th>
                        </tr>
                    </thead>
                    <tbody id="detection-details-table"></tbody>
                </table>
            </div>
        </section>

        <!-- YARA Matches -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4 collapsible-header" onclick="toggleSection('yara-section')">🧬 YARA Matches</h2>
            <div id="yara-section" class="transition-collapse">
                <div id="yara-matches" class="mt-4"></div>
            </div>
        </section>

        <!-- PE Analysis -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4 collapsible-header" onclick="toggleSection('pe-section')">📦 PE Analysis</h2>
            <div id="pe-section" class="transition-collapse">
                <div id="pe-analysis" class="mt-4"></div>
            </div>
        </section>

        <!-- Pepper Analysis -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4 collapsible-header" onclick="toggleSection('pepper-section')">🌶️ Pepper Analysis</h2>
            <div id="pepper-section" class="transition-collapse">
                <div id="pepper-results" class="mt-4"></div>
            </div>
        </section>

        <!-- Pepper Text Output -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4 collapsible-header" onclick="toggleSection('pepper-text-section')">📄 Pepper Raw Output</h2>
            <div id="pepper-text-section" class="transition-collapse">
                <div id="pepper-text-output" class="mt-4"></div>
            </div>
        </section>

        <!-- CAPA Results -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4 collapsible-header" onclick="toggleSection('capa-section')">🔍 CAPA Results</h2>
            <div id="capa-section" class="transition-collapse">
                <div id="capa-results" class="mt-4"></div>
            </div>
        </section>

        <!-- FLOSS Results -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4 collapsible-header" onclick="toggleSection('floss-section')">🧵 FLOSS Results</h2>
            <div id="floss-section" class="transition-collapse">
                <div id="floss-results" class="mt-4"></div>
            </div>
        </section>

        <!-- Behavioral Analysis -->
        <section class="bg-gray-900 p-6 rounded-2xl shadow-md mb-6">
            <h2 class="text-2xl font-semibold mb-4 collapsible-header" onclick="toggleSection('behavioral-section')">🖥️ Behavioral Analysis</h2>
            <div id="behavioral-section" class="transition-collapse">
                <div id="behavioral-results" class="mt-4"></div>
            </div>
        </section>

        <!-- Footer -->
        <footer class="bg-gray-950 text-gray-400 p-5 rounded-2xl text-center mt-10 border-t border-gray-800">
            <p class="font-semibold">Generated by Advanced Malware Analysis Tool</p>
            <p class="text-sm mt-1">Analysis completed in <span id="analysis-time"></span></p>
        </footer>
    </div>

    <script>
        function toggleSection(sectionId) {
            const section = document.getElementById(sectionId);
            section.classList.toggle('active');
        }

        // Data from Python
        const reportData = [ReportData];

        // Define max scores for breakdown
        const maxScores = {
            'antivirus': 13,
            'pe_analysis': 10,
            'behavior': 15,
            'strings': 10,
            'signature': 10
        };

        // Populate the report
        document.getElementById('timestamp').textContent = reportData.timestamp || 'N/A';
        const verdictElement = document.getElementById('verdict');
        verdictElement.textContent = reportData.verdict || 'N/A';
        verdictElement.classList.add(reportData.verdict?.toLowerCase().includes('malicious') ? 'verdict-malicious' :
                                    reportData.verdict?.toLowerCase().includes('suspicious') ? 'verdict-suspicious' :
                                    reportData.verdict?.toLowerCase().includes('clean') ? 'verdict-clean' : 'verdict-error');
        document.getElementById('score').textContent = reportData.score || '0';
        document.getElementById('threshold').textContent = reportData.threshold || 'N/A';
        const riskBar = document.getElementById('risk-bar');
        riskBar.style.width = Math.min(100, (reportData.score / (reportData.threshold || 1) * 100)) + '%';
        riskBar.style.backgroundColor = reportData.score > (reportData.threshold || 1) * 1.5 ? '#ef4444' :
                                        reportData.score > (reportData.threshold || 1) ? '#eab308' : '#22c55e';
        if (reportData.virustotal?.permalink) {
            document.getElementById('vt-link').href = reportData.virustotal.permalink;
        } else {
            document.getElementById('vt-link').classList.add('hidden');
        }

        // Export JSON functionality
        document.getElementById('export-json').addEventListener('click', () => {
            const jsonStr = JSON.stringify(reportData, null, 2);
            const blob = new Blob([jsonStr], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `malware_report_${reportData.file_info?.filename || 'report'}_${reportData.timestamp.replace(/[:.]/g, '-')}.json`;
            a.click();
            URL.revokeObjectURL(url);
        });

        // File Info
        document.getElementById('file-info-table').innerHTML = `
            <tr><td class="p-3 border-t border-gray-700">Filename</td><td class="p-3 border-t border-gray-700">${reportData.file_info?.filename || 'N/A'}</td></tr>
            <tr><td class="p-3 border-t border-gray-700">Size</td><td class="p-3 border-t border-gray-700">${reportData.file_info?.file_size || 'N/A'} bytes</td></tr>
            <tr><td class="p-3 border-t border-gray-700">Type</td><td class="p-3 border-t border-gray-700">${reportData.file_info?.file_type?.split(',')[0] || 'N/A'}</td></tr>
            <tr><td class="p-3 border-t border-gray-700">Magic Bytes</td><td class="p-3 border-t border-gray-700 font-mono">${reportData.file_info?.magic_bytes || 'N/A'}</td></tr>
        `;

        // Hashes
        document.getElementById('hashes-table').innerHTML = `
            <tr><td class="p-3 border-t border-gray-700">MD5</td><td class="p-3 border-t border-gray-700 font-mono">${reportData.hashes?.md5 || 'N/A'}</td></tr>
            <tr><td class="p-3 border-t border-gray-700">SHA1</td><td class="p-3 border-t border-gray-700 font-mono">${reportData.hashes?.sha1 || 'N/A'}</td></tr>
            <tr><td class="p-3 border-t border-gray-700">SHA256</td><td class="p-3 border-t border-gray-700 font-mono">${reportData.hashes?.sha256 || 'N/A'}</td></tr>
            <tr><td class="p-3 border-t border-gray-700">SSDEEP</td><td class="p-3 border-t border-gray-700 font-mono">${reportData.hashes?.ssdeep || 'N/A'}</td></tr>
        `;

        // ClamAV Results
        const clamavSection = document.getElementById('clamav-results');
        if (reportData.clamav && typeof reportData.clamav === 'object') {
            let clamavClass = 'clamav-error';
            let statusIcon = '❓';
            let statusText = 'Unknown';
            
            if (reportData.clamav.infected === true) {
                clamavClass = 'clamav-infected';
                statusIcon = '🦠';
                statusText = 'Infected';
            } else if (reportData.clamav.infected === false) {
                clamavClass = 'clamav-clean';
                statusIcon = '✅';
                statusText = 'Clean';
            }
            
            clamavSection.innerHTML = `
                <div class="p-4 rounded-lg ${clamavClass}">
                    <div class="flex items-center mb-3">
                        <span class="text-2xl mr-2">${statusIcon}</span>
                        <span class="text-xl font-bold">${statusText}</span>
                    </div>
                    ${reportData.clamav.signature ? `
                        <div class="mb-3">
                            <strong>Signature:</strong> 
                            <span class="bg-red-100 text-red-800 px-2 py-1 rounded text-sm ml-2">${reportData.clamav.signature}</span>
                        </div>
                    ` : ''}
                    ${reportData.clamav.error ? `
                        <div class="mb-3 p-3 bg-red-100 text-red-800 rounded">
                            <strong>Error:</strong> ${reportData.clamav.error}
                        </div>
                    ` : ''}
                    ${reportData.clamav.output && Array.isArray(reportData.clamav.output) && reportData.clamav.output.length > 0 ? `
                        <div class="mt-3">
                            <strong>Scan Output:</strong>
                            <div class="bg-gray-800 p-3 rounded mt-2 max-h-40 overflow-y-auto">
                                ${reportData.clamav.output.filter(line => line.trim().length > 0).map(line => `
                                    <div class="text-sm font-mono mb-1">${line}</div>
                                `).join('')}
                            </div>
                        </div>
                    ` : ''}
                </div>
            `;
        } else {
            clamavSection.innerHTML = `
                <div class="p-4 rounded-lg clamav-error">
                    <div class="flex items-center mb-3">
                        <span class="text-2xl mr-2">❓</span>
                        <span class="text-xl font-bold">Unknown</span>
                    </div>
                    <p>No ClamAV scan results available.</p>
                </div>
            `;
        }

        // VirusTotal Results
        const virustotalSection = document.getElementById('virustotal-results');
        if (reportData.virustotal && typeof reportData.virustotal === 'object') {
            const vtClass = reportData.virustotal.positives > 0 ? 'vt-infected' : 'vt-neutral';
            const statusIcon = reportData.virustotal.positives > 0 ? '🦠' : '🌐';
            
            virustotalSection.innerHTML = `
                <div class="p-4 rounded-lg bg-gray-800 ${vtClass}">
                    <div class="flex items-center mb-3">
                        <span class="text-2xl mr-2">${statusIcon}</span>
                        <span class="text-xl font-bold">VirusTotal Scan</span>
                    </div>
                    ${reportData.virustotal.positives !== undefined ? `
                        <div class="mb-3">
                            <strong>Detections:</strong> 
                            <span class="${vtClass === 'vt-infected' ? 'bg-red-100 text-red-800' : 'bg-gray-200 text-gray-800'} px-2 py-1 rounded text-sm ml-2">
                                ${reportData.virustotal.positives}/${reportData.virustotal.total || 'N/A'}
                            </span>
                        </div>
                    ` : ''}
                    ${reportData.virustotal.permalink ? `
                        <div class="mb-3">
                            <strong>Report:</strong> 
                            <a href="${reportData.virustotal.permalink}" target="_blank" class="text-blue-400 hover:underline ml-2">
                                View on VirusTotal
                            </a>
                        </div>
                    ` : ''}
                    ${reportData.virustotal.scanners && Object.keys(reportData.virustotal.scanners).length > 0 ? `
                        <div class="mt-3">
                            <strong>Detection Details:</strong>
                            <div class="bg-gray-700 p-3 rounded mt-2 max-h-40 overflow-y-auto">
                                ${Object.entries(reportData.virustotal.scanners).map(([scanner, result]) => `
                                    <div class="text-sm mb-1">
                                        <span class="font-medium">${scanner}:</span> 
                                        <span class="${result ? 'text-red-400' : 'text-green-400'}">${result || 'Clean'}</span>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                    ` : ''}
                </div>
            `;
        } else {
            virustotalSection.innerHTML = `
                <div class="p-4 rounded-lg bg-gray-800">
                    <p>${reportData.virustotal || 'No VirusTotal results available.'}</p>
                </div>
            `;
        }

        // Score Breakdown Table
        document.getElementById('score-breakdown-table').innerHTML = Object.entries(reportData.score_breakdown || {}).map(([category, points]) => `
            <tr>
                <td class="p-3 border-t border-gray-700">${category.charAt(0).toUpperCase() + category.slice(1)}</td>
                <td class="p-3 border-t border-gray-700 text-right">${points || '0'}</td>
                <td class="p-3 border-t border-gray-700 text-right">${maxScores[category] || '?'}</td>
            </tr>
        `).join('');

        // Score Breakdown Chart
        const ctx = document.getElementById('scoreChart').getContext('2d');
        if (reportData.score_breakdown) {
            new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: Object.keys(reportData.score_breakdown).map(label => label.charAt(0).toUpperCase() + label.slice(1)),
                    datasets: [{
                        label: 'Points',
                        data: Object.values(reportData.score_breakdown),
                        backgroundColor: 'rgba(79, 70, 229, 0.7)',
                        borderColor: 'rgba(79, 70, 229, 1)',
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: { 
                            display: false 
                        },
                        title: { 
                            display: true, 
                            text: 'Score Breakdown', 
                            color: '#e5e7eb', 
                            font: { 
                                size: 16,
                                weight: '600'
                            },
                            padding: {
                                top: 10,
                                bottom: 20
                            }
                        }
                    },
                    scales: {
                        x: { 
                            ticks: { 
                                color: '#e5e7eb',
                                font: { size: 12 }
                            }, 
                            grid: { 
                                color: 'rgba(55, 65, 81, 0.3)' 
                            } 
                        },
                        y: { 
                            ticks: { 
                                color: '#e5e7eb',
                                font: { size: 12 }
                            }, 
                            grid: { 
                                color: 'rgba(55, 65, 81, 0.3)' 
                            }, 
                            beginAtZero: true 
                        }
                    }
                }
            });
        }

        // Detection Details
        document.getElementById('detection-details-table').innerHTML = (reportData.detection_details || []).map(item => `
            <tr class="severity-${item.severity?.toLowerCase() || 'low'}">
                <td class="p-3 border-t border-gray-700">${item.source || 'N/A'}</td>
                <td class="p-3 border-t border-gray-700">${item.type || 'N/A'}</td>
                <td class="p-3 border-t border-gray-700">${item.description || 'N/A'}</td>
                <td class="p-3 border-t border-gray-700">${item.severity || 'N/A'}</td>
                <td class="p-3 border-t border-gray-700 text-right">${item.points || '0'}</td>
            </tr>
        `).join('');

        // YARA Matches
        document.getElementById('yara-matches').innerHTML = Array.isArray(reportData.yara_matches) && reportData.yara_matches.length > 0 ?
            reportData.yara_matches.map(match => {
                if (typeof match === 'object') {
                    return `
                        <div class="mb-4 p-4 border border-gray-700 rounded-lg">
                            <p><strong>Rule:</strong> ${match.rule || 'N/A'}</p>
                            <p><strong>Description:</strong> ${match.description || 'N/A'}</p>
                            <p><strong>Tags:</strong> ${match.tags ? match.tags.join(', ') : 'N/A'}</p>
                            ${match.strings ? `
                                <p><strong>Strings:</strong></p>
                                <div class="bg-gray-800 p-3 rounded mt-2 max-h-40 overflow-y-auto">
                                    ${match.strings.map(s => `
                                        <div class="text-sm font-mono mb-1">${s.identifier}: ${s.data}</div>
                                    `).join('')}
                                </div>
                            ` : ''}
                        </div>
                    `;
                } else {
                    return `
                        <div class="mb-4 p-4 border border-gray-700 rounded-lg">
                            <p>${match}</p>
                        </div>
                    `;
                }
            }).join('') : '<p class="text-gray-400">No YARA matches found.</p>';

        // PE Analysis
        document.getElementById('pe-analysis').innerHTML = reportData.pe_analysis && typeof reportData.pe_analysis === 'object' ?
            `${reportData.pe_analysis.sections ? `
                <h3 class="text-lg font-semibold mb-2">Sections</h3>
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    ${reportData.pe_analysis.sections.map(section => `
                        <div class="mb-4 p-4 border border-gray-700 rounded-lg">
                            <p><strong>Name:</strong> ${section.name || 'N/A'}</p>
                            <p><strong>Entropy:</strong> ${section.entropy ? section.entropy.toFixed(2) : 'N/A'}</p>
                            <p><strong>Characteristics:</strong> ${section.characteristics ? section.characteristics.join(', ') : 'N/A'}</p>
                        </div>
                    `).join('')}
                </div>
            ` : ''}` +
            `${reportData.pe_analysis.findings ? `
                <h3 class="text-lg font-semibold mb-2 mt-4">Findings</h3>
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    ${reportData.pe_analysis.findings.map(finding => `
                        <div class="mb-4 p-4 border border-gray-700 rounded-lg severity-${finding.severity || 'low'}">
                            <p><strong>Type:</strong> ${finding.type || 'N/A'}</p>
                            <p><strong>Description:</strong> ${finding.description || 'N/A'}</p>
                            <p><strong>Severity:</strong> ${finding.severity || 'N/A'}</p>
                        </div>
                    `).join('')}
                </div>
            ` : ''}` : '<p class="text-gray-400">No PE analysis data available.</p>';

        // Pepper Analysis
        const pepperSection = document.getElementById('pepper-results');
        if (reportData.pepper && typeof reportData.pepper === 'object') {
            if (reportData.pepper.error) {
                pepperSection.innerHTML = `
                    <div class="p-4 rounded-lg bg-gray-800">
                        <p class="text-red-400">Error: ${reportData.pepper.error}</p>
                        ${reportData.pepper.raw_output ? `
                            <div class="mt-3">
                                <strong>Raw Output:</strong>
                                <div class="bg-gray-800 p-3 rounded mt-2 max-h-40 overflow-y-auto">
                                    <pre class="text-sm font-mono">${reportData.pepper.raw_output}</pre>
                                </div>
                            </div>
                        ` : ''}
                    </div>
                `;
            } else if (Object.keys(reportData.pepper).length > 0) {
                const featureCategories = {
                    'Suspicious Indicators': ['susp_entrop_ratio', 'susp_name_ratio', 'susp_code_size', 'susp_dbg_ts', 'is_packed', 'n_susp_strings'],
                    'Import Information': ['imphash', 'n_exports', 'n_antidbg', 'n_antivm', 'n_susp_api'],
                    'Security Features': ['has_gs', 'has_cfg', 'has_dep', 'has_aslr', 'has_seh', 'has_tls'],
                    'Network Indicators': ['n_url', 'n_ip'],
                    'File Metadata': ['has_manifest', 'has_version', 'has_certificate'],
                    'External Services': ['susp_virustotal_ratio', 'n_yara_rules']
                };

                let pepperHTML = '';
                
                for (const [category, features] of Object.entries(featureCategories)) {
                    const categoryFeatures = features.filter(f => reportData.pepper[f] !== undefined);
                    
                    if (categoryFeatures.length > 0) {
                        pepperHTML += `
                            <div class="mb-6">
                                <h3 class="text-lg font-semibold mb-3 text-indigo-300">${category}</h3>
                                <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                                    ${categoryFeatures.map(feature => `
                                        <div class="p-3 rounded-lg pepper-feature">
                                            <strong class="text-indigo-200">${feature.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())}:</strong>
                                            <span class="ml-2 ${getPepperFeatureClass(feature, reportData.pepper[feature])}">
                                                ${reportData.pepper[feature] || 'N/A'}
                                            </span>
                                        </div>
                                    `).join('')}
                                </div>
                            </div>
                        `;
                    }
                }

                const uncategorizedFeatures = Object.keys(reportData.pepper).filter(f => 
                    !Object.values(featureCategories).flat().includes(f) && 
                    !['error', 'raw_output', 'parse_error'].includes(f)
                );

                if (uncategorizedFeatures.length > 0) {
                    pepperHTML += `
                        <div class="mb-6">
                            <h3 class="text-lg font-semibold mb-3 text-indigo-300">Additional Features</h3>
                            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                                ${uncategorizedFeatures.map(feature => `
                                    <div class="p-3 rounded-lg pepper-feature">
                                        <strong class="text-indigo-200">${feature.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())}:</strong>
                                        <span class="ml-2">${reportData.pepper[feature] || 'N/A'}</span>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                    `;
                }

                pepperSection.innerHTML = pepperHTML || '<p class="text-gray-400">No Pepper features available.</p>';
            } else {
                pepperSection.innerHTML = '<p class="text-gray-400">No Pepper analysis data available.</p>';
            }
        } else {
            pepperSection.innerHTML = `
                <div class="p-4 rounded-lg bg-gray-800">
                    <p class="text-gray-400">No Pepper analysis performed${reportData.pepper ? `: ${reportData.pepper}` : ''}.</p>
                </div>
            `;
        }

        // Pepper Text Output
        const pepperTextSection = document.getElementById('pepper-text-output');
        if (reportData.pepper_text_file) {
            // Load pepper text file content asynchronously
            fetch(reportData.pepper_text_file)
                .then(response => response.text())
                .then(text => {
                    pepperTextSection.innerHTML = `
                        <div class="bg-gray-800 p-4 rounded-lg">
                            <h3 class="text-lg font-semibold mb-3 text-indigo-300">Pepper Raw Output</h3>
                            <div class="bg-black p-4 rounded overflow-x-auto max-h-96">
                                <pre class="text-green-400 font-mono text-sm whitespace-pre-wrap">${text}</pre>
                            </div>
                            <p class="mt-3 text-sm text-gray-400">
                                File: ${reportData.pepper_text_file}
                            </p>
                        </div>
                    `;
                })
                .catch(error => {
                    pepperTextSection.innerHTML = `
                        <div class="bg-gray-800 p-4 rounded-lg">
                            <p class="text-red-400">Error loading pepper text file: ${error.message}</p>
                            <p class="text-gray-400">File path: ${reportData.pepper_text_file}</p>
                        </div>
                    `;
                });
        } else {
            pepperTextSection.innerHTML = `
                <div class="bg-gray-800 p-4 rounded-lg">
                    <p class="text-gray-400">No pepper text output available.</p>
                </div>
            `;
        }

        // CAPA Results
        document.getElementById('capa-results').innerHTML = reportData.capa_results && reportData.capa_results.interesting ?
            reportData.capa_results.interesting.map(item => `
                <div class="mb-4 p-4 border border-gray-700 rounded-lg">
                    <p><strong>Name:</strong> ${item.name || 'N/A'}</p>
                    <p><strong>Description:</strong> ${item.description || 'N/A'}</p>
                    <p><strong>Attack:</strong> ${Array.isArray(item.attack) ? item.attack.join(', ') : item.attack || 'N/A'}</p>
                    <p><strong>Count:</strong> ${item.count || 'N/A'}</p>
                </div>
            `).join('') : '<p class="text-gray-400">No CAPA results available.</p>';

        // FLOSS Results
        document.getElementById('floss-results').innerHTML = reportData.floss_results ?
            (reportData.floss_results.interesting ? 
                reportData.floss_results.interesting.map(item => `
                    <div class="mb-4 p-4 border border-gray-700 rounded-lg">
                        <p><strong>String:</strong> ${item.string || 'N/A'}</p>
                        <p><strong>Type:</strong> ${item.type || 'N/A'}</p>
                        <p><strong>Value:</strong> ${item.value || 'N/A'}</p>
                    </div>
                `).join('') : 
                (reportData.floss_results.strings ?
                    `<h3 class="text-lg font-semibold mb-2">Extracted Strings</h3>
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        ${reportData.floss_results.strings.map(str => `
                            <div class="mb-2 p-2 border border-gray-700 rounded">
                                <p class="font-mono text-sm">${str || 'N/A'}</p>
                            </div>
                        `).join('')}
                    </div>` : 
                    (reportData.floss_results.output ?
                        `<h3 class="text-lg font-semibold mb-2">FLOSS Output</h3>
                        <div class="bg-gray-800 p-3 rounded max-h-40 overflow-y-auto">
                            ${reportData.floss_results.output.map(line => `
                                <div class="mb-1">
                                    <p class="font-mono text-sm">${line || 'N/A'}</p>
                                </div>
                            `).join('')}
                        </div>` : 
                        `<p class="text-gray-400">FLOSS result: ${typeof reportData.floss_results === 'string' ? reportData.floss_results : 'No data available'}</p>`
                    )
                )
            ) : '<p class="text-gray-400">No FLOSS results available.</p>';

        // Behavioral Analysis
        document.getElementById('behavioral-results').innerHTML = reportData.behavioral ?
            (typeof reportData.behavioral === 'object' ?
                `${reportData.behavioral.processes ? 
                    `<h3 class="text-lg font-semibold mb-2">Processes</h3>
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        ${reportData.behavioral.processes.map(proc => `
                            <div class="mb-4 p-4 border border-gray-700 rounded-lg">
                                <p><strong>PID:</strong> ${proc.pid || 'N/A'}</p>
                                <p><strong>Name:</strong> ${proc.name || 'N/A'}</p>
                                <p><strong>Command Line:</strong> ${proc.cmdline ? proc.cmdline.join(' ') : 'N/A'}</p>
                            </div>
                        `).join('')}
                    </div>` : ''}` +
                `${reportData.behavioral.connections ? 
                    `<h3 class="text-lg font-semibold mb-2 mt-4">Network Connections</h3>
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        ${reportData.behavioral.connections.map(conn => `
                            <div class="mb-4 p-4 border border-gray-700 rounded-lg">
                                <p><strong>PID:</strong> ${conn.pid || 'N/A'}</p>
                                <p><strong>Remote:</strong> ${conn.remote || 'N/A'}</p>
                                <p><strong>Status:</strong> ${conn.status || 'N/A'}</p>
                            </div>
                        `).join('')}
                    </div>` : ''}` +
                `${reportData.behavioral.errors && reportData.behavioral.errors.length > 0 ?
                    `<h3 class="text-lg font-semibold mb-2 mt-4">Errors</h3>
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        ${reportData.behavioral.errors.map(error => `
                            <div class="mb-4 p-4 border border-gray-700 rounded-lg severity-high">
                                <p>${error || 'N/A'}</p>
                            </div>
                        `).join('')}
                    </div>` : ''}` +
                `${Object.keys(reportData.behavioral).length === 0 ? '<p class="text-gray-400">No behavioral data collected.</p>' : ''}`
            : `<p class="text-gray-400">Behavioral analysis: ${reportData.behavioral || 'N/A'}</p>`) : '<p class="text-gray-400">No behavioral analysis data available.</p>';

        document.getElementById('analysis-time').textContent = reportData.analysis_time || 'N/A';

        // Helper function for Pepper feature styling
        function getPepperFeatureClass(feature, value) {
            if (value === undefined || value === null || value === 'N/A') return '';
            
            const numericValue = parseFloat(value);
            if (isNaN(numericValue)) return '';
            
            if (feature.includes('susp_') || feature.includes('n_')) {
                if (numericValue > 0) return 'text-red-400 font-bold';
                return 'text-green-400';
            }
            
            if (feature.includes('has_')) {
                if (numericValue > 0) return 'text-green-400 font-bold';
                return 'text-gray-400';
            }
            
            return '';
        }
    </script>
</body>
</html>
            """

            # Generate HTML report
            with open(html_file, 'w') as f:
                html_content = html_template.replace('[ReportData]', json.dumps(self.results, indent=2))
                f.write(html_content)

            self.logger.info(f"Reports generated: JSON ({json_file}), HTML ({html_file})")
            return {'json': json_file, 'html': html_file}
        except IOError as e:
            self.logger.error(f"File I/O error generating report: {str(e)}")
            return None
        except json.JSONDecodeError as e:
            self.logger.error(f"JSON serialization error: {str(e)}")
            return None
        except Exception as e:
            self.logger.error(f"Unexpected error generating report: {str(e)}")
            return None

class ProcessMonitor:
    """Basic behavioral analysis monitor"""
    def __init__(self, file_path):
        self.file_path = file_path
        self.results = {
            'processes': [],
            'files': [],
            'connections': [],
            'errors': []
        }
        self.logger = logging.getLogger(__name__)
    
    def run(self, timeout=30):
        try:
            import psutil
            import time
            
            # Get initial state
            before_procs = {p.pid: p for p in psutil.process_iter()}
            before_files = set()
            for root, _, files in os.walk(os.path.dirname(self.file_path)):
                for file in files:
                    before_files.add(os.path.join(root, file))
            
            # Start the process
            proc = psutil.Popen(self.file_path)
            self.logger.info(f"Started process {self.file_path} with PID {proc.pid}")
            
            # Monitor for timeout
            start_time = time.time()
            while time.time() - start_time < timeout:
                if proc.poll() is not None:  # Process finished
                    self.logger.info(f"Process {proc.pid} exited with code {proc.returncode}")
                    break
                time.sleep(0.5)
            else:
                proc.terminate()
                self.results['timeout'] = True
                self.logger.warning(f"Process {proc.pid} timed out after {timeout} seconds")
            
            # Get after state
            after_procs = {p.pid: p for p in psutil.process_iter()}
            after_files = set()
            for root, _, files in os.walk(os.path.dirname(self.file_path)):
                for file in files:
                    after_files.add(os.path.join(root, file))
            
            # Find new processes
            new_pids = set(after_procs) - set(before_procs)
            for pid in new_pids:
                try:
                    p = after_procs[pid]
                    self.results['processes'].append({
                        'pid': pid,
                        'name': p.name(),
                        'cmdline': p.cmdline(),
                        'create_time': p.create_time(),
                        'status': p.status()
                    })
                    self.logger.info(f"New process detected: {p.name()} (PID: {pid})")
                except:
                    continue
            
            # Find new files
            new_files = after_files - before_files
            for file in new_files:
                try:
                    self.results['files'].append({
                        'path': file,
                        'size': os.path.getsize(file),
                        'modified': os.path.getmtime(file)
                    })
                    self.logger.info(f"New file created: {file}")
                except:
                    continue
            
            # Find network connections
            for p in after_procs.values():
                try:
                    conns = p.connections()
                    for conn in conns:
                        if conn.status == 'ESTABLISHED':
                            self.results['connections'].append({
                                'pid': p.pid,
                                'family': str(conn.family),
                                'type': str(conn.type),
                                'local': f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                                'remote': f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                                'status': conn.status
                            })
                            self.logger.warning(f"Network connection from PID {p.pid} to {conn.raddr.ip}:{conn.raddr.port}")
                except:
                    continue
        
        except ImportError:
            self.results['errors'].append("psutil not installed")
            self.logger.error("psutil not installed for behavioral analysis")
        except Exception as e:
            self.results['errors'].append(str(e))
            self.logger.error(f"Behavioral analysis error: {str(e)}")

def scan_directory(path):
    """Scan a directory recursively for malware"""
    malicious_files = []
    total_files = 0
    logger = logging.getLogger(__name__)
    
    for root, _, files in os.walk(path):
        for file in files:
            file_path = os.path.join(root, file)
            try:
                logger.info(f"Scanning {file_path}")
                analyzer = MalwareAnalyzer(file_path)
                result = analyzer.run_analysis()
                
                if result['verdict'] in ['MALICIOUS', 'HIGHLY_MALICIOUS']:
                    malicious_files.append({
                        'path': file_path,
                        'score': result['score'],
                        'verdict': result['verdict'],
                        'report': result['report_path']
                    })
                
                total_files += 1
            except Exception as e:
                logger.error(f"Error scanning {file_path}: {str(e)}")
    
    return malicious_files, total_files

def main():
    setup_logging()
    logger = logging.getLogger(__name__)
    
    parser = argparse.ArgumentParser(
        description='Advanced Malware Analysis Tool - Detect malicious files')
    parser.add_argument('path', help='File or directory to analyze')
    parser.add_argument('-o', '--output', help='Output directory for reports', default=CONFIG['REPORT_DIR'])
    parser.add_argument('-t', '--threshold', type=int, help='Malicious score threshold', default=CONFIG['THRESHOLD_SCORE'])
    parser.add_argument('--no-color', help='Disable colored output', action='store_true')
    args = parser.parse_args()
    
    # Update config from arguments
    CONFIG['REPORT_DIR'] = args.output
    CONFIG['THRESHOLD_SCORE'] = args.threshold
    CONFIG['COLOR_OUTPUT'] = not args.no_color
    
    if os.path.isdir(args.path):
        logger.info(f"Scanning directory: {args.path}")
        malicious_files, total_files = scan_directory(args.path)
        
        if malicious_files:
            print("\n[!] Malicious Files Detected:")
            table = PrettyTable()
            table.field_names = ["Verdict", "Score", "Path", "Report"]
            table.align["Path"] = "l"
            table.align["Report"] = "l"
            
            for mal in malicious_files:
                table.add_row([mal['verdict'], mal['score'], mal['path'], mal['report']])
            
            print(table)
            print(f"\nTotal files scanned: {total_files}")
            print(f"Malicious files found: {len(malicious_files)}")
        else:
            print(f"\n[+] No malicious files found in {total_files} scanned files")
    elif os.path.isfile(args.path):
        analyzer = MalwareAnalyzer(args.path)
        result = analyzer.run_analysis()
        
        if result['verdict'] in ['MALICIOUS', 'HIGHLY_MALICIOUS']:
            sys.exit(2)
        elif result['verdict'] == 'SUSPICIOUS':
            sys.exit(1)
        else:
            sys.exit(0)
    else:
        logger.error(f"Path does not exist: {args.path}")
        print(f"Error: {args.path} does not exist")
        sys.exit(1)

if __name__ == '__main__':
    main()
