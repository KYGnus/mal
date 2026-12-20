# KYGnusAV

### Open-Source Malware Analysis & File Security Platform

KYGnusAV is a Python-based malware analysis application designed to inspect suspicious files, extract security indicators, analyze executable structures, and combine results from multiple security tools in one interface.

It brings together static file analysis, signature-based detection, YARA rules, executable inspection, string extraction, and threat-analysis utilities to help security researchers and system administrators investigate potentially malicious files.


![image1](./screenshots/1.png)
![image2](./screenshots/1.png)
![image3](./screenshots/1.png)
![image4](./screenshots/1.png)


**Analyze files. Extract indicators. Understand suspicious behavior.**

---

## Overview

KYGnusAV provides a centralized environment for examining potentially malicious files without requiring analysts to run every security utility separately.

The application combines multiple analysis techniques to provide information about:

- File structure and format.
- Cryptographic and fuzzy hashes.
- Suspicious strings, URLs, domains, and IP addresses.
- Executable imports and potentially suspicious API references.
- YARA rule matches.
- Malware signatures.
- Embedded files and executable content.
- Static analysis indicators.
- Extracted strings and potential indicators of compromise (IOCs).

The objective is to make file investigation more accessible, organized, and reproducible.

> **Important:** KYGnusAV is an analysis and investigation tool. A detection or suspicious indicator does not automatically prove that a file is malicious.

---

## Features

### 1. File Identification

Identify the actual format and characteristics of uploaded files.

- File type identification.
- MIME and file signature inspection.
- File size and metadata.
- Executable format identification.
- Magic-byte inspection.
- File structure information.

Supported file formats depend on the analysis modules and external tools available in the installation.

### 2. Cryptographic Hashing

Generate file fingerprints for identification, integrity checking, and threat intelligence research.

Supported hashes include:

| Algorithm | Purpose |
|---|---|
| MD5 | Legacy file identification |
| SHA-1 | File fingerprinting |
| SHA-256 | Common security identification |
| SHA-512 | Extended cryptographic fingerprint |
| ssdeep | Context-triggered piecewise fuzzy hashing |
| TLSH | Locality-sensitive fuzzy hashing |

Hash results can be used for comparing samples and searching external threat intelligence databases.

### 3. String Extraction & IOC Discovery

Extract readable strings from suspicious files and search for potentially relevant security indicators.

The analysis can identify:

- URLs and domains.
- IPv4 addresses.
- File paths.
- Registry-related references.
- Suspicious command-line arguments.
- Persistence-related strings.
- Windows system utilities and LOLBins.
- Potential injection-related references.
- Packer and obfuscation-related strings.

IOC extraction is based on patterns and heuristics. Extracted indicators require contextual investigation before being treated as evidence of malicious activity.

### 4. YARA Analysis

KYGnusAV integrates YARA-based detection using custom and external rule collections.

YARA rules can help identify:

- Known malware patterns.
- Suspicious executable structures.
- Embedded signatures.
- Malware family indicators.
- Recognizable code and data patterns.

The application can use local rule collections, including:

- `malware_rules.yar`
- `rules/`
- `signatures/`
- Other configured YARA rule directories.

Rule names and matches are reported as analysis findings. A rule match alone does not establish a definitive malware-family attribution.

### 5. PE File Analysis

Portable Executable (PE) inspection helps investigate Windows executables and libraries.

The PE analysis module examines:

- Architecture and machine type.
- Entry point.
- Image base.
- Subsystem.
- Compilation timestamp.
- Import and export information.
- Imported DLLs and APIs.
- Section names and permissions.
- Section entropy.
- TLS callbacks.
- Authenticode signature presence.
- Import hash (imphash).

Potentially suspicious API categories include:

- Network communication.
- Process execution.
- Registry operations.
- Persistence mechanisms.
- Process manipulation.
- Memory operations.
- Debugging and anti-analysis references.
- Dynamic API resolution.

These are static indicators. Imported APIs do not prove that the application actually executes the corresponding behavior.

### 6. ClamAV Integration

KYGnusAV can use ClamAV for signature-based malware scanning.

The scanner can provide:

- Malware signature matches.
- File scanning results.
- Scan status.
- Detection names when available.

ClamAV results depend on the installed engine and signature database.

### 7. Linux Malware Detect Integration

When installed, Linux Malware Detect (LMD / Maldet) can be used as an additional scanning engine.

Its results are presented separately from other analysis modules.

The application should distinguish between:

- Successful scan with detections.
- Successful scan without detections.
- Scan failure.
- Timeout.
- Unavailable scanner.

A failed scan must never be interpreted as a clean result.

### 8. Magika File Classification

KYGnusAV can use Google's Magika for file-type identification.

Magika provides machine-learning-based file classification and can help identify file formats when extensions are misleading or unreliable.

### 9. FLOSS String Analysis

FLOSS (FireEye Labs Obfuscated String Solver) can be used to extract strings from supported executable samples.

It can help investigate:

- Static strings.
- Stack strings.
- Tight strings.
- Decoded strings.

FLOSS results can provide additional context when ordinary string extraction is insufficient.

### 10. CAPA Capability Analysis

KYGnusAV integrates CAPA for identifying capabilities in supported executable files.

CAPA can help identify patterns associated with capabilities such as:

- Process manipulation.
- Network communication.
- File operations.
- Persistence.
- Memory operations.
- Cryptographic operations.

CAPA analysis may take considerable time on large or complex samples. Timeouts and incomplete results should be reported as such, not as clean results.

### 11. Embedded Content Inspection

Binwalk can be used to inspect files for embedded signatures and potentially embedded content.

This can help investigate:

- Embedded executable signatures.
- Recognizable file structures.
- Embedded archives.
- Firmware-related content.
- Other recognizable binary signatures.

A detected signature does not necessarily mean a valid embedded file exists. Offsets and extracted content should be examined separately.

### 12. Additional Analysis Tools

Depending on the installed environment and supported file type, KYGnusAV can integrate additional utilities such as:

- LIEF — executable format parsing.
- Detect It Easy (DIE) — executable identification.
- oletools — Microsoft Office document inspection.
- PDF analysis utilities.
- YARA and other configured analysis modules.

Unavailable or unsupported tools are reported separately.

---

## Analysis Workflow

KYGnusAV follows a modular analysis workflow.

```text
                  File Upload
                       |
                       v
                File Identification
                       |
                       v
                Cryptographic Hashes
                       |
                       v
             File Format Classification
                       |
             +---------+---------+
             |                   |
             v                   v
       String Extraction     File Inspection
             |                   |
             v                   v
         IOC Discovery       PE Analysis
             |                   |
             +---------+---------+
                       |
                       v
               Detection Engines
                       |
          +------------+------------+
          |            |            |
          v            v            v
         YARA        ClamAV        Maldet
          |            |            |
          +------------+------------+
                       |
                       v
              Advanced Analysis
                       |
             +---------+---------+
             |                   |
             v                   v
            CAPA                FLOSS
             |                   |
             +---------+---------+
                       |
                       v
             Results & Investigation
```

Not every tool runs against every file. The analysis pipeline depends on the file format, available utilities, configuration, and execution limits.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application logic and analysis orchestration |
| Flask | Web application framework |
| PyInstaller | Standalone application packaging |
| YARA | Rule-based pattern detection |
| ClamAV | Signature-based malware scanning |
| Linux Malware Detect | Additional malware scanning |
| CAPA | Executable capability analysis |
| FLOSS | Obfuscated string extraction |
| Magika | File classification |
| LIEF | Executable format inspection |
| pefile | PE file parsing |
| ssdeep | Fuzzy hashing |
| TLSH | Similarity hashing |
| Binwalk | Embedded signature inspection |
| Hugging Face Transformers | Optional machine-learning components |

The availability of individual components depends on the selected installation and build configuration.

---

## Installation

### Option 1: Download a Release

Download the latest available build from the GitHub Releases page:

**[KYGnusAV Releases](https://github.com/KYGnus/iocman/releases)**

For a Linux x86-64 PyInstaller one-folder release:

1. Download the archive.
2. Extract the archive.
3. Open the extracted directory.
4. Run the application.

Example:

```bash
unzip KYGnusAV-1.0.0-linux-x86_64.zip

cd KYGnusAV

./KYGnusAV
```

The complete application directory must be preserved. Do not copy only the executable from a PyInstaller one-folder distribution.

**Note:** A packaged application may still require compatible system libraries and external utilities. Check the release notes for the actual dependencies of each release.

### Option 2: Run from Source

Clone the repository:

```bash
git clone https://github.com/KYGnus/iocman.git

cd iocman
```

Create a virtual environment:

```bash
python3 -m venv venv

source venv/bin/activate
```

Upgrade the Python packaging tools:

```bash
python -m pip install --upgrade pip setuptools wheel
```

Install the Python dependencies:

```bash
pip install flask pefile yara-python requests lief
pip install ssdeep python-tlsh magika
pip install transformers
```

Install PyTorch if your configured machine-learning components require it:

```bash
pip install torch
```

Additional dependencies may be required by individual modules.

Install system utilities on Debian-based distributions:

```bash
sudo apt update

sudo apt install -y \
    yara \
    clamav \
    clamav-daemon \
    binwalk \
    file \
    build-essential \
    libffi-dev \
    libmagic1
```

Install CAPA and FLOSS separately if they are not already available in your environment. Follow their respective upstream installation instructions.

Check available tools:

```bash
python check-tools.py
```

Start the application using its configured entry point:

```bash
python webGUI.py
```

If your checkout uses a different application entry point, use the corresponding startup command.

---

## Building a Standalone Linux Application

KYGnusAV supports packaging with PyInstaller.

Activate the development environment:

```bash
source venv/bin/activate
```

Install PyInstaller:

```bash
python -m pip install pyinstaller
```

Build using the project specification:

```bash
python -m PyInstaller --clean KYGnusAV.spec
```

The packaged application should be generated in:

```text
dist/
└── KYGnusAV/
    ├── KYGnusAV
    ├── _internal/
    └── ...
```

Run the packaged application:

```bash
./dist/KYGnusAV/KYGnusAV
```

To distribute the application, archive the entire `dist/KYGnusAV/` directory.

```bash
cd dist

zip -r KYGnusAV-linux-x86_64.zip KYGnusAV
```

**Packaging considerations:**

- PyInstaller does not automatically bundle every external system utility.
- External tools must be packaged with their required dependencies or documented as system requirements.
- Application paths must not depend on the developer's local virtual environment.
- Linux shared-library compatibility must be considered.
- Test the release on a clean system before publishing it.

---

## Project Structure

The project is organized around the main application, analysis utilities, rule collections, and supporting modules.

```text
iocman/
│
├── webGUI.py
├── analyzer.py
├── mal.py
├── malware_scanner.py
├── malware_yara_rules.py
├── malware_rules.yar
├── check-tools.py
├── download_models.py
│
├── analyzer/
│   └── ...
│
├── modules/
│   └── ...
│
├── rules/
│   └── ...
│
├── signatures/
│   └── ...
│
├── capa-rules/
│   └── ...
│
├── models/
│   └── ...
│
├── KYGnusAV.spec
├── README.md
└── ...
```

The exact directory contents may change between releases.

---

## Security & Privacy

KYGnusAV is intended to support local file investigation.

When operating locally, files can be analyzed using installed tools without requiring them to be uploaded to a third-party scanning service.

However, privacy depends on the configuration and enabled modules.

Before analyzing sensitive files:

- Review enabled external services and integrations.
- Check whether any module submits hashes or samples to remote services.
- Avoid uploading confidential files to public threat intelligence platforms.
- Use isolated environments for suspicious samples.
- Do not execute suspicious files on your primary workstation.
- Keep malware signatures and analysis rules updated.
- Restrict access to uploaded samples and generated reports.
- Remove temporary samples when they are no longer needed.

### Safe Analysis Environment

For potentially malicious samples, use a dedicated virtual machine or isolated analysis environment.

Recommended precautions:

- Disable shared folders where possible.
- Avoid shared clipboard functionality.
- Restrict network connectivity.
- Use snapshots before analysis.
- Avoid running samples directly.
- Keep the host operating system and analysis environment separate.

KYGnusAV performs static analysis where supported. This does not guarantee that every file is safe or that every malicious behavior can be detected.

---

## Understanding Results

KYGnusAV combines findings from multiple analysis tools. Results should be interpreted in context.

| Result | Meaning |
|---|---|
| Clean | No detection was reported by that particular tool |
| Suspicious | One or more indicators require investigation |
| Detection | A security engine or rule reported a match |
| Unknown | The result could not be determined |
| Error | The analysis module failed |
| Timeout | The analysis did not complete within its configured limit |
| Unsupported | The selected tool does not support the file type |

### Important Detection Principles

A file may contain suspicious strings or imported APIs without being malicious.

Similarly:

- A YARA match is not always a confirmed malware detection.
- High entropy does not automatically mean encryption or packing.
- A digital signature being present does not prove that the file is trustworthy.
- A clean antivirus result does not guarantee that a file is safe.
- An unavailable analysis tool must not be interpreted as a successful clean scan.

KYGnusAV findings should be used as investigative evidence, not as a substitute for expert analysis.

---

## Limitations

KYGnusAV is an evolving project.

Current analysis capabilities depend on the available tools, rules, signatures, and supported file formats.

Known considerations include:

- Some analysis engines require separate installation.
- Large executable files may take considerable time to analyze.
- CAPA and FLOSS may require additional resources.
- Machine-learning components may require model downloads.
- Some file formats have specialized analysis requirements.
- Static analysis cannot reliably reveal every runtime behavior.
- Results from heuristic rules may contain false positives.
- Tool versions and signature databases affect detection results.

---

## Roadmap

Potential areas of development include:

- [ ] Improved analysis result correlation.
- [ ] Unified IOC extraction and export.
- [ ] JSON and HTML investigation reports.
- [ ] Improved detection confidence and severity classification.
- [ ] Better CAPA and FLOSS execution management.
- [ ] Portable external-tool management.
- [ ] Improved analysis history.
- [ ] Additional file format support.
- [ ] Local machine-learning analysis.
- [ ] Improved YARA rule management.
- [ ] Debian package distribution.
- [ ] AppImage distribution.
- [ ] Improved sandbox integration.

Roadmap items are development goals and do not necessarily represent implemented features.

---

## Contributing

Contributions, bug reports, suggestions, and security improvements are welcome.

You can contribute by:

- Reporting bugs.
- Improving analysis modules.
- Adding or improving detection rules.
- Improving file format support.
- Optimizing performance.
- Improving documentation.
- Testing on different Linux distributions.
- Improving packaging and dependency management.

### Contribution Workflow

1. Fork the repository.
2. Create a feature branch.
3. Implement your changes.
4. Test the affected modules.
5. Commit your changes.
6. Submit a pull request.

Example:

```bash
git checkout -b feature/new-analysis-module

git add .

git commit -m "feat: add new analysis module"

git push origin feature/new-analysis-module
```

Please avoid submitting real malware samples, confidential information, or sensitive user data in public issues and pull requests.

---

## Disclaimer

KYGnusAV is provided for educational, defensive cybersecurity, malware research, and authorized security analysis purposes.

The software is provided "as is", without warranties of any kind.

The developer is not responsible for damage, data loss, system compromise, or other consequences resulting from improper use of the application or analysis of malicious files.

Users are responsible for ensuring that their analysis activities comply with applicable laws and that they have authorization to examine the files and systems involved.

---

## Project Information

**Project:** KYGnusAV  
**Developer:** KYGnus  
**Category:** Cybersecurity / Malware Analysis  
**Platform:** Linux  
**Primary Language:** Python  
**Interface:** Flask-based application  
**Packaging:** PyInstaller

### Links

- GitHub: https://github.com/KYGnus
- KYGnus: https://kygnus.github.io/
- Docker Hub: https://hub.docker.com/u/kygnus
- Telegram: https://t.me/KYGnus
- Contact: kygnus.co@proton.me

---

## KYGnus

KYGnus develops open-source software and practical technology solutions with an emphasis on transparency, software freedom, and responsible engineering.

**Open minds, green solutions.**

**KYGnus — We innovate with transparency, we care for the Earth.**
