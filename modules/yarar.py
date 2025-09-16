import yara
import os
import sys
from . import colors
import string
import logging

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Returns the absolute path to yara rules relative to the main module
def get_yara(path):
    root_dir = os.path.dirname(sys.modules['__main__'].__file__)
    return os.path.join(root_dir, 'rules', path)

def get(malware, csv):
    print((colors.WHITE + "\n------------------------------- {0:^13}{1:3}".format(
        "YARA RULES", " -------------------------------") + colors.DEFAULT))
    
    # Compile all your yara rules under namespaces
    rule_files = {
        'AntiVM/DB': 'Antidebug_AntiVM_index.yar',
        'Crypto': 'Crypto_index.yar',
        'CVE': 'CVE_Rules_index.yar',
        'Exploit': 'Exploit-Kits_index.yar',
        'Document': 'Malicious_Documents_index.yar',
        'Malware': 'malware_index.yar',
        'Packers': 'Packers_index.yar',
        'Webshell': 'Webshells_index.yar'
    }

    valid_rule_paths = {}
    for namespace, filename in rule_files.items():
        rule_path = get_yara(filename)
        if os.path.exists(rule_path):
            valid_rule_paths[namespace] = rule_path
        else:
            logger.warning(f"YARA rule file not found: {rule_path}. Skipping {namespace} rules.")

    if not valid_rule_paths:
        logger.error("No valid YARA rule files found. Skipping YARA analysis.")
        csv.write("n_yara_rules,0")
        print((colors.RED + "[X] No YARA rules available" + colors.DEFAULT))
        return

    try:
        rules = yara.compile(filepaths=valid_rule_paths)
    except yara.Error as e:
        logger.error(f"Failed to compile YARA rules: {str(e)}")
        csv.write("n_yara_rules,0")
        print((colors.RED + "[X] Failed to compile YARA rules: " + str(e) + colors.DEFAULT))
        return

    strings_list = []
    format_str = "{:<35} {:<15} {:<12}"

    with open(malware, 'rb') as f:
        matches = rules.match(data=f.read())

    if matches:
        for match in matches:
            print((colors.YELLOW + str(match.rule) + colors.DEFAULT))
            print((colors.WHITE + "\tType: " + colors.RED + str(match.namespace)))
            print((colors.WHITE + "\tTags: " + colors.DEFAULT + ("".join(match.tags) if match.tags else "None")))
            print((colors.WHITE + "\tMeta:"))
            print((colors.WHITE + "\t\tDate: " + colors.DEFAULT + str(match.meta.get('date'))))
            print((colors.WHITE + "\t\tVersion: " + colors.DEFAULT + str(match.meta.get('version'))))
            print((colors.WHITE + "\t\tDescription: " + colors.DEFAULT + str(match.meta.get('description'))))
            print((colors.WHITE + "\t\tAuthor: " + colors.DEFAULT + str(match.meta.get('author'))))

            if not match.strings:
                print((colors.WHITE + "\tStrings: " + colors.DEFAULT + "None"))
            else:
                for s in match.strings:
                    matched_bytes = None
                    if hasattr(s, 'data'):
                        matched_bytes = s.data
                    elif hasattr(s, 'match'):
                        matched_bytes = s.match
                    else:
                        matched_bytes = str(s).encode('utf-8')

                    matched_str = matched_bytes.decode('utf-8', errors='replace')
                    strings_list.append(matched_str)

                print((colors.WHITE + "\tStrings:"))
                non_printable_count = 0
                for unique_str in sorted(set(strings_list)):
                    if all(c in string.printable for c in unique_str):
                        print("\t\t" + format_str.format(
                            unique_str,
                            colors.WHITE + "| Occurrences:" + colors.DEFAULT,
                            str(strings_list.count(unique_str))
                        ))
                    else:
                        non_printable_count += 1

                if non_printable_count > 0:
                    print("\t\t[X] " + str(non_printable_count) + " string(s) not printable")
                
                strings_list.clear()  # clear list for next rule

            print("\n")
        
        csv.write(f"n_yara_rules,{len(matches)}")
    else:
        print((colors.RED + "[X] No matches found" + colors.DEFAULT))
        csv.write("n_yara_rules,0")
