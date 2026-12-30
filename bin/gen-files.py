import yaml
import os
from datetime import date
import hashlib
import argparse
import re

path_to_yml = "../yaml"
path_to_yml = os.path.join(os.path.dirname(os.path.realpath(__file__)), path_to_yml)

def yield_next_rule_file_path(path_to_yml: str) -> str:
        for root, dirs, files in os.walk(path_to_yml):
            dirs.sort()
            for file in sorted(files):
                if file.endswith(".yaml"):
                    yield os.path.join(root, file)

def get_yaml_part(file_path: str, part_name: str):
        yaml_dicts = get_yaml(file_path)
        for yaml_part in yaml_dicts:
            if part_name in yaml_part.keys():
                return yaml_part[part_name]
        return None

def get_yaml(file_path: str) -> dict:
    data = []
    with open(file_path, encoding='utf-8') as f:
        yaml_parts = yaml.safe_load_all(f)
        for part in yaml_parts:
            data.append(part)
    return data

def gen_names_list():
    """
        Generates list of bootloader names
    """
    names_list = []
    for file in yield_next_rule_file_path(path_to_yml):
        category = get_yaml_part(file_path=file, part_name="Category")
        bootloader_name = get_yaml_part(file_path=file, part_name="Tags")[0]
        if category != "Revoked Bootloaders":
            if bootloader_name:
                names_list.append(bootloader_name)
    
    # Remove leading and trailing spaces as well as any duplicates
    names_list = list(set([i.lstrip().strip().lower() for i in names_list]))

    return names_list

def normalize_digest_list(values, length):
    """Exclude absent values and reject accidental algorithm mixing."""
    normalized = set()
    for value in values:
        if value in (None, '', '-'):
            continue
        if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{' + str(length) + '}', value.strip()):
            raise ValueError(f'Invalid digest in {length}-hex hash export')
        normalized.add(value.strip().lower())
    return sorted(normalized)


def _gen_digest_lists(category_, authenticode=False):
    buckets = {key: [] for key in ('MD5', 'SHA1', 'SHA256')}
    for file in yield_next_rule_file_path(path_to_yml):
        for doc in get_yaml(file):
            if doc.get('Category', '').lower() != category_.lower():
                continue
            for sample in doc.get('KnownVulnerableSamples', []):
                hashes = sample.get('Authentihash', {}) if authenticode else sample
                for key in buckets:
                    buckets[key].append(hashes.get(key))
    return tuple(normalize_digest_list(buckets[k], n) for k, n in (('MD5', 32), ('SHA1', 40), ('SHA256', 64)))


def gen_hashes_lists(category_):
    return _gen_digest_lists(category_)


def gen_authentihash_lists(category_):
    return _gen_digest_lists(category_, authenticode=True)


def gen_hashes_files(md5_list, sha1_list, sha256_list, name):
    directory = 'detections/hashes'
    os.makedirs(directory, exist_ok=True)
    all_hashes = sorted(set(md5_list + sha1_list + sha256_list))
    for extension, digests in (('md5', md5_list), ('sha1', sha1_list), ('sha256', sha256_list), ('all', all_hashes)):
        outfile = os.path.join(directory, f'{name}.{extension}')
        if digests:
            with open(outfile, 'w', encoding='utf-8') as out:
                out.write('\n'.join(digests) + '\n')
        elif os.path.exists(outfile):
            os.remove(outfile)


def gen_authentihash_file(md5s, sha1s, sha256s, name):
    gen_hashes_files(md5s, sha1s, sha256s, name)


def gen_sysmon_bootloader_load_config(md5_list, sha1_list, sha256_list, name, rule_group_name):
    """
        Generates sysmon bootloader load configuration
    """
    directory = 'detections/sysmon/'
    os.makedirs(directory, exist_ok=True)  # Create the directory if it doesn't exist

    with open(f"detections/sysmon/{name}.xml", "w") as f:
        f.write("<Sysmon schemaversion=\"4.30\">\n")
        f.write("	<EventFiltering>\n")
        f.write("		<RuleGroup name=\"%s\" groupRelation=\"or\">\n" % rule_group_name)
        f.write("			<bootloaderLoad onmatch=\"include\">\n")

        if md5_list:
            for i in md5_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">MD5=" + i + "</Hashes>\n")
        
        if sha1_list:
            for i in sha1_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">SHA1=" + i + "</Hashes>\n")
        
        if sha256_list:
            for i in sha256_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">SHA256=" + i + "</Hashes>\n")

        f.write("			</bootloaderLoad>\n")
        f.write("		</RuleGroup>\n")
        f.write("	</EventFiltering>\n")
        f.write("</Sysmon>\n")

def gen_sysmon_block_config(md5_list, sha1_list, sha256_list, name, rule_group_name):
    """
        Generates sysmon blocking configuration
    """
    with open(f"detections/sysmon/{name}.xml", "w") as f:
        f.write("<Sysmon schemaversion=\"4.82\">\n")
        f.write("	<EventFiltering>\n")
        f.write("		<RuleGroup name=\"%s\" groupRelation=\"or\">\n" % rule_group_name)
        f.write("			<FileBlockExecutable onmatch=\"include\">\n")

        if md5_list:
            for i in md5_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">MD5=" + i + "</Hashes>\n")
        
        if sha1_list:
            for i in sha1_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">SHA1=" + i + "</Hashes>\n")
        
        if sha256_list:
            for i in sha256_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">SHA256=" + i + "</Hashes>\n")

        f.write("			</FileBlockExecutable>\n")
        f.write("		</RuleGroup>\n")
        f.write("	</EventFiltering>\n")
        f.write("</Sysmon>\n")

def gen_sysmon_exe_detect_config(md5_list, sha1_list, sha256_list, name, rule_group_name):
    """
        Generates sysmon executable detection configuration
    """
    with open(f"detections/sysmon/{name}.xml", "w") as f:
        f.write("<Sysmon schemaversion=\"4.82\">\n")
        f.write("	<EventFiltering>\n")
        f.write("		<RuleGroup name=\"%s\" groupRelation=\"or\">\n" % rule_group_name)
        f.write("			<FileExecutableDetected onmatch=\"include\">\n")

        if md5_list:
            for i in md5_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">MD5=" + i + "</Hashes>\n")
        
        if sha1_list:
            for i in sha1_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">SHA1=" + i + "</Hashes>\n")
        
        if sha256_list:
            for i in sha256_list:
                if i != "-":
                    f.write("                <Hashes condition=\"contains\">SHA256=" + i + "</Hashes>\n")

        f.write("			</FileExecutableDetected>\n")
        f.write("		</RuleGroup>\n")
        f.write("	</EventFiltering>\n")
        f.write("</Sysmon>\n")

def gen_sigma_rule_hashes(md5_list, sha1_list, sha256_list, name, uuid, title, description):
    """
        Generates bootloaderLoad SIGMA rule based on bootloader hashes
    """
    directory = 'detections/sigma/'
    os.makedirs(directory, exist_ok=True)  # Create the directory if it doesn't exist
    if md5_list or sha1_list or sha256_list:
        with open(f"detections/sigma/{name}.yml", "w") as f:
            f.write(f"title: {title}\n")
            f.write(f"id: {uuid}\n")
            f.write("status: experimental\n")
            f.write(f"description: {description}\n")
            f.write("references:\n")
            f.write("    - https://bootloaders.io/\n")
            f.write("author: Nasreddine Bencherchali (Nextron Systems)\n")
            f.write("date: 2022/08/18\n")
            f.write("modified: " + date.today().strftime('%Y/%m/%d') + "\n")
            f.write("tags:\n")
            f.write("    - attack.privilege_escalation\n")
            f.write("    - attack.t1543.003\n")
            f.write("    - attack.t1068\n")
            f.write("logsource:\n")
            f.write("    product: windows\n")
            f.write("    category: bootloader_load\n")
            f.write("detection:\n")
            f.write("    selection_sysmon:\n")
            f.write("        Hashes|contains:\n")

            if md5_list:
                for i in md5_list:
                    f.write("            - 'MD5=" + i + "'\n")
            
            if sha1_list:
                for i in sha1_list:
                    f.write("            - 'SHA1=" + i + "'\n")
            
            if sha256_list:
                for i in sha256_list:
                    f.write("            - 'SHA256=" + i + "'\n")
            
            f.write("    selection_other:\n")

            if md5_list:
                f.write("        - md5:\n")
                for i in md5_list:
                    f.write("            - '" + i + "'\n")
            
            if sha1_list:
                f.write("        - sha1:\n")
                for i in sha1_list:
                    f.write("            - '" + i + "'\n")
            
            if sha256_list:
                f.write("        - sha256:\n")
                for i in sha256_list:
                    f.write("            - '" + i + "'\n")

            f.write("    condition: 1 of selection_*\n")
            f.write("falsepositives:\n")
            f.write("    - Unknown\n")
            f.write("level: high\n")

def gen_sigma_rule_names(names_list):
    """
        Generates bootloaderLoad SIGMA rule based on bootloader names
    """
    if names_list:
        with open("detections/sigma/bootloader_load_win_vuln_bootloaders_names.yml", "w") as f:
            f.write("title: Vulnerable bootloader Load By Name\n")
            f.write("id: c316eac1-f3d8-42da-ad1c-66dcec5ca787\n")
            f.write("related:\n")
            f.write("    - id: 7aaaf4b8-e47c-4295-92ee-6ed40a6f60c8\n")
            f.write("      type: derived\n")
            f.write("status: experimental\n")
            f.write("description: Detects the load of known vulnerable bootloaders via their names only.\n")
            f.write("references:\n")
            f.write("    - https://bootloaders.io/\n")
            f.write("author: Nasreddine Bencherchali (Nextron Systems)\n")
            f.write("date: 2022/10/03\n")
            f.write("modified: " + date.today().strftime('%Y/%m/%d') + "\n")
            f.write("tags:\n")
            f.write("    - attack.privilege_escalation\n")
            f.write("    - attack.t1543.003\n")
            f.write("    - attack.t1068\n")
            f.write("logsource:\n")
            f.write("    product: windows\n")
            f.write("    category: bootloader_load\n")
            f.write("detection:\n")
            f.write("    selection:\n")
            f.write("        ImageLoaded|endswith:\n")

            for i in names_list:
                f.write("            - '\\" + i + "'\n")
        
            f.write("    condition: selection\n")
            f.write("falsepositives:\n")
            f.write("    - False positives may occur if one of the vulnerable bootloader names mentioned above didn't change its name between versions. So always make sure that the bootloader being loaded is the legitimate one and the non vulnerable version.\n")
            f.write("    - If you experience a lot of FP you could comment the bootloader name or its exact known legitimate location (when possible)\n")
            f.write("level: low\n")

def gen_clamav_hash_list():
    """
    Generates ClamAV hash list in the format sha256_hash:filesize:signature_name.
    """
    bootloaders_path = 'bootloaders/' 
    output_dir = 'detections/av/'
    os.makedirs(output_dir, exist_ok=True)  # Create the directory if it doesn't exist
    hdb_file = os.path.join(output_dir, 'Bootloaders.hdb')

    
    with open(hdb_file, 'w') as hdb:
        for root, _, files in os.walk(bootloaders_path):
            for file in files:
                if file.endswith('.bin'):
                    full_path = os.path.join(root, file)
                    with open(full_path, 'rb') as f:
                        data = f.read()
                        sha256_hash = hashlib.sha256(data).hexdigest()
                        filesize = os.path.getsize(full_path)
                        hdb.write(f'{sha256_hash}:{filesize}:{file}\n')

if __name__ == "__main__":
    
    parser = argparse.ArgumentParser(description="Generate local review metadata and hash artifacts")
    parser.add_argument("--metadata-only", action="store_true", help="Skip legacy binary-derived and Sysmon/Sigma artifacts")
    args = parser.parse_args()

    print("[+] Generating hash lists...")
    md5_list_boots, sha1_list_boots, sha256_list_boots = gen_hashes_lists("Revoked Bootloaders")
    md5_list_malicious, sha1_list_malicious, sha256_list_malicious = gen_hashes_lists("malicious")
    md5_list_vulnerable, sha1_list_vulnerable, sha256_list_vulnerable = gen_hashes_lists("vulnerable bootloader")

    print("[+] Generating authentihash lists...")
    authentihash_md5_list_boots, authentihash_sha1_list_boots, authentihash_sha256_list_boots = gen_authentihash_lists("Revoked Bootloaders")
    authentihash_md5_list_malicious, authentihash_sha1_list_malicious, authentihash_sha256_list_malicious = gen_authentihash_lists("malicious")
    authentihash_md5_list_vulnerable, authentihash_sha1_list_vulnerable, authentihash_sha256_list_vulnerable = gen_authentihash_lists("vulnerable bootloader")

    names_list = gen_names_list()

    print("[+] Generating hash samples...")
    # samples
    gen_hashes_files(md5_list_boots, sha1_list_boots, sha256_list_boots, "samples_boots")
    gen_hashes_files(md5_list_vulnerable, sha1_list_vulnerable, sha256_list_vulnerable, "samples_vulnerable")
    gen_hashes_files(md5_list_malicious, sha1_list_malicious, sha256_list_malicious, "samples_malicious")
    if not args.metadata_only:
        gen_clamav_hash_list()

    print("[+] Generating authentihash samples...")
    # authentihash_samples
    gen_authentihash_file(authentihash_md5_list_boots, authentihash_sha1_list_boots, authentihash_sha256_list_boots, "authentihash_samples_boots")
    gen_authentihash_file(authentihash_md5_list_vulnerable, authentihash_sha1_list_vulnerable, authentihash_sha256_list_vulnerable, "authentihash_samples_vulnerable")
    gen_authentihash_file(authentihash_md5_list_malicious, authentihash_sha1_list_malicious, authentihash_sha256_list_malicious, "authentihash_samples_malicious")
    
    if args.metadata_only:
        raise SystemExit(0)

    print("[+] Generating Sysmon configurations...")
    # sysmon_config_vulnerable_hashes
    gen_sysmon_bootloader_load_config(md5_list_vulnerable, sha1_list_vulnerable, sha256_list_vulnerable, "sysmon_config_vulnerable_hashes", "Vulnerable bootloader Load")
    gen_sysmon_bootloader_load_config(md5_list_malicious, sha1_list_malicious, sha256_list_malicious, "sysmon_config_malicious_hashes", "Malicious bootloader Load")
    
    # sysmon_config_vulnerable_hashes_block
    gen_sysmon_block_config(md5_list_vulnerable, sha1_list_vulnerable, sha256_list_vulnerable, "sysmon_config_vulnerable_hashes_block", "Vulnerable bootloader Blocked")
    gen_sysmon_block_config(md5_list_malicious, sha1_list_malicious, sha256_list_malicious, "sysmon_config_malicious_hashes_block", "Malicious bootloader Blocked")

   # sysmon_config_vulnerable_hashes_exe_detect
    gen_sysmon_exe_detect_config(md5_list_vulnerable, sha1_list_vulnerable, sha256_list_vulnerable, "sysmon_config_vulnerable_hashes_exe_detect", "Vulnerable bootloader Drop Detected")
    gen_sysmon_exe_detect_config(md5_list_malicious, sha1_list_malicious, sha256_list_malicious, "sysmon_config_malicious_hashes_exe_detect", "Malicious bootloader Drop Detected")
    
    print("[+] Generating Sigma rules...")
    # bootloader_load_win_vuln_bootloaders
    gen_sigma_rule_hashes(md5_list_vulnerable, sha1_list_vulnerable, sha256_list_vulnerable, "bootloader_load_win_vuln_bootloaders", "7aaaf4b8-e47c-4295-92ee-6ed40a6f60c8", "Vulnerable bootloader Load", "Detects the load of known vulnerable bootloaders by hash value")
    gen_sigma_rule_hashes(md5_list_malicious, sha1_list_malicious, sha256_list_malicious, "bootloader_load_win_mal_bootloaders", "05296024-fe8a-4baf-8f3d-9a5f5624ceb2", "Malicious bootloader Load", "Detects the load of known malicious bootloaders by hash value")
    
    gen_sigma_rule_names(names_list)