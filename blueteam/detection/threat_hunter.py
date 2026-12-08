#!/usr/bin/env python3
import os
import sys
import json
import re
import hashlib
import datetime
import subprocess
import platform
from collections import defaultdict

class ThreatHunter:
    def __init__(self):
        self.findings = {
            'timestamp': datetime.datetime.now().isoformat(),
            'suspicious_processes': [],
            'suspicious_files': [],
            'network_connections': [],
            'scheduled_tasks': [],
            'user_accounts': [],
            'kernel_modules': [],
            'integrity_violations': [],
            'ioc_matches': []
        }
        
        # Known IOC patterns (hashes, domains, IPs)
        self.known_iocs = {
            'hashes': [
                'e99a18c428cb38d5f260853678922e03',
                '098f6bcd4621d373cade4e832627b4f6'
            ],
            'domains': [
                'malicious-domain.com',
                'evil-server.net',
                'c2-command.com'
            ],
            'ips': [
                '192.168.1.100',
                '10.0.0.666'
            ],
            'paths': [
                '/tmp/.*\.sh',
                '/var/tmp/.*\.exe',
                '/dev/shm/.*'
            ]
        }
    
    def scan_processes(self):
        suspicious_procs = []
        try:
            ps_cmd = "ps aux --sort=-%mem"
            result = subprocess.check_output(ps_cmd, shell=True).decode().split('\n')
            
            suspicious_patterns = [
                r'minerd', r'xmrig', r'cpuminer',  # Cryptominers
                r'nc\.', r'netcat', r'ncat',        # Netcat
                r'sshd.*-R', r'ssh.*-R',            # SSH reverse tunnels
                r'perl.*-e', r'python.*-c',         # Inline code execution
                r'wget.*http', r'curl.*http',       # Downloads
                r'/tmp/', r'/dev/shm/',             # Temp execution
                r'base64.*-d',                      # Base64 decoding
                r'chmod.*777',                      # Permission changes
                r'iptables.*-F', r'iptables.*-P'   # Firewall flushing
            ]
            
            for line in result[1:50]:  # Check first 50 processes
                if line.strip():
                    for pattern in suspicious_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            parts = line.split()
                            if len(parts) >= 11:
                                suspicious_procs.append({
                                    'pid': parts[1],
                                    'user': parts[0],
                                    'command': ' '.join(parts[10:]),
                                    'reason': f"Matches pattern: {pattern}"
                                })
                            break
            
        except Exception as e:
            pass
        
        self.findings['suspicious_processes'] = suspicious_procs
        return suspicious_procs
    
    def scan_network_connections(self):
        suspicious_conns = []
        try:
            # Get network connections
            netstat_cmd = "netstat -tupan 2>/dev/null | grep -E 'LISTEN|ESTABLISHED'"
            result = subprocess.check_output(netstat_cmd, shell=True).decode().split('\n')
            
            known_bad_ports = [4444, 31337, 6667, 1337, 12345, 54321]
            known_suspicious_ips = self.known_iocs['ips']
            
            for line in result:
                if line.strip():
                    parts = line.split()
                    if len(parts) >= 7:
                        local_addr = parts[3]
                        foreign_addr = parts[4]
                        pid_program = parts[6] if len(parts) > 6 else ''
                        
                        # Check port
                        port_match = re.search(r':(\d+)$', local_addr)
                        if port_match:
                            port = int(port_match.group(1))
                            if port in known_bad_ports:
                                suspicious_conns.append({
                                    'local': local_addr,
                                    'foreign': foreign_addr,
                                    'state': parts[5],
                                    'pid_program': pid_program,
                                    'reason': f"Known malicious port: {port}"
                                })
                        
                        # Check IP
                        ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', foreign_addr)
                        if ip_match:
                            ip = ip_match.group(1)
                            if ip in known_suspicious_ips:
                                suspicious_conns.append({
                                    'local': local_addr,
                                    'foreign': foreign_addr,
                                    'state': parts[5],
                                    'pid_program': pid_program,
                                    'reason': f"Known malicious IP: {ip}"
                                })
        
        except Exception as e:
            pass
        
        self.findings['network_connections'] = suspicious_conns
        return suspicious_conns
    
    def scan_filesystem(self):
        suspicious_files = []
        
        # Check common malicious locations
        suspicious_paths = [
            '/tmp/',
            '/var/tmp/',
            '/dev/shm/',
            '/root/',
            '/home/*/',
            '/etc/cron*'
        ]
        
        suspicious_extensions = ['.sh', '.py', '.pl', '.php', '.exe', '.bin', '.so']
        suspicious_names = ['backdoor', 'shell', 'reverse', 'miner', 'bot', 'c2']
        
        for path_pattern in suspicious_paths:
            try:
                find_cmd = f"find {path_pattern} -type f -size +0 2>/dev/null | head -100"
                result = subprocess.check_output(find_cmd, shell=True).decode().split('\n')
                
                for file_path in result:
                    if file_path.strip():
                        filename = os.path.basename(file_path).lower()
                        
                        # Check extension
                        ext = os.path.splitext(filename)[1]
                        if ext in suspicious_extensions:
                            # Calculate hash
                            try:
                                with open(file_path, 'rb') as f:
                                    file_hash = hashlib.md5(f.read()).hexdigest()
                            except:
                                file_hash = 'unknown'
                            
                            # Check against known IOCs
                            ioc_match = file_hash in self.known_iocs['hashes']
                            
                            suspicious_files.append({
                                'path': file_path,
                                'hash': file_hash,
                                'size': os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                                'reason': f"Suspicious extension: {ext}",
                                'ioc_match': ioc_match
                            })
                        
                        # Check name patterns
                        for pattern in suspicious_names:
                            if pattern in filename:
                                suspicious_files.append({
                                    'path': file_path,
                                    'reason': f"Suspicious name contains: {pattern}"
                                })
                                
            except Exception as e:
                pass
        
        self.findings['suspicious_files'] = suspicious_files
        return suspicious_files
    
    def check_cron_tasks(self):
        suspicious_cron = []
        
        cron_paths = ['/etc/crontab', '/etc/cron.d/', '/var/spool/cron/']
        
        for path in cron_paths:
            if os.path.exists(path):
                try:
                    if os.path.isfile(path):
                        with open(path, 'r') as f:
                            content = f.read()
                            lines = content.split('\n')
                            for line_num, line in enumerate(lines, 1):
                                if line.strip() and not line.startswith('#'):
                                    # Look for suspicious patterns
                                    suspicious_patterns = [
                                        r'wget.*http',
                                        r'curl.*http',
                                        r'bash.*-c',
                                        r'sh.*-c',
                                        r'/tmp/',
                                        r'/dev/shm/',
                                        r'base64.*-d'
                                    ]
                                    
                                    for pattern in suspicious_patterns:
                                        if re.search(pattern, line, re.IGNORECASE):
                                            suspicious_cron.append({
                                                'file': path,
                                                'line': line_num,
                                                'content': line.strip(),
                                                'reason': f"Matches pattern: {pattern}"
                                            })
                                            break
                    elif os.path.isdir(path):
                        for file in os.listdir(path):
                            file_path = os.path.join(path, file)
                            if os.path.isfile(file_path):
                                with open(file_path, 'r') as f:
                                    content = f.read()
                                    lines = content.split('\n')
                                    for line_num, line in enumerate(lines, 1):
                                        if line.strip() and not line.startswith('#'):
                                            if re.search(r'wget.*http|curl.*http|bash.*-c', line, re.IGNORECASE):
                                                suspicious_cron.append({
                                                    'file': file_path,
                                                    'line': line_num,
                                                    'content': line.strip(),
                                                    'reason': 'Suspicious cron job'
                                                })
                except Exception as e:
                    pass
        
        self.findings['scheduled_tasks'] = suspicious_cron
        return suspicious_cron
    
    def check_user_accounts(self):
        suspicious_users = []
        
        try:
            # Check for users with UID 0 (root equivalent)
            passwd_content = subprocess.check_output(['cat', '/etc/passwd']).decode()
            for line in passwd_content.split('\n'):
                if line.strip():
                    parts = line.split(':')
                    if len(parts) >= 7:
                        username = parts[0]
                        uid = parts[2]
                        shell = parts[6]
                        
                        # Check for non-standard shells for system accounts
                        if uid == '0' and username != 'root':
                            suspicious_users.append({
                                'username': username,
                                'uid': uid,
                                'shell': shell,
                                'reason': 'Non-root user with UID 0'
                            })
                        
                        # Check for users with no password or disabled password
                        try:
                            shadow_content = subprocess.check_output(['sudo', 'cat', '/etc/shadow'], 
                                                                    stderr=subprocess.DEVNULL).decode()
                            for shadow_line in shadow_content.split('\n'):
                                if shadow_line.startswith(f"{username}:"):
                                    shadow_parts = shadow_line.split(':')
                                    if len(shadow_parts) > 1:
                                        password_hash = shadow_parts[1]
                                        if password_hash in ['', '*', '!']:
                                            suspicious_users.append({
                                                'username': username,
                                                'password_status': 'disabled/empty',
                                                'reason': 'Account with no password'
                                            })
                        except:
                            pass
        
        except Exception as e:
            pass
        
        self.findings['user_accounts'] = suspicious_users
        return suspicious_users
    
    def generate_report(self):
        print("[+] Scanning for suspicious processes...")
        self.scan_processes()
        
        print("[+] Analyzing network connections...")
        self.scan_network_connections()
        
        print("[+] Scanning filesystem for IOCs...")
        self.scan_filesystem()
        
        print("[+] Checking scheduled tasks...")
        self.check_cron_tasks()
        
        print("[+] Analyzing user accounts...")
        self.check_user_accounts()
        
        # Calculate threat score
        threat_score = (
            len(self.findings['suspicious_processes']) * 10 +
            len(self.findings['network_connections']) * 5 +
            len(self.findings['suspicious_files']) * 3 +
            len(self.findings['scheduled_tasks']) * 7 +
            len(self.findings['user_accounts']) * 8
        )
        
        self.findings['threat_score'] = threat_score
        
        # Determine threat level
        if threat_score > 50:
            threat_level = "HIGH"
        elif threat_score > 20:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"
        
        self.findings['threat_level'] = threat_level
        
        # Save report
        report_path = f"threat_hunt_{platform.node().replace('.', '_')}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_path, 'w') as f:
            json.dump(self.findings, f, indent=4)
        
        print(f"[+] Report saved to {report_path}")
        
        # Print summary
        print("\n=== THREAT HUNTING SUMMARY ===")
        print(f"Threat Score: {threat_score} ({threat_level})")
        print(f"Suspicious Processes: {len(self.findings['suspicious_processes'])}")
        print(f"Suspicious Network Connections: {len(self.findings['network_connections'])}")
        print(f"Suspicious Files: {len(self.findings['suspicious_files'])}")
        print(f"Suspicious Cron Jobs: {len(self.findings['scheduled_tasks'])}")
        print(f"Suspicious User Accounts: {len(self.findings['user_accounts'])}")
        
        if threat_level == "HIGH":
            print("\n[!] HIGH THREAT LEVEL DETECTED!")
            print("[!] Immediate investigation recommended!")
        
        return self.findings

def main():
    hunter = ThreatHunter()
    results = hunter.generate_report()
    
    # Save to blueteam folder
    blueteam_dir = "blueteam/detection"
    if not os.path.exists(blueteam_dir):
        os.makedirs(blueteam_dir, exist_ok=True)
    
    report_file = os.path.join(blueteam_dir, f"threat_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    with open(report_file, 'w') as f:
        json.dump(results, f, indent=4)
    
    print(f"\n[+] Detailed report saved to {report_file}")

if __name__ == "__main__":
    main()
