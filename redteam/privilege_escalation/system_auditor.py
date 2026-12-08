#!/usr/bin/env python3
import os
import sys
import json
import platform
import subprocess
import re
import pwd
import grp
import stat
from datetime import datetime
import hashlib

class SystemAuditor:
    def __init__(self):
        self.findings = {
            'timestamp': datetime.now().isoformat(),
            'system_info': {},
            'users': [],
            'groups': [],
            'processes': [],
            'services': [],
            'cron_jobs': [],
            'sudoers': [],
            'suid_files': [],
            'world_writable': [],
            'kernel_modules': [],
            'network_connections': [],
            'vulnerable_software': []
        }
    
    def collect_system_info(self):
        system_info = {
            'hostname': platform.node(),
            'os': platform.system(),
            'release': platform.release(),
            'version': platform.version(),
            'machine': platform.machine(),
            'processor': platform.processor(),
            'architecture': platform.architecture()[0]
        }
        
        # Kernel version
        try:
            with open('/proc/version', 'r') as f:
                system_info['kernel'] = f.read().strip()
        except:
            system_info['kernel'] = 'Unknown'
        
        self.findings['system_info'] = system_info
        return system_info
    
    def enumerate_users(self):
        users = []
        try:
            for p in pwd.getpwall():
                user_info = {
                    'username': p.pw_name,
                    'uid': p.pw_uid,
                    'gid': p.pw_gid,
                    'home': p.pw_dir,
                    'shell': p.pw_shell
                }
                
                # Check for passwordless accounts
                try:
                    shadow_line = subprocess.check_output(['sudo', 'cat', '/etc/shadow'], stderr=subprocess.DEVNULL).decode()
                    for line in shadow_line.split('\n'):
                        if line.startswith(f"{p.pw_name}:"):
                            parts = line.split(':')
                            if len(parts) > 1 and parts[1] in ['', '!', '*']:
                                user_info['passwordless'] = True
                            else:
                                user_info['passwordless'] = False
                            break
                except:
                    user_info['passwordless'] = 'Unknown'
                
                users.append(user_info)
        except Exception as e:
            pass
        
        self.findings['users'] = users
        return users
    
    def find_suid_files(self):
        suid_files = []
        try:
            # Find SUID files
            find_cmd = "find / -perm -4000 -type f 2>/dev/null"
            result = subprocess.check_output(find_cmd, shell=True).decode().split('\n')
            
            for file_path in result:
                if file_path.strip():
                    try:
                        stat_info = os.stat(file_path)
                        suid_files.append({
                            'path': file_path,
                            'owner': pwd.getpwuid(stat_info.st_uid).pw_name,
                            'group': grp.getgrgid(stat_info.st_gid).gr_name,
                            'permissions': oct(stat_info.st_mode)[-3:]
                        })
                    except:
                        suid_files.append({'path': file_path, 'error': 'Cannot stat'})
        except Exception as e:
            pass
        
        self.findings['suid_files'] = suid_files
        return suid_files
    
    def check_world_writable(self):
        world_writable = []
        try:
            # Find world-writable files and directories
            find_cmd = "find / -perm -0002 -type f 2>/dev/null | head -100"
            result = subprocess.check_output(find_cmd, shell=True).decode().split('\n')
            
            for file_path in result:
                if file_path.strip() and not '/proc/' in file_path and not '/sys/' in file_path:
                    try:
                        stat_info = os.stat(file_path)
                        world_writable.append({
                            'path': file_path,
                            'owner': pwd.getpwuid(stat_info.st_uid).pw_name,
                            'size': stat_info.st_size
                        })
                    except:
                        pass
        except Exception as e:
            pass
        
        self.findings['world_writable'] = world_writable
        return world_writable
    
    def enumerate_processes(self):
        processes = []
        try:
            ps_cmd = "ps aux --sort=-%cpu | head -50"
            result = subprocess.check_output(ps_cmd, shell=True).decode().split('\n')[1:]
            
            for line in result:
                if line.strip():
                    parts = line.split()
                    if len(parts) >= 11:
                        process_info = {
                            'user': parts[0],
                            'pid': parts[1],
                            'cpu': parts[2],
                            'mem': parts[3],
                            'command': ' '.join(parts[10:])
                        }
                        processes.append(process_info)
        except Exception as e:
            pass
        
        self.findings['processes'] = processes
        return processes
    
    def check_cron_jobs(self):
        cron_jobs = []
        
        # Check system crontabs
        cron_paths = ['/etc/crontab', '/etc/cron.d/', '/etc/cron.hourly/', 
                     '/etc/cron.daily/', '/etc/cron.weekly/', '/etc/cron.monthly/']
        
        for path in cron_paths:
            if os.path.exists(path):
                if os.path.isfile(path):
                    try:
                        with open(path, 'r') as f:
                            content = f.read()
                            cron_jobs.append({'file': path, 'content': content})
                    except:
                        pass
                elif os.path.isdir(path):
                    try:
                        for file in os.listdir(path):
                            file_path = os.path.join(path, file)
                            if os.path.isfile(file_path):
                                with open(file_path, 'r') as f:
                                    content = f.read()
                                    cron_jobs.append({'file': file_path, 'content': content})
                    except:
                        pass
        
        # Check user crontabs
        try:
            users = [user.pw_name for user in pwd.getpwall()]
            for user in users:
                try:
                    crontab_cmd = f"crontab -l -u {user} 2>/dev/null"
                    result = subprocess.check_output(crontab_cmd, shell=True).decode()
                    if result.strip():
                        cron_jobs.append({'user': user, 'content': result})
                except:
                    pass
        except:
            pass
        
        self.findings['cron_jobs'] = cron_jobs
        return cron_jobs
    
    def check_sudoers(self):
        sudoers = []
        
        # Check /etc/sudoers
        sudoers_paths = ['/etc/sudoers', '/etc/sudoers.d/']
        
        for path in sudoers_paths:
            if os.path.exists(path):
                if os.path.isfile(path):
                    try:
                        with open(path, 'r') as f:
                            content = f.read()
                            sudoers.append({'file': path, 'content': content})
                    except:
                        pass
                elif os.path.isdir(path):
                    try:
                        for file in os.listdir(path):
                            file_path = os.path.join(path, file)
                            if os.path.isfile(file_path):
                                with open(file_path, 'r') as f:
                                    content = f.read()
                                    sudoers.append({'file': file_path, 'content': content})
                    except:
                        pass
        
        self.findings['sudoers'] = sudoers
        return sudoers
    
    def generate_report(self):
        print("[+] Collecting system information...")
        self.collect_system_info()
        
        print("[+] Enumerating users...")
        self.enumerate_users()
        
        print("[+] Finding SUID files...")
        self.find_suid_files()
        
        print("[+] Checking world-writable files...")
        self.check_world_writable()
        
        print("[+] Enumerating processes...")
        self.enumerate_processes()
        
        print("[+] Checking cron jobs...")
        self.check_cron_jobs()
        
        print("[+] Checking sudoers configuration...")
        self.check_sudoers()
        
        # Save report
        report_path = f"system_audit_{platform.node().replace('.', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_path, 'w') as f:
            json.dump(self.findings, f, indent=4)
        
        print(f"[+] Report saved to {report_path}")
        
        # Print summary
        print("\n=== PRIVILEGE ESCALATION CHECKLIST ===")
        print(f"1. SUID Files Found: {len(self.findings['suid_files'])}")
        print(f"2. World-Writable Files: {len(self.findings['world_writable'])}")
        print(f"3. Cron Jobs: {len(self.findings['cron_jobs'])}")
        print(f"4. Sudoers Entries: {len(self.findings['sudoers'])}")
        
        # Check for known vulnerable SUID binaries
        dangerous_suid = ['find', 'vim', 'nano', 'bash', 'sh', 'perl', 'python', 'ruby']
        for suid_file in self.findings['suid_files'][:10]:  # Show first 10
            for dangerous in dangerous_suid:
                if dangerous in suid_file.get('path', '').lower():
                    print(f"[!] Potentially dangerous SUID: {suid_file.get('path')}")
        
        return self.findings

def main():
    auditor = SystemAuditor()
    results = auditor.generate_report()
    
    # Save to redteam folder
    redteam_dir = "redteam/privilege_escalation"
    if not os.path.exists(redteam_dir):
        os.makedirs(redteam_dir, exist_ok=True)
    
    report_file = os.path.join(redteam_dir, f"system_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    with open(report_file, 'w') as f:
        json.dump(results, f, indent=4)
    
    print(f"\n[+] Detailed report saved to {report_file}")

if __name__ == "__main__":
    main()
