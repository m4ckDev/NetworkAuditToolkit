#!/usr/bin/env python3
import os
import sys
import json
import time
import hashlib
import datetime
import subprocess
import shutil
import tarfile
import zipfile
from pathlib import Path

class IncidentResponder:
    def __init__(self):
        self.incident_data = {
            'timestamp': datetime.datetime.now().isoformat(),
            'hostname': platform.node(),
            'actions_taken': [],
            'evidence_collected': [],
            'isolation_status': '',
            'forensic_images': [],
            'memory_dumps': [],
            'log_captures': []
        }
    
    def collect_basic_info(self):
        info = {}
        
        try:
            # Host information
            info['hostname'] = subprocess.check_output(['hostname']).decode().strip()
            info['uptime'] = subprocess.check_output(['uptime']).decode().strip()
            
            # Network information
            info['ip_address'] = subprocess.check_output(['hostname', '-I']).decode().strip()
            info['routes'] = subprocess.check_output(['ip', 'route']).decode().strip()
            
            # User information
            info['logged_in_users'] = subprocess.check_output(['who']).decode().strip()
            
            # Process information
            info['top_processes'] = subprocess.check_output(['ps', 'aux', '--sort=-%cpu']).decode().split('\n')[:10]
            
            self.incident_data['basic_info'] = info
            self.log_action("Collected basic system information")
        
        except Exception as e:
            self.log_action(f"Failed to collect basic info: {str(e)}")
        
        return info
    
    def capture_memory(self):
        try:
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            memdump_path = f"/tmp/memdump_{timestamp}.bin"
            
            print(f"[+] Attempting memory capture to {memdump_path}")
            
            # Try LiME if available
            try:
                subprocess.run(['sudo', 'insmod', '/lib/modules/$(uname -r)/kernel/drivers/acpi/liMe.ko'], 
                             capture_output=True)
                subprocess.run(['sudo', 'dd', f'if=/dev/mem', f'of={memdump_path}', 'bs=1M'], 
                             capture_output=True)
                self.log_action(f"Memory captured via LiME: {memdump_path}")
                
            except:
                # Fallback to proc files
                try:
                    with open('/proc/kcore', 'rb') as src, open(memdump_path, 'wb') as dst:
                        dst.write(src.read(100 * 1024 * 1024))  # First 100MB
                    self.log_action(f"Partial memory captured from /proc/kcore: {memdump_path}")
                except:
                    # Last resort - process memory
                    ps_output = subprocess.check_output(['ps', 'aux']).decode()
                    memdump_path = f"/tmp/process_list_{timestamp}.txt"
                    with open(memdump_path, 'w') as f:
                        f.write(ps_output)
                    self.log_action(f"Process list saved: {memdump_path}")
            
            self.incident_data['memory_dumps'].append(memdump_path)
            return memdump_path
        
        except Exception as e:
            self.log_action(f"Memory capture failed: {str(e)}")
            return None
    
    def collect_logs(self):
        log_files = [
            '/var/log/auth.log',
            '/var/log/syslog',
            '/var/log/messages',
            '/var/log/secure',
            '/var/log/kern.log',
            '/var/log/dmesg',
            '/var/log/apt/history.log',
            '/var/log/bootstrap.log'
        ]
        
        timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        logs_dir = f"/tmp/logs_capture_{timestamp}"
        os.makedirs(logs_dir, exist_ok=True)
        
        collected_logs = []
        
        for log_file in log_files:
            if os.path.exists(log_file):
                try:
                    dest_file = os.path.join(logs_dir, os.path.basename(log_file))
                    shutil.copy2(log_file, dest_file)
                    collected_logs.append(dest_file)
                    
                    # Also get last 1000 lines
                    tail_file = f"{dest_file}.tail"
                    with open(log_file, 'r') as src, open(tail_file, 'w') as dst:
                        lines = src.readlines()[-1000:]
                        dst.writelines(lines)
                    
                    collected_logs.append(tail_file)
                    
                except Exception as e:
                    pass
        
        # Also capture recent journal entries
        try:
            journal_file = os.path.join(logs_dir, "journal_recent.log")
            with open(journal_file, 'w') as f:
                subprocess.run(['journalctl', '--no-pager', '-n', '1000'], stdout=f)
            collected_logs.append(journal_file)
        except:
            pass
        
        self.incident_data['log_captures'] = collected_logs
        self.log_action(f"Collected {len(collected_logs)} log files")
        
        return logs_dir
    
    def collect_forensic_evidence(self):
        evidence_paths = []
        
        # Common forensic targets
        forensic_targets = [
            '/etc/passwd',
            '/etc/shadow',
            '/etc/group',
            '/etc/sudoers',
            '/etc/hosts',
            '/etc/resolv.conf',
            '/etc/crontab',
            '/var/spool/cron/',
            '/root/.bash_history',
            '/home/*/.bash_history',
            '/tmp/',
            '/var/tmp/',
            '/dev/shm/'
        ]
        
        timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        evidence_dir = f"/tmp/forensic_evidence_{timestamp}"
        os.makedirs(evidence_dir, exist_ok=True)
        
        for target in forensic_targets:
            try:
                if '*' in target:
                    # Handle wildcards
                    import glob
                    matches = glob.glob(target)
                    for match in matches[:10]:  # Limit to first 10 matches
                        if os.path.exists(match):
                            if os.path.isfile(match):
                                dest = os.path.join(evidence_dir, os.path.basename(match))
                                shutil.copy2(match, dest)
                                evidence_paths.append(dest)
                            elif os.path.isdir(match):
                                dir_name = os.path.basename(match.rstrip('/'))
                                dest_dir = os.path.join(evidence_dir, dir_name)
                                shutil.copytree(match, dest_dir, dirs_exist_ok=True)
                                evidence_paths.append(dest_dir)
                else:
                    if os.path.exists(target):
                        if os.path.isfile(target):
                            dest = os.path.join(evidence_dir, os.path.basename(target))
                            shutil.copy2(target, dest)
                            evidence_paths.append(dest)
                        elif os.path.isdir(target):
                            dir_name = os.path.basename(target.rstrip('/'))
                            dest_dir = os.path.join(evidence_dir, dir_name)
                            shutil.copytree(target, dest_dir, dirs_exist_ok=True)
                            evidence_paths.append(dest_dir)
            
            except Exception as e:
                pass
        
        # Hash all collected evidence
        hash_report = {}
        for evidence_file in evidence_paths:
            if os.path.isfile(evidence_file):
                try:
                    with open(evidence_file, 'rb') as f:
                        file_hash = hashlib.sha256(f.read()).hexdigest()
                    hash_report[evidence_file] = file_hash
                except:
                    pass
        
        # Save hash report
        hash_file = os.path.join(evidence_dir, "evidence_hashes.json")
        with open(hash_file, 'w') as f:
            json.dump(hash_report, f, indent=4)
        
        evidence_paths.append(hash_file)
        
        self.incident_data['evidence_collected'] = evidence_paths
        self.log_action(f"Collected {len(evidence_paths)} forensic evidence items")
        
        return evidence_dir
    
    def create_forensic_image(self):
        timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        image_path = f"/tmp/forensic_image_{timestamp}.tar.gz"
        
        try:
            # Create archive of collected data
            with tarfile.open(image_path, 'w:gz') as tar:
                # Add logs
                logs_dir = self.collect_logs()
                if os.path.exists(logs_dir):
                    tar.add(logs_dir, arcname='logs')
                
                # Add evidence
                evidence_dir = self.collect_forensic_evidence()
                if os.path.exists(evidence_dir):
                    tar.add(evidence_dir, arcname='evidence')
                
                # Add memory dump if exists
                mem_dump = self.capture_memory()
                if mem_dump and os.path.exists(mem_dump):
                    tar.add(mem_dump, arcname='memory_dump')
                
                # Add incident report
                report_file = f"/tmp/incident_report_{timestamp}.json"
                with open(report_file, 'w') as f:
                    json.dump(self.incident_data, f, indent=4)
                tar.add(report_file, arcname='incident_report.json')
            
            self.incident_data['forensic_images'].append(image_path)
            self.log_action(f"Created forensic image: {image_path}")
            
            # Calculate hash of image
            with open(image_path, 'rb') as f:
                image_hash = hashlib.sha256(f.read()).hexdigest()
            
            self.incident_data['image_hash'] = image_hash
            
            return image_path
        
        except Exception as e:
            self.log_action(f"Failed to create forensic image: {str(e)}")
            return None
    
    def isolate_system(self):
        actions = []
        
        try:
            # Block inbound connections (except SSH for management)
            print("[+] Attempting network isolation...")
            
            # Save current iptables rules
            rules_backup = f"/tmp/iptables_backup_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.rules"
            subprocess.run(['sudo', 'iptables-save'], stdout=open(rules_backup, 'w'))
            actions.append(f"Saved iptables rules to {rules_backup}")
            
            # Set default policy to DROP
            subprocess.run(['sudo', 'iptables', '-P', 'INPUT', 'DROP'])
            subprocess.run(['sudo', 'iptables', '-P', 'FORWARD', 'DROP'])
            
            # Allow established connections
            subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-m', 'state', '--state', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'])
            
            # Allow localhost
            subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-i', 'lo', '-j', 'ACCEPT'])
            
            # Allow SSH (port 22) from any - modify as needed
            subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-p', 'tcp', '--dport', '22', '-j', 'ACCEPT'])
            
            actions.append("Set iptables policies to DROP (except SSH and established connections)")
            
            # Kill suspicious processes (based on threat hunting results)
            try:
                threat_report = self.load_threat_report()
                if threat_report and 'suspicious_processes' in threat_report:
                    for proc in threat_report['suspicious_processes'][:5]:  # First 5 only
                        pid = proc.get('pid')
                        if pid:
                            subprocess.run(['sudo', 'kill', '-9', pid])
                            actions.append(f"Killed suspicious process PID: {pid}")
            except:
                pass
            
            self.incident_data['isolation_status'] = "Partially isolated (network restricted)"
            self.incident_data['isolation_actions'] = actions
            
            self.log_action("System isolation attempted")
            
        except Exception as e:
            self.incident_data['isolation_status'] = f"Isolation failed: {str(e)}"
            self.log_action(f"Isolation failed: {str(e)}")
        
        return actions
    
    def load_threat_report(self):
        # Look for recent threat reports
        import glob
        threat_reports = glob.glob("/tmp/threat_hunt_*.json") + glob.glob("./threat_hunt_*.json")
        
        if threat_reports:
            latest_report = max(threat_reports, key=os.path.getctime)
            try:
                with open(latest_report, 'r') as f:
                    return json.load(f)
            except:
                pass
        
        return None
    
    def log_action(self, action):
        timestamp = datetime.datetime.now().isoformat()
        log_entry = f"{timestamp}: {action}"
        self.incident_data['actions_taken'].append(log_entry)
        print(f"[ACTION] {log_entry}")
    
    def execute_response(self):
        print("\n" + "="*60)
        print("INCIDENT RESPONSE EXECUTION")
        print("="*60)
        
        print("\n[PHASE 1: INFORMATION GATHERING]")
        self.collect_basic_info()
        
        print("\n[PHASE 2: EVIDENCE COLLECTION]")
        forensic_image = self.create_forensic_image()
        
        print("\n[PHASE 3: CONTAINMENT]")
        isolation_actions = self.isolate_system()
        
        print("\n[PHASE 4: REPORTING]")
        
        # Generate final report
        timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        report_file = f"incident_response_{timestamp}.json"
        
        with open(report_file, 'w') as f:
            json.dump(self.incident_data, f, indent=4)
        
        print(f"\n[+] Incident response completed.")
        print(f"[+] Forensic image: {forensic_image}")
        print(f"[+] Report saved: {report_file}")
        
        # Save to blueteam folder
        blueteam_dir = "blueteam/response"
        if not os.path.exists(blueteam_dir):
            os.makedirs(blueteam_dir, exist_ok=True)
        
        shutil.copy2(report_file, os.path.join(blueteam_dir, report_file))
        
        if forensic_image and os.path.exists(forensic_image):
            shutil.copy2(forensic_image, os.path.join(blueteam_dir, os.path.basename(forensic_image)))
        
        print(f"[+] Files copied to {blueteam_dir}/")
        
        return self.incident_data

def main():
    import platform
    
    responder = IncidentResponder()
    results = responder.execute_response()
    
    print("\n=== INCIDENT RESPONSE SUMMARY ===")
    print(f"Actions Taken: {len(results.get('actions_taken', []))}")
    print(f"Evidence Collected: {len(results.get('evidence_collected', []))}")
    print(f"Forensic Images: {len(results.get('forensic_images', []))}")
    print(f"Isolation Status: {results.get('isolation_status', 'Unknown')}")
    
    if results.get('forensic_images'):
        print(f"\n[!] IMPORTANT: Forensic image created at:")
        for img in results['forensic_images']:
            print(f"    - {img}")
    
    print("\n[+] Response complete. Preserve forensic evidence.")

if __name__ == "__main__":
    main()
