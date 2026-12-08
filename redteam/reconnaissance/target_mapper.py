#!/usr/bin/env python3
import os
import sys
import json
import socket
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import dns.resolver
import requests
from datetime import datetime
import re

class TargetMapper:
    def __init__(self):
        self.results = {
            'timestamp': datetime.now().isoformat(),
            'targets': [],
            'services': [],
            'vulnerabilities': []
        }
    
    def enumerate_subdomains(self, domain, wordlist_path='/usr/share/wordlists/subdomains.txt'):
        subdomains = []
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = ['8.8.8.8', '1.1.1.1']
            
            if os.path.exists(wordlist_path):
                with open(wordlist_path, 'r') as f:
                    wordlist = [line.strip() for line in f if line.strip()]
            else:
                wordlist = [f'www.{domain}', f'mail.{domain}', f'admin.{domain}', 
                           f'dev.{domain}', f'test.{domain}', f'api.{domain}']
            
            def check_subdomain(sub):
                try:
                    full_domain = f"{sub}.{domain}" if sub else domain
                    answers = resolver.resolve(full_domain, 'A')
                    return full_domain, str(answers[0])
                except:
                    return None
            
            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = {executor.submit(check_subdomain, sub): sub for sub in wordlist}
                for future in futures:
                    result = future.result()
                    if result:
                        subdomains.append(result)
                        
        except Exception as e:
            pass
        
        return subdomains
    
    def scan_ports(self, target, ports=[21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5432,5900,6379,27017]):
        open_ports = []
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((target, port))
                sock.close()
                if result == 0:
                    try:
                        service = socket.getservbyport(port)
                    except:
                        service = 'unknown'
                    open_ports.append({'port': port, 'service': service})
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=100) as executor:
            executor.map(scan_port, ports)
        
        return open_ports
    
    def fingerprint_services(self, target, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((target, port))
            
            if port == 80 or port == 443:
                sock.send(b"GET / HTTP/1.0\r\n\r\n")
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                server_header = re.search(r'Server:\s*(.+?)\r\n', response)
                return server_header.group(1) if server_header else 'Unknown'
            elif port == 22:
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                return banner.strip() if banner else 'SSH Service'
            elif port == 25:
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                return banner.strip() if banner else 'SMTP Service'
            
            sock.close()
        except:
            pass
        
        return 'Unknown'
    
    def execute(self, target):
        print(f"[+] Mapping target: {target}")
        
        # Check if target is domain or IP
        try:
            ip_target = socket.gethostbyname(target)
        except:
            ip_target = target
        
        # Subdomain enumeration
        print(f"[+] Enumerating subdomains...")
        subdomains = self.enumerate_subdomains(target if '.' in target else 'example.com')
        
        # Port scanning
        print(f"[+] Scanning ports...")
        open_ports = self.scan_ports(ip_target)
        
        # Service fingerprinting
        print(f"[+] Fingerprinting services...")
        for port_info in open_ports:
            port_info['banner'] = self.fingerprint_services(ip_target, port_info['port'])
        
        # Save results
        self.results['targets'].append({
            'primary_target': target,
            'ip_address': ip_target,
            'subdomains': subdomains,
            'open_ports': open_ports
        })
        
        # Generate report
        report_path = f"recon_{target.replace('.', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_path, 'w') as f:
            json.dump(self.results, f, indent=4)
        
        print(f"[+] Report saved to {report_path}")
        return self.results

def main():
    if len(sys.argv) < 2:
        print("Usage: python target_mapper.py <target_domain_or_ip>")
        sys.exit(1)
    
    mapper = TargetMapper()
    results = mapper.execute(sys.argv[1])
    
    print("\n=== SUMMARY ===")
    for target_info in results['targets']:
        print(f"Target: {target_info['primary_target']}")
        print(f"IP: {target_info['ip_address']}")
        print(f"Subdomains found: {len(target_info['subdomains'])}")
        print(f"Open ports: {len(target_info['open_ports'])}")
        for port in target_info['open_ports']:
            print(f"  - {port['port']}/{port['service']}: {port.get('banner', 'No banner')}")

if __name__ == "__main__":
    main()
