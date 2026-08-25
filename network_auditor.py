#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Network Security Auditor - Herramienta de auditoría de redes locales
Autor: epioopqdsx
Licencia: MIT (para uso educativo)

ADVERTENCIA: Esta herramienta solo debe usarse en redes propias
o con autorización explícita del propietario.
"""

import subprocess
import sys
import json
import time
import re
import argparse
import logging
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import signal
from typing import Dict, List, Tuple, Optional

class NetworkAuditor:
    VERSION = "1.0.0"
    
    def __init__(self, network: str = "192.168.1.0/24", verbose: bool = False, 
                 output_dir: str = "reports", safe_mode: bool = False):
        self.network = network
        self.verbose = verbose
        self.output_dir = output_dir
        self.safe_mode = safe_mode
        
        os.makedirs(output_dir, exist_ok=True)
        
        self.results = {
            "scan_info": {
                "version": self.VERSION,
                "scan_time": datetime.now().isoformat(),
                "network": network,
                "safe_mode": safe_mode
            },
            "hosts": {},
            "vulnerabilities": [],
            "credentials": [],
            "open_ports": {},
            "summary": {}
        }
        
        self.stop_scan = False
        signal.signal(signal.SIGINT, self.signal_handler)
        
        self.GREEN = '\033[92m'
        self.RED = '\033[91m'
        self.YELLOW = '\033[93m'
        self.BLUE = '\033[94m'
        self.CYAN = '\033[96m'
        self.NC = '\033[0m'
        
        log_file = os.path.join(output_dir, f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")
        logging.basicConfig(
            level=logging.DEBUG if verbose else logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[logging.StreamHandler(), logging.FileHandler(log_file)]
        )
        self.logger = logging.getLogger(__name__)
        self.total_hosts = 0
        self.show_disclaimer()

    def show_disclaimer(self):
        print(f"""
{self.RED}╔═══════════════════════════════════════════════════════════════════╗
║                       ⚠️  AVISO LEGAL ⚠️                              ║
╠═══════════════════════════════════════════════════════════════════════╣
║  Esta herramienta es SOLO PARA FINES EDUCATIVOS                       ║
║  Debe usarse EXCLUSIVAMENTE en redes de su propiedad                 ║
║  El uso no autorizado es ILEGAL                                      ║
╚═══════════════════════════════════════════════════════════════════════╝{self.NC}
        """)

    def signal_handler(self, sig, frame):
        print(f"\n{self.YELLOW}[!] Escaneo interrumpido{self.NC}")
        self.stop_scan = True
        self.generate_report()

    def discover_hosts(self) -> List[str]:
        print(f"{self.BLUE}[*] Descubriendo hosts activos...{self.NC}")
        hosts = []
        try:
            cmd = f"nmap -sn -T4 {self.network} | grep 'Nmap scan report' | awk '{{print $NF}}' | sed 's/(//;s/)//'"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
            hosts = [h for h in result.stdout.strip().split('\n') if h]
        except:
            pass
        
        if not hosts:
            base_ip = self.network.split('/')[0].rsplit('.', 1)[0]
            for i in range(1, 255):
                if self.stop_scan:
                    break
                ip = f"{base_ip}.{i}"
                try:
                    result = subprocess.run(f"ping -c 1 -W 1 {ip} 2>/dev/null", shell=True, capture_output=True, timeout=2)
                    if result.returncode == 0:
                        hosts.append(ip)
                        print(f"    {self.GREEN}✓{self.NC} {ip}")
                except:
                    continue
        
        print(f"{self.GREEN}[+] Hosts activos: {len(hosts)}{self.NC}")
        for host in hosts:
            self.results["hosts"][host] = {"ip": host, "status": "active", "ports": {}, "os": "unknown"}
        self.total_hosts = len(hosts)
        return hosts

    def scan_ports(self, ip: str, ports: Optional[str] = None) -> Dict:
        if ports is None:
            ports = "21,22,23,25,53,80,88,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443"
        
        print(f"{self.BLUE}[*] Escaneando puertos en {ip}{self.NC}")
        try:
            cmd = f"nmap -p {ports} --open -T4 {ip} -oG - | grep '/open/'"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
        except:
            return {}
        
        if result.stdout:
            for line in result.stdout.split('\n'):
                if '/open/' in line:
                    matches = re.findall(r'(\d+)/open/([^/]+)', line)
                    for port, service in matches:
                        port = int(port)
                        self.results["hosts"][ip]["ports"][port] = {"port": port, "service": service, "state": "open"}
                        print(f"    {self.GREEN}[+] Puerto {port} ({service}) abierto{self.NC}")
                        if ip not in self.results["open_ports"]:
                            self.results["open_ports"][ip] = []
                        self.results["open_ports"][ip].append(port)
        return self.results["hosts"][ip]["ports"]

    def check_vulnerabilities(self, ip: str, ports: List[int]) -> None:
        print(f"{self.BLUE}[*] Analizando vulnerabilidades en {ip}{self.NC}")
        vulnerabilities = []
        
        vuln_ports = {
            21: "FTP - Posible acceso anónimo",
            23: "Telnet - Tráfico no cifrado",
            80: "HTTP - Verificar versiones",
            443: "HTTPS - Verificar certificados",
            3306: "MySQL - Credenciales por defecto",
            3389: "RDP - Posible fuerza bruta"
        }
        
        for port in ports:
            if port in vuln_ports:
                vuln = {"ip": ip, "port": port, "issue": vuln_ports[port], "severity": "medium"}
                vulnerabilities.append(vuln)
                print(f"    {self.YELLOW}⚠️  Puerto {port}: {vuln_ports[port]}{self.NC}")

        if 22 in ports:
            print(f"    {self.BLUE}🔐 Verificando SSH...{self.NC}")
            sshpass_check = subprocess.run("which sshpass", shell=True, capture_output=True)
            if sshpass_check.returncode == 0:
                common_creds = [("root", "root"), ("root", "password"), ("admin", "admin"), ("user", "user")]
                for user, pwd in common_creds:
                    if self.stop_scan:
                        break
                    cmd = f"sshpass -p '{pwd}' ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no {user}@{ip} 'exit' 2>/dev/null"
                    try:
                        result = subprocess.run(cmd, shell=True, timeout=3)
                        if result.returncode == 0:
                            vuln = {"ip": ip, "port": 22, "issue": f"SSH - Credenciales: {user}:{pwd}", "severity": "critical"}
                            vulnerabilities.append(vuln)
                            self.results["credentials"].append({"ip": ip, "service": "ssh", "user": user, "password": pwd})
                            print(f"    {self.RED}🔴 CREDENCIALES SSH: {user}:{pwd}{self.NC}")
                            break
                    except:
                        continue

        if 80 in ports:
            print(f"    {self.BLUE}🌐 Verificando HTTP...{self.NC}")
            try:
                lfi_cmd = f"curl -s -m 3 http://{ip}/?page=../../../../etc/passwd 2>/dev/null"
                lfi_result = subprocess.run(lfi_cmd, shell=True, capture_output=True, text=True, timeout=3)
                if "root:" in lfi_result.stdout:
                    vuln = {"ip": ip, "port": 80, "issue": "HTTP - LFI vulnerable", "severity": "critical"}
                    vulnerabilities.append(vuln)
                    print(f"    {self.RED}🔴 LFI detectado{self.NC}")
                
                common_dirs = ["/admin", "/phpmyadmin", "/wp-admin", "/backup", "/.git"]
                for dir_path in common_dirs:
                    check_cmd = f"curl -s -o /dev/null -w '%{{http_code}}' -m 2 http://{ip}{dir_path}"
                    try:
                        code = subprocess.run(check_cmd, shell=True, capture_output=True, text=True, timeout=2).stdout
                        if code in ["200", "403", "401"]:
                            vuln = {"ip": ip, "port": 80, "issue": f"Directorio accesible: {dir_path}", "severity": "medium"}
                            vulnerabilities.append(vuln)
                            print(f"    {self.YELLOW}⚠️  Directorio: {dir_path}{self.NC}")
                    except:
                        continue
            except Exception as e:
                print(f"    {self.YELLOW}⚠️  Error HTTP: {e}{self.NC}")

        if vulnerabilities:
            self.results["vulnerabilities"].extend(vulnerabilities)

    def run_full_scan(self):
        print(f"""
{self.CYAN}╔════════════════════════════════════════════════════════════╗
║     🔍 NETWORK SECURITY AUDITOR v{self.VERSION} 🔍                 ║
╠════════════════════════════════════════════════════════════╣
║     🌐 Red: {self.network}                                           ║
║     📅 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}                 ║
╚════════════════════════════════════════════════════════════╝{self.NC}
        """)
        
        hosts = self.discover_hosts()
        if not hosts:
            print(f"{self.RED}[!] No hay hosts activos{self.NC}")
            return
        
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(self.scan_ports, host) for host in hosts]
            port_results = {}
            for future in as_completed(futures):
                try:
                    result = future.result()
                    for ip, data in self.results["hosts"].items():
                        if data["ports"] == result:
                            port_results[ip] = result
                            break
                except Exception as e:
                    print(f"{self.RED}[!] Error: {e}{self.NC}")
            
            for ip, ports in port_results.items():
                if ports:
                    executor.submit(self.check_vulnerabilities, ip, list(ports.keys()))
        
        time.sleep(1)
        self.generate_report()

    def generate_report(self):
        print(f"""
{self.CYAN}╔════════════════════════════════════════════════════════════╗
║     📊 REPORTE DE AUDITORÍA                                    ║
╚════════════════════════════════════════════════════════════╝{self.NC}
        """)
        
        total_hosts = len(self.results["hosts"])
        total_vulns = len(self.results["vulnerabilities"])
        total_creds = len(self.results["credentials"])
        total_ports = sum(len(ports) for ports in self.results["open_ports"].values())
        
        print(f"{self.GREEN}📈 RESUMEN:{self.NC}")
        print(f"  • Hosts: {total_hosts}")
        print(f"  • Puertos: {total_ports}")
        print(f"  • Vulnerabilidades: {total_vulns}")
        print(f"  • Credenciales: {total_creds}")
        
        if total_vulns > 0:
            print(f"\n{self.RED}🔴 VULNERABILIDADES:{self.NC}")
            for vuln in self.results["vulnerabilities"]:
                color = self.RED if vuln["severity"] == "critical" else self.YELLOW
                print(f"  {color}⚠️  {vuln['ip']}:{vuln['port']} - {vuln['issue']}{self.NC}")
        
        if total_creds > 0:
            print(f"\n{self.RED}🔑 CREDENCIALES:{self.NC}")
            for cred in self.results["credentials"]:
                print(f"  {self.RED}• {cred['ip']}:{cred['service']} - {cred['user']}:{cred['password']}{self.NC}")
        
        filename = os.path.join(self.output_dir, f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        print(f"\n{self.GREEN}✅ Reporte: {filename}{self.NC}")

def main():
    parser = argparse.ArgumentParser(description='Network Security Auditor')
    parser.add_argument('-n', '--network', type=str, default='192.168.1.0/24', help='Red a escanear')
    parser.add_argument('-v', '--verbose', action='store_true', help='Modo verboso')
    parser.add_argument('-s', '--safe', action='store_true', help='Modo seguro')
    parser.add_argument('-o', '--output', type=str, default='reports', help='Directorio de reportes')
    parser.add_argument('--version', action='version', version=f'Network Security Auditor v{NetworkAuditor.VERSION}')
    args = parser.parse_args()
    
    auditor = NetworkAuditor(network=args.network, verbose=args.verbose, output_dir=args.output, safe_mode=args.safe)
    auditor.run_full_scan()

if __name__ == "__main__":
    main()
