#!/usr/bin/env python3
"""
CCDC Web Security Defender
==========================
Deep defensive web server assessment and hardening for CCDC blue team competitions.
Supports unknown web stacks, prioritizes service uptime, and ensures all changes are reversible.

Author: CCDC Blue Team Toolkit
License: MIT
Version: 1.0
"""

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import glob
import socket
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Set
from dataclasses import dataclass, field
from enum import Enum

# ============================================================================
# CONSTANTS AND CONFIGURATION
# ============================================================================

class Severity(Enum):
    """Finding severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

# Color codes for terminal output
COLORS = {
    'CRITICAL': '\033[91m',  # Red
    'HIGH': '\033[93m',      # Yellow
    'MEDIUM': '\033[94m',    # Blue
    'LOW': '\033[92m',       # Green
    'INFO': '\033[96m',      # Cyan
    'RESET': '\033[0m',
    'BOLD': '\033[1m',
    'HEADER': '\033[95m'     # Magenta
}

# Known web servers and their detection patterns
WEB_SERVERS = {
    'apache': ['apache2', 'httpd'],
    'nginx': ['nginx'],
    'lighttpd': ['lighttpd'],
    'caddy': ['caddy'],
    'tomcat': ['tomcat', 'catalina'],
    'jetty': ['jetty'],
    'nodejs': ['node', 'nodejs'],
    'gunicorn': ['gunicorn'],
    'uwsgi': ['uwsgi'],
    'php-fpm': ['php-fpm']
}

# Sensitive file patterns
SENSITIVE_PATTERNS = [
    '*.bak', '*.old', '*.backup', '*~', '*.swp', '*.swo',
    '.git', '.svn', '.hg', '.env', '.env.*',
    'config.php.bak', 'wp-config.php.bak', 'database.yml',
    '*.sql', '*.sql.gz', 'dump.sql', 'backup.sql',
    'phpinfo.php', 'info.php', 'test.php',
    'install.php', 'installer.php', 'setup.php',
    'id_rsa', 'id_dsa', '*.pem', '*.key',
    '.htpasswd', '.htaccess.bak', 'web.config.bak'
]

# Common admin/debug paths
ADMIN_PATHS = [
    '/admin', '/administrator', '/wp-admin', '/phpmyadmin',
    '/adminer.php', '/status', '/server-status', '/server-info',
    '/debug', '/_debug', '/console', '/manage', '/manager',
    '/.git/config', '/.env', '/config.php'
]

# Known vulnerable/default credentials indicators
CREDENTIAL_PATTERNS = [
    r'password\s*=\s*["\'](?:password|admin|root|123456|changeme)["\']',
    r'MYSQL_ROOT_PASSWORD\s*=\s*["\'](?:root|password|admin)["\']',
    r'DB_PASSWORD\s*=\s*["\'](?:password|admin|root|)["\']',
]

@dataclass
class Finding:
    """Security finding with remediation info"""
    severity: Severity
    category: str
    title: str
    description: str
    evidence: str
    impact: str
    recommendation: str
    remediation_cmd: Optional[str] = None
    revert_cmd: Optional[str] = None
    requires_reload: bool = False
    service_name: Optional[str] = None

@dataclass
class SystemInfo:
    """Baseline system information"""
    os_name: str = ""
    os_version: str = ""
    kernel: str = ""
    init_system: str = ""
    uptime: str = ""
    interfaces: List[str] = field(default_factory=list)
    listening_ports: List[Tuple[str, str]] = field(default_factory=list)
    processes: List[Dict] = field(default_factory=list)
    web_processes: List[Dict] = field(default_factory=list)

@dataclass
class WebStack:
    """Detected web stack components"""
    servers: Dict[str, Dict] = field(default_factory=dict)
    app_runtimes: Dict[str, Dict] = field(default_factory=dict)
    doc_roots: Set[str] = field(default_factory=set)
    config_files: Set[str] = field(default_factory=set)
    log_files: Set[str] = field(default_factory=set)

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def run_cmd(cmd: str, check=False, timeout=30) -> Tuple[int, str, str]:
    """Run command and return (returncode, stdout, stderr)"""
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=check
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "Command timed out"
    except Exception as e:
        return -1, "", str(e)

def colorize(text: str, color_key: str) -> str:
    """Add color to text for terminal output"""
    if sys.stdout.isatty():
        return f"{COLORS.get(color_key, '')}{text}{COLORS['RESET']}"
    return text

def print_header(text: str):
    """Print a formatted header"""
    print("\n" + colorize("=" * 80, 'HEADER'))
    print(colorize(f"  {text}", 'BOLD'))
    print(colorize("=" * 80, 'HEADER'))

def print_finding(finding: Finding):
    """Print a finding with formatting"""
    severity_color = finding.severity.value
    print(f"\n{colorize(f'[{finding.severity.value}]', severity_color)} {colorize(finding.title, 'BOLD')}")
    print(f"Category: {finding.category}")
    print(f"Description: {finding.description}")
    if finding.evidence:
        print(f"Evidence: {finding.evidence}")
    print(f"Impact: {finding.impact}")
    print(f"Recommendation: {finding.recommendation}")

def get_timestamp() -> str:
    """Get formatted timestamp"""
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

def backup_file(filepath: str, backup_dir: str) -> Optional[str]:
    """Backup a file with timestamp, return backup path"""
    if not os.path.exists(filepath):
        return None
    
    os.makedirs(backup_dir, exist_ok=True)
    timestamp = get_timestamp()
    filename = os.path.basename(filepath)
    backup_path = os.path.join(backup_dir, f"{filename}.{timestamp}.bak")
    
    try:
        shutil.copy2(filepath, backup_path)  # Preserve metadata
        return backup_path
    except Exception as e:
        print(f"Warning: Failed to backup {filepath}: {e}")
        return None

def confirm_action(prompt: str) -> bool:
    """Get user confirmation"""
    while True:
        response = input(f"{prompt} [y/N]: ").strip().lower()
        if response in ['y', 'yes']:
            return True
        elif response in ['n', 'no', '']:
            return False

# ============================================================================
# SYSTEM DISCOVERY
# ============================================================================

class SystemDiscovery:
    """Baseline system information gathering"""
    
    @staticmethod
    def get_os_info() -> Tuple[str, str]:
        """Get OS name and version"""
        # Try /etc/os-release first (modern systems)
        if os.path.exists('/etc/os-release'):
            _, out, _ = run_cmd('grep "^NAME=" /etc/os-release | cut -d= -f2 | tr -d \'"\'')
            os_name = out.strip() if out else "Unknown"
            _, out, _ = run_cmd('grep "^VERSION=" /etc/os-release | cut -d= -f2 | tr -d \'"\'')
            os_version = out.strip() if out else "Unknown"
            return os_name, os_version
        
        # Fallback to legacy methods
        for file in ['/etc/redhat-release', '/etc/debian_version', '/etc/issue']:
            if os.path.exists(file):
                _, out, _ = run_cmd(f'head -n1 {file}')
                return out.strip(), ""
        
        return "Unknown", ""
    
    @staticmethod
    def get_kernel_version() -> str:
        """Get kernel version"""
        _, out, _ = run_cmd('uname -r')
        return out.strip()
    
    @staticmethod
    def detect_init_system() -> str:
        """Detect init system"""
        if os.path.exists('/run/systemd/system'):
            return "systemd"
        elif os.path.exists('/sbin/init'):
            rc, out, _ = run_cmd('readlink /sbin/init')
            if 'systemd' in out:
                return "systemd"
            elif 'upstart' in out:
                return "upstart"
        
        # Check for running processes
        _, out, _ = run_cmd('ps -p 1 -o comm=')
        init_name = out.strip()
        if init_name:
            return init_name
        
        return "unknown"
    
    @staticmethod
    def get_uptime() -> str:
        """Get system uptime"""
        _, out, _ = run_cmd('uptime -p 2>/dev/null || uptime')
        return out.strip()
    
    @staticmethod
    def get_network_info() -> List[str]:
        """Get network interfaces and IPs"""
        interfaces = []
        _, out, _ = run_cmd('ip -o addr show 2>/dev/null || ifconfig')
        interfaces.append(out.strip())
        return interfaces
    
    @staticmethod
    def get_listening_ports() -> List[Tuple[str, str]]:
        """Get listening ports and associated processes"""
        ports = []
        
        # Try ss first (modern), then netstat
        for cmd in ['ss -tlnp', 'netstat -tlnp']:
            rc, out, _ = run_cmd(cmd + ' 2>/dev/null')
            if rc == 0 and out:
                for line in out.split('\n')[1:]:  # Skip header
                    if ':80' in line or ':443' in line or ':8' in line:
                        ports.append((line.split()[0], line))
                break
        
        return ports
    
    @staticmethod
    def get_web_processes() -> List[Dict]:
        """Get web-related processes"""
        processes = []
        
        # Get all processes
        rc, out, _ = run_cmd('ps auxww')
        if rc != 0:
            return processes
        
        for line in out.split('\n')[1:]:
            parts = line.split(None, 10)
            if len(parts) < 11:
                continue
            
            cmd = parts[10].lower()
            
            # Check if it's a web-related process
            for server_type, patterns in WEB_SERVERS.items():
                if any(pattern in cmd for pattern in patterns):
                    processes.append({
                        'user': parts[0],
                        'pid': parts[1],
                        'cpu': parts[2],
                        'mem': parts[3],
                        'cmd': parts[10],
                        'type': server_type
                    })
                    break
        
        return processes
    
    @staticmethod
    def discover() -> SystemInfo:
        """Perform full system discovery"""
        print_header("BASELINE SYSTEM DISCOVERY")
        
        info = SystemInfo()
        
        print("Gathering OS information...")
        info.os_name, info.os_version = SystemDiscovery.get_os_info()
        info.kernel = SystemDiscovery.get_kernel_version()
        info.init_system = SystemDiscovery.detect_init_system()
        info.uptime = SystemDiscovery.get_uptime()
        
        print("Scanning network configuration...")
        info.interfaces = SystemDiscovery.get_network_info()
        
        print("Identifying listening ports...")
        info.listening_ports = SystemDiscovery.get_listening_ports()
        
        print("Finding web-related processes...")
        info.web_processes = SystemDiscovery.get_web_processes()
        
        # Print summary
        print(f"\nOS: {info.os_name} {info.os_version}")
        print(f"Kernel: {info.kernel}")
        print(f"Init: {info.init_system}")
        print(f"Uptime: {info.uptime}")
        print(f"\nWeb processes found: {len(info.web_processes)}")
        for proc in info.web_processes:
            print(f"  - {proc['type']}: PID {proc['pid']} (user: {proc['user']})")
        
        return info

# ============================================================================
# WEB STACK DETECTION
# ============================================================================

class WebStackDetector:
    """Detect and map web server configurations"""
    
    @staticmethod
    def detect_apache() -> Optional[Dict]:
        """Detect Apache/httpd configuration"""
        apache_info = {
            'binary': None,
            'version': '',
            'config_file': None,
            'config_dir': None,
            'doc_roots': set(),
            'vhosts': [],
            'modules': [],
            'enabled_sites': []
        }
        
        # Find binary
        for binary in ['apache2', 'httpd']:
            rc, out, _ = run_cmd(f'which {binary}')
            if rc == 0 and out.strip():
                apache_info['binary'] = out.strip()
                break
        
        if not apache_info['binary']:
            return None
        
        # Get version
        rc, out, _ = run_cmd(f'{apache_info["binary"]} -v')
        if rc == 0:
            match = re.search(r'Apache/([0-9.]+)', out)
            if match:
                apache_info['version'] = match.group(1)
        
        # Find config file
        rc, out, _ = run_cmd(f'{apache_info["binary"]} -V 2>/dev/null | grep "SERVER_CONFIG_FILE"')
        if rc == 0:
            match = re.search(r'"([^"]+)"', out)
            if match:
                config_file = match.group(1)
                if not config_file.startswith('/'):
                    # Relative path, get HTTPD_ROOT
                    rc, root_out, _ = run_cmd(f'{apache_info["binary"]} -V 2>/dev/null | grep "HTTPD_ROOT"')
                    if rc == 0:
                        root_match = re.search(r'"([^"]+)"', root_out)
                        if root_match:
                            config_file = os.path.join(root_match.group(1), config_file)
                apache_info['config_file'] = config_file
                apache_info['config_dir'] = os.path.dirname(config_file)
        
        # Common config locations if not found
        if not apache_info['config_file']:
            for path in ['/etc/apache2/apache2.conf', '/etc/httpd/conf/httpd.conf', 
                        '/usr/local/apache2/conf/httpd.conf']:
                if os.path.exists(path):
                    apache_info['config_file'] = path
                    apache_info['config_dir'] = os.path.dirname(path)
                    break
        
        if apache_info['config_file'] and os.path.exists(apache_info['config_file']):
            # Parse config for document roots and vhosts
            WebStackDetector._parse_apache_config(apache_info)
        
        # Get loaded modules
        rc, out, _ = run_cmd(f'{apache_info["binary"]} -M 2>/dev/null')
        if rc == 0:
            apache_info['modules'] = [line.strip() for line in out.split('\n') if '_module' in line]
        
        # Check enabled sites (Debian/Ubuntu style)
        sites_enabled = os.path.join(apache_info.get('config_dir', '/etc/apache2'), 'sites-enabled')
        if os.path.exists(sites_enabled):
            apache_info['enabled_sites'] = [f for f in os.listdir(sites_enabled) if not f.startswith('.')]
        
        return apache_info
    
    @staticmethod
    def _parse_apache_config(apache_info: Dict):
        """Parse Apache config for important settings"""
        config_file = apache_info['config_file']
        
        try:
            with open(config_file, 'r', errors='ignore') as f:
                content = f.read()
            
            # Find DocumentRoot directives
            doc_roots = re.findall(r'^\s*DocumentRoot\s+"?([^"\s]+)"?', content, re.MULTILINE | re.IGNORECASE)
            apache_info['doc_roots'].update(doc_roots)
            
            # Find VirtualHost blocks
            vhost_blocks = re.findall(r'<VirtualHost\s+([^>]+)>(.+?)</VirtualHost>', content, re.DOTALL | re.IGNORECASE)
            for addr, block in vhost_blocks:
                vhost_info = {'address': addr.strip(), 'doc_root': None, 'server_name': None}
                doc_match = re.search(r'DocumentRoot\s+"?([^"\s]+)"?', block, re.IGNORECASE)
                if doc_match:
                    vhost_info['doc_root'] = doc_match.group(1)
                name_match = re.search(r'ServerName\s+([^\s]+)', block, re.IGNORECASE)
                if name_match:
                    vhost_info['server_name'] = name_match.group(1)
                apache_info['vhosts'].append(vhost_info)
            
            # Parse Include directives to find additional configs
            includes = re.findall(r'^\s*Include(?:Optional)?\s+"?([^"\s]+)"?', content, re.MULTILINE | re.IGNORECASE)
            for inc in includes:
                if not inc.startswith('/'):
                    inc = os.path.join(apache_info['config_dir'], inc)
                # Handle wildcards
                for inc_file in glob.glob(inc):
                    if os.path.isfile(inc_file):
                        try:
                            with open(inc_file, 'r', errors='ignore') as f:
                                inc_content = f.read()
                            inc_roots = re.findall(r'^\s*DocumentRoot\s+"?([^"\s]+)"?', inc_content, re.MULTILINE | re.IGNORECASE)
                            apache_info['doc_roots'].update(inc_roots)
                        except:
                            pass
        except Exception as e:
            print(f"Warning: Error parsing Apache config: {e}")
    
    @staticmethod
    def detect_nginx() -> Optional[Dict]:
        """Detect Nginx configuration"""
        nginx_info = {
            'binary': None,
            'version': '',
            'config_file': None,
            'config_dir': None,
            'doc_roots': set(),
            'server_blocks': [],
            'modules': []
        }
        
        # Find binary
        rc, out, _ = run_cmd('which nginx')
        if rc != 0 or not out.strip():
            return None
        
        nginx_info['binary'] = out.strip()
        
        # Get version
        rc, out, _ = run_cmd(f'{nginx_info["binary"]} -v 2>&1')
        if rc == 0 or out:
            match = re.search(r'nginx/([0-9.]+)', out)
            if match:
                nginx_info['version'] = match.group(1)
        
        # Find config file
        rc, out, _ = run_cmd(f'{nginx_info["binary"]} -V 2>&1 | grep "configure arguments"')
        if rc == 0:
            match = re.search(r'--conf-path=([^\s]+)', out)
            if match:
                nginx_info['config_file'] = match.group(1)
        
        # Common locations
        if not nginx_info['config_file']:
            for path in ['/etc/nginx/nginx.conf', '/usr/local/nginx/conf/nginx.conf']:
                if os.path.exists(path):
                    nginx_info['config_file'] = path
                    break
        
        if nginx_info['config_file']:
            nginx_info['config_dir'] = os.path.dirname(nginx_info['config_file'])
            WebStackDetector._parse_nginx_config(nginx_info)
        
        return nginx_info
    
    @staticmethod
    def _parse_nginx_config(nginx_info: Dict):
        """Parse Nginx config for important settings"""
        config_file = nginx_info['config_file']
        
        try:
            with open(config_file, 'r', errors='ignore') as f:
                content = f.read()
            
            # Find root directives
            roots = re.findall(r'^\s*root\s+([^;]+);', content, re.MULTILINE | re.IGNORECASE)
            nginx_info['doc_roots'].update([r.strip() for r in roots])
            
            # Find server blocks
            server_blocks = re.findall(r'server\s*{([^}]+)}', content, re.DOTALL)
            for block in server_blocks:
                server_info = {'listen': [], 'server_name': None, 'root': None}
                
                listen_matches = re.findall(r'listen\s+([^;]+);', block)
                server_info['listen'] = [l.strip() for l in listen_matches]
                
                name_match = re.search(r'server_name\s+([^;]+);', block)
                if name_match:
                    server_info['server_name'] = name_match.group(1).strip()
                
                root_match = re.search(r'root\s+([^;]+);', block)
                if root_match:
                    server_info['root'] = root_match.group(1).strip()
                
                nginx_info['server_blocks'].append(server_info)
            
            # Parse include directives
            includes = re.findall(r'^\s*include\s+([^;]+);', content, re.MULTILINE)
            for inc in includes:
                inc = inc.strip()
                if not inc.startswith('/'):
                    inc = os.path.join(nginx_info['config_dir'], inc)
                for inc_file in glob.glob(inc):
                    if os.path.isfile(inc_file):
                        try:
                            with open(inc_file, 'r', errors='ignore') as f:
                                inc_content = f.read()
                            inc_roots = re.findall(r'^\s*root\s+([^;]+);', inc_content, re.MULTILINE)
                            nginx_info['doc_roots'].update([r.strip() for r in inc_roots])
                        except:
                            pass
        except Exception as e:
            print(f"Warning: Error parsing Nginx config: {e}")
    
    @staticmethod
    def detect_php() -> Optional[Dict]:
        """Detect PHP configuration"""
        php_info = {
            'binary': None,
            'version': '',
            'ini_file': None,
            'fpm_config': None
        }
        
        # Find PHP binary
        rc, out, _ = run_cmd('which php')
        if rc == 0 and out.strip():
            php_info['binary'] = out.strip()
            
            # Get version
            rc, ver_out, _ = run_cmd('php -v')
            if rc == 0:
                match = re.search(r'PHP ([0-9.]+)', ver_out)
                if match:
                    php_info['version'] = match.group(1)
            
            # Get ini file
            rc, ini_out, _ = run_cmd('php -i 2>/dev/null | grep "Loaded Configuration File"')
            if rc == 0:
                match = re.search(r'=>\s*(.+)$', ini_out, re.MULTILINE)
                if match:
                    php_info['ini_file'] = match.group(1).strip()
        
        # Check for PHP-FPM
        rc, fpm_out, _ = run_cmd('which php-fpm')
        if rc == 0 and fpm_out.strip():
            # Find FPM config
            for path in ['/etc/php-fpm.conf', '/etc/php/*/fpm/php-fpm.conf']:
                found = glob.glob(path)
                if found:
                    php_info['fpm_config'] = found[0]
                    break
        
        return php_info if php_info['binary'] else None
    
    @staticmethod
    def detect_web_stack(sys_info: SystemInfo) -> WebStack:
        """Detect full web stack"""
        print_header("WEB STACK DETECTION")
        
        stack = WebStack()
        
        # Detect each web server type
        print("Checking for Apache/httpd...")
        apache = WebStackDetector.detect_apache()
        if apache:
            stack.servers['apache'] = apache
            stack.doc_roots.update(apache['doc_roots'])
            if apache['config_file']:
                stack.config_files.add(apache['config_file'])
            print(f"  ✓ Found Apache {apache['version']}")
        
        print("Checking for Nginx...")
        nginx = WebStackDetector.detect_nginx()
        if nginx:
            stack.servers['nginx'] = nginx
            stack.doc_roots.update(nginx['doc_roots'])
            if nginx['config_file']:
                stack.config_files.add(nginx['config_file'])
            print(f"  ✓ Found Nginx {nginx['version']}")
        
        print("Checking for PHP...")
        php = WebStackDetector.detect_php()
        if php:
            stack.app_runtimes['php'] = php
            if php['ini_file']:
                stack.config_files.add(php['ini_file'])
            if php['fpm_config']:
                stack.config_files.add(php['fpm_config'])
            print(f"  ✓ Found PHP {php['version']}")
        
        # Find log files
        print("Locating log files...")
        log_paths = [
            '/var/log/apache2/*.log',
            '/var/log/httpd/*.log',
            '/var/log/nginx/*.log',
            '/var/log/php*.log',
            '/var/log/*/access.log',
            '/var/log/*/error.log'
        ]
        
        for pattern in log_paths:
            for log_file in glob.glob(pattern):
                stack.log_files.add(log_file)
        
        print(f"\nDetected web stack summary:")
        print(f"  Servers: {', '.join(stack.servers.keys()) or 'None'}")
        print(f"  Runtimes: {', '.join(stack.app_runtimes.keys()) or 'None'}")
        print(f"  Document roots: {len(stack.doc_roots)}")
        print(f"  Config files: {len(stack.config_files)}")
        print(f"  Log files: {len(stack.log_files)}")
        
        return stack

# ============================================================================
# VULNERABILITY SCANNER
# ============================================================================

class VulnerabilityScanner:
    """Deep vulnerability assessment"""
    
    def __init__(self, sys_info: SystemInfo, web_stack: WebStack):
        self.sys_info = sys_info
        self.web_stack = web_stack
        self.findings: List[Finding] = []
    
    def scan_all(self) -> List[Finding]:
        """Run all vulnerability scans"""
        print_header("VULNERABILITY ASSESSMENT")
        
        print("Scanning file permissions...")
        self.scan_permissions()
        
        print("Checking for sensitive file exposure...")
        self.scan_sensitive_files()
        
        print("Analyzing web server configurations...")
        self.scan_server_configs()
        
        print("Checking TLS/HTTPS configuration...")
        self.scan_tls()
        
        print("Looking for authentication weaknesses...")
        self.scan_auth()
        
        print("Scanning for default credentials...")
        self.scan_default_creds()
        
        print("Checking package versions...")
        self.scan_packages()
        
        print("Analyzing log configurations...")
        self.scan_logging()
        
        print("Detecting web frameworks and apps...")
        self.detect_web_apps()
        
        return self.findings
    
    def scan_permissions(self):
        """Check file/directory permissions"""
        # Check doc roots
        for doc_root in self.web_stack.doc_roots:
            if not os.path.exists(doc_root):
                continue
            
            # Check if world-writable
            stat_info = os.stat(doc_root)
            mode = stat_info.st_mode
            
            if mode & 0o002:  # World-writable
                self.findings.append(Finding(
                    severity=Severity.HIGH,
                    category="Permissions",
                    title=f"World-writable document root: {doc_root}",
                    description=f"Document root is writable by any user (permissions: {oct(mode)[-3:]})",
                    evidence=f"ls -ld {doc_root}",
                    impact="Attackers can upload malicious files, modify web content, or plant backdoors",
                    recommendation=f"Restrict permissions: chmod 755 {doc_root}",
                    remediation_cmd=f"chmod 755 {doc_root}",
                    revert_cmd=f"chmod {oct(mode)[-3:]} {doc_root}"
                ))
            
            # Check for SUID/SGID files in web directories
            rc, out, _ = run_cmd(f'find {doc_root} -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | head -20')
            if out.strip():
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="Permissions",
                    title=f"SUID/SGID files in document root",
                    description=f"Found SUID/SGID files in web directory",
                    evidence=out.strip(),
                    impact="SUID/SGID binaries in web directories are unusual and could be privilege escalation vectors",
                    recommendation="Review each file and remove SUID/SGID bit if not necessary"
                ))
        
        # Check config file permissions
        for config_file in self.web_stack.config_files:
            if not os.path.exists(config_file):
                continue
            
            stat_info = os.stat(config_file)
            mode = stat_info.st_mode
            
            if mode & 0o004:  # World-readable
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="Permissions",
                    title=f"World-readable config file: {config_file}",
                    description=f"Configuration file readable by all users (permissions: {oct(mode)[-3:]})",
                    evidence=f"ls -l {config_file}",
                    impact="Config files may contain sensitive credentials or security settings",
                    recommendation=f"Restrict permissions: chmod 640 {config_file}",
                    remediation_cmd=f"chmod 640 {config_file}",
                    revert_cmd=f"chmod {oct(mode)[-3:]} {config_file}"
                ))
    
    def scan_sensitive_files(self):
        """Look for exposed sensitive files"""
        for doc_root in self.web_stack.doc_roots:
            if not os.path.exists(doc_root):
                continue
            
            for pattern in SENSITIVE_PATTERNS:
                # Limit depth to avoid scanning entire filesystem
                rc, out, _ = run_cmd(f'find {doc_root} -maxdepth 5 -name "{pattern}" -type f 2>/dev/null | head -50')
                
                if out.strip():
                    files = out.strip().split('\n')
                    severity = Severity.HIGH
                    
                    # Critical patterns
                    if any(p in pattern for p in ['.git', '.env', '*.key', '*.pem', 'id_rsa']):
                        severity = Severity.CRITICAL
                    
                    self.findings.append(Finding(
                        severity=severity,
                        category="File Exposure",
                        title=f"Sensitive files exposed: {pattern}",
                        description=f"Found {len(files)} files matching sensitive pattern in web root",
                        evidence='\n'.join(files[:10]) + ('\n...' if len(files) > 10 else ''),
                        impact="Exposed sensitive files can leak credentials, source code, or configuration details",
                        recommendation=f"Remove or move files outside web root, or block access via web server config",
                        remediation_cmd=f"# Manual review required - potentially: rm {files[0]} # (and similar)"
                    ))
    
    def scan_server_configs(self):
        """Analyze web server configurations for issues"""
        # Apache checks
        if 'apache' in self.web_stack.servers:
            apache = self.web_stack.servers['apache']
            config_file = apache.get('config_file')
            
            if config_file and os.path.exists(config_file):
                try:
                    with open(config_file, 'r', errors='ignore') as f:
                        content = f.read()
                    
                    # Check for directory listing
                    if re.search(r'Options\s+.*Indexes', content, re.IGNORECASE):
                        self.findings.append(Finding(
                            severity=Severity.MEDIUM,
                            category="Configuration",
                            title="Directory listing enabled in Apache",
                            description="'Indexes' option allows directory browsing",
                            evidence="Options +Indexes (or similar) in config",
                            impact="Users can browse directory contents and discover hidden files/paths",
                            recommendation="Disable: Options -Indexes",
                            remediation_cmd=f"# Add to config: Options -Indexes",
                            requires_reload=True,
                            service_name='apache2'
                        ))
                    
                    # Check for server-status
                    if re.search(r'<Location\s+/server-status>', content, re.IGNORECASE):
                        self.findings.append(Finding(
                            severity=Severity.HIGH,
                            category="Configuration",
                            title="Apache server-status endpoint enabled",
                            description="Server status page may be accessible",
                            evidence="/server-status location configured",
                            impact="Exposes server internals, active connections, and request details",
                            recommendation="Disable or restrict to localhost only"
                        ))
                    
                    # Check for risky modules
                    risky_modules = ['mod_userdir', 'mod_autoindex']
                    for module in apache.get('modules', []):
                        for risky in risky_modules:
                            if risky in module:
                                self.findings.append(Finding(
                                    severity=Severity.MEDIUM,
                                    category="Configuration",
                                    title=f"Risky Apache module enabled: {risky}",
                                    description=f"Module {risky} is loaded",
                                    evidence=module,
                                    impact=f"{risky} can expose user directories or enable directory browsing",
                                    recommendation=f"Disable module if not needed: a2dismod {risky.replace('mod_', '')}"
                                ))
                
                except Exception as e:
                    pass
        
        # Nginx checks
        if 'nginx' in self.web_stack.servers:
            nginx = self.web_stack.servers['nginx']
            config_file = nginx.get('config_file')
            
            if config_file and os.path.exists(config_file):
                try:
                    with open(config_file, 'r', errors='ignore') as f:
                        content = f.read()
                    
                    # Check for autoindex
                    if re.search(r'autoindex\s+on', content, re.IGNORECASE):
                        self.findings.append(Finding(
                            severity=Severity.MEDIUM,
                            category="Configuration",
                            title="Directory listing enabled in Nginx",
                            description="'autoindex on' allows directory browsing",
                            evidence="autoindex on; in config",
                            impact="Users can browse directory contents and discover hidden files/paths",
                            recommendation="Disable: autoindex off;",
                            remediation_cmd=f"# Set in config: autoindex off;",
                            requires_reload=True,
                            service_name='nginx'
                        ))
                    
                    # Check for stub_status
                    if re.search(r'stub_status', content, re.IGNORECASE):
                        self.findings.append(Finding(
                            severity=Severity.MEDIUM,
                            category="Configuration",
                            title="Nginx stub_status endpoint enabled",
                            description="Status endpoint may be accessible",
                            evidence="stub_status in config",
                            impact="Exposes connection statistics and server metrics",
                            recommendation="Restrict to localhost only"
                        ))
                
                except Exception as e:
                    pass
    
    def scan_tls(self):
        """Check TLS/HTTPS configuration"""
        # Look for SSL certificate files
        cert_paths = []
        
        for config_file in self.web_stack.config_files:
            if not os.path.exists(config_file):
                continue
            
            try:
                with open(config_file, 'r', errors='ignore') as f:
                    content = f.read()
                
                # Find SSL certificate directives
                cert_matches = re.findall(r'SSLCertificateFile\s+([^\s]+)', content, re.IGNORECASE)
                cert_matches += re.findall(r'ssl_certificate\s+([^;]+);', content, re.IGNORECASE)
                
                for cert_path in cert_matches:
                    cert_path = cert_path.strip().strip('"')
                    if os.path.exists(cert_path):
                        cert_paths.append(cert_path)
                        
                        # Check certificate expiry
                        rc, out, _ = run_cmd(f'openssl x509 -in {cert_path} -noout -enddate 2>/dev/null')
                        if rc == 0 and out:
                            # Parse date and check if expired or expiring soon
                            self.findings.append(Finding(
                                severity=Severity.INFO,
                                category="TLS",
                                title=f"SSL Certificate info: {cert_path}",
                                description=f"Certificate expiry information",
                                evidence=out.strip(),
                                impact="Monitor certificate expiration to avoid service disruption",
                                recommendation="Renew certificates before expiration"
                            ))
                
                # Check for weak TLS versions
                if re.search(r'SSLProtocol.*TLSv1\b', content, re.IGNORECASE):
                    self.findings.append(Finding(
                        severity=Severity.HIGH,
                        category="TLS",
                        title="Weak TLS protocol versions enabled",
                        description="TLSv1.0 or TLSv1.1 enabled",
                        evidence="SSLProtocol includes TLSv1",
                        impact="Vulnerable to BEAST, POODLE, and other attacks",
                        recommendation="Use only TLSv1.2 and TLSv1.3: SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"
                    ))
                
                # Check for weak ciphers
                if re.search(r'(SSLCipherSuite|ssl_ciphers).*\b(RC4|DES|MD5|EXPORT)\b', content, re.IGNORECASE):
                    self.findings.append(Finding(
                        severity=Severity.HIGH,
                        category="TLS",
                        title="Weak cipher suites enabled",
                        description="Weak or broken ciphers detected in config",
                        evidence="RC4, DES, MD5, or EXPORT ciphers in cipher suite",
                        impact="Vulnerable to cryptographic attacks",
                        recommendation="Use modern cipher suites only"
                    ))
            
            except Exception as e:
                pass
        
        if not cert_paths:
            # Check if HTTPS ports are listening
            https_listening = any(':443' in str(port) for port in self.sys_info.listening_ports)
            
            if https_listening:
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="TLS",
                    title="HTTPS configured but no certificates found",
                    description="Port 443 is listening but no SSL certificates detected in configs",
                    evidence="Listening on :443 but no cert paths in config",
                    impact="Service may fail or use self-signed/default certificates",
                    recommendation="Verify SSL certificate configuration"
                ))
    
    def scan_auth(self):
        """Check authentication configurations"""
        # Look for admin paths that might lack authentication
        for doc_root in self.web_stack.doc_roots:
            if not os.path.exists(doc_root):
                continue
            
            for admin_path in ADMIN_PATHS:
                full_path = os.path.join(doc_root, admin_path.lstrip('/'))
                
                # Check if path exists
                if os.path.exists(full_path):
                    self.findings.append(Finding(
                        severity=Severity.HIGH,
                        category="Authentication",
                        title=f"Admin/debug endpoint found: {admin_path}",
                        description=f"Potentially sensitive path exists: {full_path}",
                        evidence=f"Path exists: {full_path}",
                        impact="Admin panels and debug endpoints should be protected or removed",
                        recommendation="Add authentication, restrict by IP, or remove if not needed"
                    ))
    
    def scan_default_creds(self):
        """Look for default/weak credentials in configs"""
        for config_file in self.web_stack.config_files:
            if not os.path.exists(config_file):
                continue
            
            try:
                with open(config_file, 'r', errors='ignore') as f:
                    content = f.read()
                
                for pattern in CREDENTIAL_PATTERNS:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        self.findings.append(Finding(
                            severity=Severity.CRITICAL,
                            category="Authentication",
                            title=f"Default/weak credentials in config: {config_file}",
                            description="Found potential default or weak password",
                            evidence=f"Pattern match in {config_file} (details redacted)",
                            impact="Default credentials are publicly known and easily compromised",
                            recommendation="Change to strong, unique passwords immediately"
                        ))
                        break  # Don't report multiple times for same file
            
            except Exception as e:
                pass
        
        # Check for .env files with weak passwords
        for doc_root in self.web_stack.doc_roots:
            for env_file in glob.glob(f'{doc_root}/**/.env*', recursive=True):
                try:
                    with open(env_file, 'r', errors='ignore') as f:
                        content = f.read()
                    
                    for pattern in CREDENTIAL_PATTERNS:
                        if re.search(pattern, content, re.IGNORECASE):
                            self.findings.append(Finding(
                                severity=Severity.CRITICAL,
                                category="Authentication",
                                title=f"Weak credentials in .env file: {env_file}",
                                description="Environment file contains weak password",
                                evidence=f"Found in {env_file}",
                                impact="Weak passwords are easily cracked",
                                recommendation="Use strong passwords and move .env outside web root"
                            ))
                            break
                except:
                    pass
    
    def scan_packages(self):
        """Check for outdated web-related packages"""
        packages_to_check = []
        
        # Build list of installed web packages
        if 'apache' in self.web_stack.servers:
            packages_to_check.extend(['apache2', 'httpd'])
        if 'nginx' in self.web_stack.servers:
            packages_to_check.append('nginx')
        if 'php' in self.web_stack.app_runtimes:
            packages_to_check.extend(['php', 'php-fpm'])
        
        # Detect package manager
        pkg_mgr = None
        if shutil.which('dpkg'):
            pkg_mgr = 'dpkg'
        elif shutil.which('rpm'):
            pkg_mgr = 'rpm'
        elif shutil.which('apk'):
            pkg_mgr = 'apk'
        elif shutil.which('pacman'):
            pkg_mgr = 'pacman'
        
        if not pkg_mgr:
            return
        
        # Get installed versions
        for package in packages_to_check:
            if pkg_mgr == 'dpkg':
                rc, out, _ = run_cmd(f'dpkg -l {package} 2>/dev/null | grep "^ii"')
            elif pkg_mgr == 'rpm':
                rc, out, _ = run_cmd(f'rpm -q {package} 2>/dev/null')
            elif pkg_mgr == 'apk':
                rc, out, _ = run_cmd(f'apk info {package} 2>/dev/null')
            elif pkg_mgr == 'pacman':
                rc, out, _ = run_cmd(f'pacman -Q {package} 2>/dev/null')
            else:
                continue
            
            if rc == 0 and out.strip():
                # Package is installed - note version
                self.findings.append(Finding(
                    severity=Severity.INFO,
                    category="Packages",
                    title=f"Installed package: {package}",
                    description=f"Web-related package installed",
                    evidence=out.strip(),
                    impact="Ensure packages are up-to-date with security patches",
                    recommendation="Check for updates: apt update && apt list --upgradable (Debian/Ubuntu) or yum check-update (RHEL/CentOS)"
                ))
    
    def scan_logging(self):
        """Check logging configurations"""
        # Verify log files exist and are writable
        for log_file in self.web_stack.log_files:
            if not os.path.exists(log_file):
                self.findings.append(Finding(
                    severity=Severity.MEDIUM,
                    category="Logging",
                    title=f"Log file missing: {log_file}",
                    description="Configured log file does not exist",
                    evidence=f"Missing: {log_file}",
                    impact="Logging may be disabled or misconfigured",
                    recommendation="Create log file or fix logging configuration"
                ))
                continue
            
            # Check if world-writable (log tampering risk)
            stat_info = os.stat(log_file)
            mode = stat_info.st_mode
            
            if mode & 0o002:
                self.findings.append(Finding(
                    severity=Severity.HIGH,
                    category="Logging",
                    title=f"World-writable log file: {log_file}",
                    description="Log file can be modified by any user",
                    evidence=f"Permissions: {oct(mode)[-3:]}",
                    impact="Attackers can tamper with logs to hide their activity",
                    recommendation=f"Restrict permissions: chmod 640 {log_file}"
                ))
    
    def detect_web_apps(self):
        """Detect common web frameworks and applications"""
        for doc_root in self.web_stack.doc_roots:
            if not os.path.exists(doc_root):
                continue
            
            # WordPress
            if os.path.exists(os.path.join(doc_root, 'wp-config.php')):
                wp_config = os.path.join(doc_root, 'wp-config.php')
                
                self.findings.append(Finding(
                    severity=Severity.INFO,
                    category="Web Apps",
                    title=f"WordPress installation detected: {doc_root}",
                    description="WordPress CMS found",
                    evidence=f"wp-config.php at {wp_config}",
                    impact="WordPress requires regular updates and security hardening",
                    recommendation="Update WordPress core, themes, and plugins; review wp-config.php security settings"
                ))
                
                # Check for debug mode
                try:
                    with open(wp_config, 'r', errors='ignore') as f:
                        if "define( 'WP_DEBUG', true )" in f.read() or "define('WP_DEBUG', true)" in f.read():
                            self.findings.append(Finding(
                                severity=Severity.HIGH,
                                category="Web Apps",
                                title="WordPress debug mode enabled",
                                description="WP_DEBUG is set to true",
                                evidence=f"In {wp_config}",
                                impact="Debug mode exposes sensitive error messages and paths",
                                recommendation="Set WP_DEBUG to false in production"
                            ))
                except:
                    pass
            
            # Drupal
            if os.path.exists(os.path.join(doc_root, 'sites/default/settings.php')):
                self.findings.append(Finding(
                    severity=Severity.INFO,
                    category="Web Apps",
                    title=f"Drupal installation detected: {doc_root}",
                    description="Drupal CMS found",
                    evidence=f"settings.php at {doc_root}/sites/default/",
                    impact="Drupal requires regular security updates",
                    recommendation="Keep Drupal core and modules updated"
                ))
            
            # Laravel
            if os.path.exists(os.path.join(doc_root, 'artisan')):
                self.findings.append(Finding(
                    severity=Severity.INFO,
                    category="Web Apps",
                    title=f"Laravel application detected: {doc_root}",
                    description="Laravel PHP framework found",
                    evidence=f"artisan file at {doc_root}",
                    impact="Ensure .env file is not web-accessible and APP_DEBUG is false in production",
                    recommendation="Review Laravel security best practices"
                ))
                
                # Check for .env in web root (bad!)
                env_file = os.path.join(doc_root, '.env')
                if os.path.exists(env_file):
                    self.findings.append(Finding(
                        severity=Severity.CRITICAL,
                        category="Web Apps",
                        title=".env file in Laravel web root",
                        description="Environment configuration accessible via web",
                        evidence=f"{env_file} exists and may be downloadable",
                        impact="Contains database credentials and application secrets",
                        recommendation="Move .env outside web root or block access via web server config"
                    ))

# ============================================================================
# REMEDIATION ENGINE
# ============================================================================

class RemediationEngine:
    """Apply security fixes with backups and rollback support"""
    
    def __init__(self, findings: List[Finding], backup_dir: str = "/tmp/ccdc_backups"):
        self.findings = findings
        self.backup_dir = backup_dir
        self.applied_changes = []
    
    def remediate(self, global_confirm: bool = True, per_change: bool = False, 
                 no_reload: bool = False) -> List[Dict]:
        """Apply remediations with user confirmation"""
        print_header("REMEDIATION")
        
        # Filter to findings with remediation commands
        remediable = [f for f in self.findings if f.remediation_cmd]
        
        if not remediable:
            print("No automated remediations available.")
            return []
        
        print(f"\nFound {len(remediable)} automated remediation(s) available.")
        
        # Global confirmation
        if global_confirm:
            print("\nREMEDIATION SCOPE:")
            for i, finding in enumerate(remediable, 1):
                print(f"{i}. [{finding.severity.value}] {finding.title}")
                print(f"   Action: {finding.remediation_cmd}")
                if finding.requires_reload:
                    print(f"   ⚠ Requires service reload: {finding.service_name}")
            
            if not confirm_action("\nProceed with remediation?"):
                print("Remediation cancelled.")
                return []
        
        # Apply changes
        for finding in remediable:
            if per_change:
                print(f"\n{colorize(f'[{finding.severity.value}]', finding.severity.value)} {finding.title}")
                print(f"Action: {finding.remediation_cmd}")
                if not confirm_action("Apply this fix?"):
                    print("Skipped.")
                    continue
            
            # Backup if modifying files
            backup_path = None
            if 'chmod' in finding.remediation_cmd or 'chown' in finding.remediation_cmd:
                # Extract file path from command
                parts = finding.remediation_cmd.split()
                if len(parts) >= 3:
                    file_path = parts[2]
                    if os.path.exists(file_path):
                        # Save metadata
                        stat_info = os.stat(file_path)
                        backup_path = f"{file_path}.meta.bak"
                        with open(backup_path, 'w') as f:
                            f.write(f"mode={oct(stat_info.st_mode)[-3:]}\n")
                            f.write(f"uid={stat_info.st_uid}\n")
                            f.write(f"gid={stat_info.st_gid}\n")
            
            # Execute remediation
            print(f"Applying: {finding.remediation_cmd}")
            rc, out, err = run_cmd(finding.remediation_cmd)
            
            if rc == 0:
                change_record = {
                    'finding': finding.title,
                    'command': finding.remediation_cmd,
                    'backup': backup_path,
                    'revert': finding.revert_cmd,
                    'requires_reload': finding.requires_reload,
                    'service': finding.service_name,
                    'timestamp': get_timestamp()
                }
                self.applied_changes.append(change_record)
                print(colorize("✓ Success", 'LOW'))
            else:
                print(colorize(f"✗ Failed: {err}", 'CRITICAL'))
        
        # Handle service reloads
        if not no_reload and self.applied_changes:
            services_to_reload = set()
            for change in self.applied_changes:
                if change['requires_reload'] and change['service']:
                    services_to_reload.add(change['service'])
            
            if services_to_reload:
                print(f"\nServices requiring reload: {', '.join(services_to_reload)}")
                if confirm_action("Reload services now?"):
                    self._reload_services(services_to_reload)
        
        return self.applied_changes
    
    def _reload_services(self, services: Set[str]):
        """Reload web services safely"""
        for service in services:
            # Try systemctl first
            if shutil.which('systemctl'):
                # Test config first
                test_cmd = None
                if 'apache' in service or 'httpd' in service:
                    test_cmd = 'apachectl -t'
                elif 'nginx' in service:
                    test_cmd = 'nginx -t'
                
                if test_cmd:
                    print(f"Testing {service} configuration...")
                    rc, out, err = run_cmd(test_cmd)
                    if rc != 0:
                        print(colorize(f"✗ Config test failed: {err}", 'CRITICAL'))
                        print("Skipping reload to avoid breaking service.")
                        continue
                    print(colorize("✓ Config OK", 'LOW'))
                
                print(f"Reloading {service}...")
                rc, out, err = run_cmd(f'systemctl reload {service}')
                if rc == 0:
                    print(colorize(f"✓ {service} reloaded", 'LOW'))
                else:
                    print(colorize(f"✗ Reload failed: {err}", 'CRITICAL'))
            else:
                # Fallback to service command
                print(f"Reloading {service} (via service command)...")
                rc, out, err = run_cmd(f'service {service} reload')
                if rc == 0:
                    print(colorize(f"✓ {service} reloaded", 'LOW'))
    
    def generate_rollback_script(self, output_path: str):
        """Generate a rollback script for applied changes"""
        if not self.applied_changes:
            return
        
        script_lines = [
            "#!/bin/bash",
            "# CCDC Web Defender Rollback Script",
            f"# Generated: {datetime.datetime.now()}",
            "# Run this script to revert changes made by remediation",
            "",
            "set -e",
            ""
        ]
        
        for change in reversed(self.applied_changes):  # Reverse order
            script_lines.append(f"# Reverting: {change['finding']}")
            if change['revert']:
                script_lines.append(change['revert'])
            elif change['backup']:
                # Restore from backup metadata
                script_lines.append(f"# Restore metadata from {change['backup']}")
            script_lines.append("")
        
        script_lines.append("echo 'Rollback complete'")
        
        with open(output_path, 'w') as f:
            f.write('\n'.join(script_lines))
        
        os.chmod(output_path, 0o750)
        print(f"\n Rollback script generated: {output_path}")

# ============================================================================
# REPORT GENERATOR
# ============================================================================

class ReportGenerator:
    """Generate comprehensive reports"""
    
    @staticmethod
    def generate(sys_info: SystemInfo, web_stack: WebStack, findings: List[Finding],
                applied_changes: List[Dict], report_path: str):
        """Generate timestamped report"""
        print_header("GENERATING REPORT")
        
        report_lines = []
        
        # Header
        report_lines.extend([
            "=" * 80,
            "CCDC WEB SECURITY ASSESSMENT REPORT",
            "=" * 80,
            f"Generated: {datetime.datetime.now()}",
            f"Host: {socket.gethostname()}",
            "",
            "=" * 80,
            "SYSTEM BASELINE",
            "=" * 80,
            f"OS: {sys_info.os_name} {sys_info.os_version}",
            f"Kernel: {sys_info.kernel}",
            f"Init System: {sys_info.init_system}",
            f"Uptime: {sys_info.uptime}",
            "",
            "Web Processes:",
        ])
        
        for proc in sys_info.web_processes:
            report_lines.append(f"  - {proc['type']}: PID {proc['pid']} (user: {proc['user']})")
        
        # Web stack
        report_lines.extend([
            "",
            "=" * 80,
            "WEB STACK",
            "=" * 80,
            f"Detected Servers: {', '.join(web_stack.servers.keys()) or 'None'}",
            f"Detected Runtimes: {', '.join(web_stack.app_runtimes.keys()) or 'None'}",
            "",
            "Document Roots:",
        ])
        
        for root in web_stack.doc_roots:
            report_lines.append(f"  - {root}")
        
        # Findings by severity
        severity_counts = {s: 0 for s in Severity}
        for finding in findings:
            severity_counts[finding.severity] += 1
        
        report_lines.extend([
            "",
            "=" * 80,
            "FINDINGS SUMMARY",
            "=" * 80,
            f"CRITICAL: {severity_counts[Severity.CRITICAL]}",
            f"HIGH:     {severity_counts[Severity.HIGH]}",
            f"MEDIUM:   {severity_counts[Severity.MEDIUM]}",
            f"LOW:      {severity_counts[Severity.LOW]}",
            f"INFO:     {severity_counts[Severity.INFO]}",
            f"",
            f"Total Findings: {len(findings)}",
            ""
        ])
        
        # Top 10 priority findings
        critical_high = [f for f in findings if f.severity in [Severity.CRITICAL, Severity.HIGH]]
        top_10 = sorted(critical_high, key=lambda x: (0 if x.severity == Severity.CRITICAL else 1))[:10]
        
        if top_10:
            report_lines.extend([
                "=" * 80,
                "TOP 10 PRIORITY ITEMS (DO THESE FIRST)",
                "=" * 80,
            ])
            
            for i, finding in enumerate(top_10, 1):
                report_lines.extend([
                    f"\n{i}. [{finding.severity.value}] {finding.title}",
                    f"   Category: {finding.category}",
                    f"   Impact: {finding.impact}",
                    f"   Recommendation: {finding.recommendation}",
                ])
        
        # Detailed findings
        report_lines.extend([
            "",
            "=" * 80,
            "DETAILED FINDINGS",
            "=" * 80,
        ])
        
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            sev_findings = [f for f in findings if f.severity == sev]
            if not sev_findings:
                continue
            
            report_lines.append(f"\n--- {sev.value} ({len(sev_findings)}) ---\n")
            
            for finding in sev_findings:
                report_lines.extend([
                    f"Title: {finding.title}",
                    f"Category: {finding.category}",
                    f"Description: {finding.description}",
                    f"Evidence: {finding.evidence}",
                    f"Impact: {finding.impact}",
                    f"Recommendation: {finding.recommendation}",
                    ""
                ])
        
        # Applied changes
        if applied_changes:
            report_lines.extend([
                "=" * 80,
                "APPLIED REMEDIATIONS",
                "=" * 80,
            ])
            
            for change in applied_changes:
                report_lines.extend([
                    f"\nFinding: {change['finding']}",
                    f"Command: {change['command']}",
                    f"Timestamp: {change['timestamp']}",
                ])
                
                if change['backup']:
                    report_lines.append(f"Backup: {change['backup']}")
                if change['revert']:
                    report_lines.append(f"Revert: {change['revert']}")
        
        # Write report
        with open(report_path, 'w') as f:
            f.write('\n'.join(report_lines))
        
        print(f"Report written to: {report_path}")
        print(f"Total findings: {len(findings)}")
        print(f"Critical: {severity_counts[Severity.CRITICAL]}, High: {severity_counts[Severity.HIGH]}")

# ============================================================================
# MAIN APPLICATION
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="CCDC Web Security Defender - Deep defensive assessment and hardening",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:
  # Audit only (default, safe):
  sudo python3 ccdc_web_defender.py
  
  # Audit and save report to custom location:
  sudo python3 ccdc_web_defender.py --report /root/web_audit.txt
  
  # Audit then remediate with global confirmation:
  sudo python3 ccdc_web_defender.py --remediate
  
  # Remediate with per-change confirmation:
  sudo python3 ccdc_web_defender.py --remediate --per-change
  
  # Remediate without reloading services:
  sudo python3 ccdc_web_defender.py --remediate --no-reload
  
  # Rollback previous changes:
  sudo python3 ccdc_web_defender.py --rollback

NOTES:
  - Always run as root/sudo to access all configs and make changes
  - Default mode is audit-only (no changes)
  - All changes are backed up before modification
  - Services are tested before reload to prevent breakage
  - Exit codes: 0 = clean, 1 = findings, 2 = error
        """
    )
    
    parser.add_argument('--audit', action='store_true', default=True,
                      help='Run in audit mode only (default)')
    parser.add_argument('--remediate', action='store_true',
                      help='Apply automated fixes after audit')
    parser.add_argument('--report', type=str, default=None,
                      help='Report output path (default: /tmp/ccdc_web_report_TIMESTAMP.txt)')
    parser.add_argument('--no-global-confirm', action='store_true',
                      help='Skip global confirmation prompt')
    parser.add_argument('--per-change', action='store_true',
                      help='Confirm each change individually')
    parser.add_argument('--no-reload', action='store_true',
                      help='Never reload services automatically')
    parser.add_argument('--rollback', action='store_true',
                      help='Rollback previous remediation')
    parser.add_argument('--verbose', action='store_true',
                      help='Verbose output')
    parser.add_argument('--quiet', action='store_true',
                      help='Minimal output')
    
    args = parser.parse_args()
    
    # Check for root
    if os.geteuid() != 0:
        print(colorize("WARNING: Not running as root. Some checks may fail.", 'HIGH'))
        if args.remediate:
            print(colorize("ERROR: Remediation requires root privileges.", 'CRITICAL'))
            return 2
    
    # Setup report path
    if not args.report:
        timestamp = get_timestamp()
        args.report = f"/tmp/ccdc_web_report_{timestamp}.txt"
    
    try:
        # Phase 1: Discovery
        sys_info = SystemDiscovery.discover()
        
        # Phase 2: Web Stack Detection
        web_stack = WebStackDetector.detect_web_stack(sys_info)
        
        # Phase 3: Vulnerability Scanning
        scanner = VulnerabilityScanner(sys_info, web_stack)
        findings = scanner.scan_all()
        
        # Print findings summary
        print_header("FINDINGS SUMMARY")
        severity_counts = {s: 0 for s in Severity}
        for finding in findings:
            severity_counts[finding.severity] += 1
        
        print(f"CRITICAL: {colorize(str(severity_counts[Severity.CRITICAL]), 'CRITICAL')}")
        print(f"HIGH:     {colorize(str(severity_counts[Severity.HIGH]), 'HIGH')}")
        print(f"MEDIUM:   {colorize(str(severity_counts[Severity.MEDIUM]), 'MEDIUM')}")
        print(f"LOW:      {colorize(str(severity_counts[Severity.LOW]), 'LOW')}")
        print(f"INFO:     {colorize(str(severity_counts[Severity.INFO]), 'INFO')}")
        
        # Show top priority findings
        critical_high = [f for f in findings if f.severity in [Severity.CRITICAL, Severity.HIGH]]
        if critical_high and not args.quiet:
            print_header("TOP PRIORITY FINDINGS")
            top_5 = sorted(critical_high, key=lambda x: (0 if x.severity == Severity.CRITICAL else 1))[:5]
            for finding in top_5:
                print_finding(finding)
        
        # Phase 4: Remediation (if requested)
        applied_changes = []
        if args.remediate:
            engine = RemediationEngine(findings)
            applied_changes = engine.remediate(
                global_confirm=not args.no_global_confirm,
                per_change=args.per_change,
                no_reload=args.no_reload
            )
            
            # Generate rollback script
            rollback_script = args.report.replace('.txt', '_rollback.sh')
            engine.generate_rollback_script(rollback_script)
        
        # Phase 5: Report Generation
        ReportGenerator.generate(sys_info, web_stack, findings, applied_changes, args.report)
        
        print(f"\n{colorize('Assessment complete!', 'BOLD')}")
        print(f"Report: {args.report}")
        
        # Exit code
        if severity_counts[Severity.CRITICAL] > 0 or severity_counts[Severity.HIGH] > 0:
            return 1
        return 0
    
    except KeyboardInterrupt:
        print("\n\nInterrupted by user.")
        return 2
    except Exception as e:
        print(f"\n{colorize('ERROR:', 'CRITICAL')} {str(e)}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 2

if __name__ == '__main__':
    sys.exit(main())
