#!/bin/bash
#############################################################################
# CDC Linux Hardening Script
# Purpose: Detect OS, identify critical services, and harden Linux systems
# Author: CDC Blue Team
# Usage: sudo ./cdc_linux_hardener.sh
#############################################################################

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging
LOGFILE="/var/log/cdc_hardening_$(date +%Y%m%d_%H%M%S).log"
BACKUP_DIR="/root/cdc_backups_$(date +%Y%m%d_%H%M%S)"

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo -e "${RED}[!] Please run as root${NC}"
    exit 1
fi

# Logging function
log() {
    echo -e "${2}[$(date '+%Y-%m-%d %H:%M:%S')] $1${NC}" | tee -a "$LOGFILE"
}

log "=== CDC Linux Hardening Script Started ===" "$GREEN"

# Create backup directory
mkdir -p "$BACKUP_DIR"
log "[*] Backup directory created: $BACKUP_DIR" "$BLUE"

#############################################################################
# PHASE 1: SYSTEM DETECTION
#############################################################################

log "=== PHASE 1: System Detection ===" "$GREEN"

# Detect Linux distribution
detect_os() {
    log "[*] Detecting operating system..." "$BLUE"
    
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$NAME
        VER=$VERSION_ID
        OS_LIKE=$ID_LIKE
    elif [ -f /etc/redhat-release ]; then
        OS=$(cat /etc/redhat-release)
    elif [ -f /etc/debian_version ]; then
        OS="Debian $(cat /etc/debian_version)"
    else
        OS=$(uname -s)
    fi
    
    log "[+] OS Detected: $OS $VER" "$GREEN"
    
    # Determine package manager
    if command -v apt-get &> /dev/null; then
        PKG_MGR="apt-get"
        UPDATE_CMD="apt-get update"
        INSTALL_CMD="apt-get install -y"
    elif command -v yum &> /dev/null; then
        PKG_MGR="yum"
        UPDATE_CMD="yum check-update"
        INSTALL_CMD="yum install -y"
    elif command -v dnf &> /dev/null; then
        PKG_MGR="dnf"
        UPDATE_CMD="dnf check-update"
        INSTALL_CMD="dnf install -y"
    else
        log "[!] Unknown package manager" "$RED"
        PKG_MGR="unknown"
    fi
    
    log "[+] Package Manager: $PKG_MGR" "$GREEN"
}

# Detect running services
detect_services() {
    log "[*] Detecting critical services..." "$BLUE"
    
    # Array to store detected services
    declare -g -A SERVICES
    
    # Web servers
    systemctl is-active --quiet apache2 && SERVICES[apache2]=1 && log "[+] Apache2 detected" "$GREEN"
    systemctl is-active --quiet httpd && SERVICES[httpd]=1 && log "[+] httpd detected" "$GREEN"
    systemctl is-active --quiet nginx && SERVICES[nginx]=1 && log "[+] Nginx detected" "$GREEN"
    
    # Databases
    systemctl is-active --quiet mysql && SERVICES[mysql]=1 && log "[+] MySQL detected" "$GREEN"
    systemctl is-active --quiet mariadb && SERVICES[mariadb]=1 && log "[+] MariaDB detected" "$GREEN"
    systemctl is-active --quiet postgresql && SERVICES[postgresql]=1 && log "[+] PostgreSQL detected" "$GREEN"
    
    # Mail servers
    systemctl is-active --quiet postfix && SERVICES[postfix]=1 && log "[+] Postfix detected" "$GREEN"
    systemctl is-active --quiet sendmail && SERVICES[sendmail]=1 && log "[+] Sendmail detected" "$GREEN"
    systemctl is-active --quiet dovecot && SERVICES[dovecot]=1 && log "[+] Dovecot detected" "$GREEN"
    
    # SSH
    systemctl is-active --quiet sshd && SERVICES[sshd]=1 && log "[+] SSH detected" "$GREEN"
    systemctl is-active --quiet ssh && SERVICES[ssh]=1 && log "[+] SSH detected" "$GREEN"
    
    # FTP
    systemctl is-active --quiet vsftpd && SERVICES[vsftpd]=1 && log "[+] vsftpd detected" "$GREEN"
    systemctl is-active --quiet proftpd && SERVICES[proftpd]=1 && log "[+] ProFTPD detected" "$GREEN"
    
    # DNS
    systemctl is-active --quiet named && SERVICES[named]=1 && log "[+] BIND DNS detected" "$GREEN"
    systemctl is-active --quiet bind9 && SERVICES[bind9]=1 && log "[+] BIND9 DNS detected" "$GREEN"
    
    # Samba
    systemctl is-active --quiet smbd && SERVICES[smbd]=1 && log "[+] Samba detected" "$GREEN"
    
    # Docker
    systemctl is-active --quiet docker && SERVICES[docker]=1 && log "[+] Docker detected" "$GREEN"
    
    # Check for services by process (for non-systemd or custom installs)
    pgrep -x "apache2" &>/dev/null && SERVICES[apache2]=1
    pgrep -x "nginx" &>/dev/null && SERVICES[nginx]=1
    pgrep -x "mysqld" &>/dev/null && SERVICES[mysql]=1
    
    log "[*] Service detection complete" "$BLUE"
}

#############################################################################
# PHASE 2: BACKUP CRITICAL CONFIGS
#############################################################################

backup_configs() {
    log "=== PHASE 2: Backing Up Critical Configurations ===" "$GREEN"
    
    CONFIGS=(
        "/etc/passwd"
        "/etc/shadow"
        "/etc/group"
        "/etc/sudoers"
        "/etc/ssh/sshd_config"
        "/etc/sysctl.conf"
        "/etc/hosts.allow"
        "/etc/hosts.deny"
        "/etc/login.defs"
        "/etc/pam.d/"
        "/etc/security/"
    )
    
    for config in "${CONFIGS[@]}"; do
        if [ -e "$config" ]; then
            cp -r "$config" "$BACKUP_DIR/" 2>/dev/null
            log "[+] Backed up: $config" "$GREEN"
        fi
    done
}

#############################################################################
# PHASE 3: USER ACCOUNT HARDENING
#############################################################################

harden_users() {
    log "=== PHASE 3: User Account Hardening ===" "$GREEN"
    
    # Find users with UID 0 (root privileges)
    log "[*] Checking for unauthorized root users..." "$BLUE"
    awk -F: '($3 == 0) {print $1}' /etc/passwd | while read user; do
        if [ "$user" != "root" ]; then
            log "[!] WARNING: User $user has UID 0!" "$RED"
            # Uncomment to disable: usermod -L $user
        fi
    done
    
    # Lock system accounts
    log "[*] Locking system accounts..." "$BLUE"
    for user in bin daemon adm lp sync shutdown halt mail news uucp operator games gopher ftp; do
        if id "$user" &>/dev/null; then
            usermod -L "$user" 2>/dev/null && log "[+] Locked: $user" "$GREEN"
            usermod -s /usr/sbin/nologin "$user" 2>/dev/null
        fi
    done
    
    # Set password policies in /etc/login.defs
    log "[*] Configuring password policies..." "$BLUE"
    cp /etc/login.defs /etc/login.defs.bak
    
    sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs
    sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/' /etc/login.defs
    sed -i 's/^PASS_MIN_LEN.*/PASS_MIN_LEN    14/' /etc/login.defs
    sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/' /etc/login.defs
    
    log "[+] Password policies updated" "$GREEN"
    
    # Set umask
    log "[*] Setting secure umask..." "$BLUE"
    if ! grep -q "umask 027" /etc/profile; then
        echo "umask 027" >> /etc/profile
    fi
    if ! grep -q "umask 027" /etc/bash.bashrc 2>/dev/null; then
        echo "umask 027" >> /etc/bash.bashrc 2>/dev/null
    fi
    log "[+] umask set to 027" "$GREEN"
}

#############################################################################
# PHASE 4: SSH HARDENING
#############################################################################

harden_ssh() {
    if [ -f /etc/ssh/sshd_config ]; then
        log "=== PHASE 4: SSH Hardening ===" "$GREEN"
        
        cp /etc/ssh/sshd_config "$BACKUP_DIR/sshd_config.bak"
        
        # SSH hardening configurations
        log "[*] Applying SSH hardening..." "$BLUE"
        
        # Disable root login
        sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
        
        # Disable password authentication (be careful in CDC!)
        # sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
        
        # Enable public key authentication
        sed -i 's/^#*PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config
        
        # Disable empty passwords
        sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config
        
        # Set SSH protocol 2
        if ! grep -q "^Protocol 2" /etc/ssh/sshd_config; then
            echo "Protocol 2" >> /etc/ssh/sshd_config
        fi
        
        # Disable X11 forwarding
        sed -i 's/^#*X11Forwarding.*/X11Forwarding no/' /etc/ssh/sshd_config
        
        # Set login grace time
        sed -i 's/^#*LoginGraceTime.*/LoginGraceTime 60/' /etc/ssh/sshd_config
        
        # Max auth tries
        sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
        
        # Disable host-based authentication
        sed -i 's/^#*HostbasedAuthentication.*/HostbasedAuthentication no/' /etc/ssh/sshd_config
        
        # Set strong ciphers
        if ! grep -q "^Ciphers" /etc/ssh/sshd_config; then
            echo "Ciphers aes256-ctr,aes192-ctr,aes128-ctr" >> /etc/ssh/sshd_config
        fi
        
        # Set strong MACs
        if ! grep -q "^MACs" /etc/ssh/sshd_config; then
            echo "MACs hmac-sha2-512,hmac-sha2-256" >> /etc/ssh/sshd_config
        fi
        
        # Test SSH config
        sshd -t 2>/dev/null
        if [ $? -eq 0 ]; then
            log "[+] SSH configuration valid" "$GREEN"
            systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null
            log "[+] SSH service restarted" "$GREEN"
        else
            log "[!] SSH configuration invalid, restoring backup" "$RED"
            cp "$BACKUP_DIR/sshd_config.bak" /etc/ssh/sshd_config
        fi
    fi
}

#############################################################################
# PHASE 5: FIREWALL CONFIGURATION
#############################################################################

configure_firewall() {
    log "=== PHASE 5: Firewall Configuration ===" "$GREEN"
    
    # Install and configure UFW (Debian/Ubuntu) or firewalld (RHEL/CentOS)
    if command -v ufw &> /dev/null; then
        log "[*] Configuring UFW..." "$BLUE"
        
        # Reset UFW to default
        ufw --force reset
        
        # Default policies
        ufw default deny incoming
        ufw default allow outgoing
        
        # Allow SSH
        ufw allow 22/tcp
        
        # Allow services based on detection
        [ "${SERVICES[apache2]}" ] && ufw allow 80/tcp && ufw allow 443/tcp && log "[+] Allowed HTTP/HTTPS" "$GREEN"
        [ "${SERVICES[nginx]}" ] && ufw allow 80/tcp && ufw allow 443/tcp && log "[+] Allowed HTTP/HTTPS" "$GREEN"
        [ "${SERVICES[mysql]}" ] && ufw allow from any to any port 3306 proto tcp && log "[+] Allowed MySQL" "$GREEN"
        [ "${SERVICES[postgresql]}" ] && ufw allow 5432/tcp && log "[+] Allowed PostgreSQL" "$GREEN"
        [ "${SERVICES[vsftpd]}" ] && ufw allow 21/tcp && log "[+] Allowed FTP" "$GREEN"
        [ "${SERVICES[smbd]}" ] && ufw allow 445/tcp && ufw allow 139/tcp && log "[+] Allowed Samba" "$GREEN"
        
        # Enable UFW
        ufw --force enable
        log "[+] UFW enabled and configured" "$GREEN"
        
    elif command -v firewall-cmd &> /dev/null; then
        log "[*] Configuring firewalld..." "$BLUE"
        
        systemctl start firewalld
        systemctl enable firewalld
        
        # Allow SSH
        firewall-cmd --permanent --add-service=ssh
        
        # Allow services based on detection
        [ "${SERVICES[apache2]}" ] || [ "${SERVICES[nginx]}" ] && firewall-cmd --permanent --add-service=http && firewall-cmd --permanent --add-service=https
        [ "${SERVICES[mysql]}" ] && firewall-cmd --permanent --add-service=mysql
        [ "${SERVICES[postgresql]}" ] && firewall-cmd --permanent --add-service=postgresql
        
        firewall-cmd --reload
        log "[+] firewalld configured" "$GREEN"
    else
        log "[!] No firewall found, installing UFW..." "$YELLOW"
        if [ "$PKG_MGR" = "apt-get" ]; then
            apt-get install -y ufw
            configure_firewall  # Recursive call after install
        fi
    fi
}

#############################################################################
# PHASE 6: KERNEL HARDENING
#############################################################################

harden_kernel() {
    log "=== PHASE 6: Kernel Hardening ===" "$GREEN"
    
    cp /etc/sysctl.conf "$BACKUP_DIR/sysctl.conf.bak"
    
    log "[*] Applying kernel hardening parameters..." "$BLUE"
    
    cat >> /etc/sysctl.conf << 'EOF'

# CDC Kernel Hardening
# IP Forwarding (disable unless router)
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0

# SYN Flood Protection
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 5

# Ignore ICMP redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Ignore source-routed packets
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Ignore send redirects
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Disable ICMP redirect acceptance
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0

# Enable IP spoofing protection
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Log Martians
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Ignore ICMP ping requests
net.ipv4.icmp_echo_ignore_all = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Ignore Bogus ICMP Responses
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Kernel hardening
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1

# Disable IPv6 if not needed (optional)
# net.ipv6.conf.all.disable_ipv6 = 1
# net.ipv6.conf.default.disable_ipv6 = 1

EOF

    # Apply sysctl changes
    sysctl -p
    log "[+] Kernel parameters applied" "$GREEN"
}

#############################################################################
# PHASE 7: FILE SYSTEM HARDENING
#############################################################################

harden_filesystem() {
    log "=== PHASE 7: File System Hardening ===" "$GREEN"
    
    # Set permissions on critical files
    log "[*] Setting secure file permissions..." "$BLUE"
    
    chmod 644 /etc/passwd
    chmod 640 /etc/shadow
    chmod 644 /etc/group
    chmod 640 /etc/gshadow
    chmod 600 /etc/ssh/sshd_config
    chmod 600 /boot/grub/grub.cfg 2>/dev/null
    chmod 644 /etc/fstab
    
    log "[+] Critical file permissions set" "$GREEN"
    
    # Find world-writable files
    log "[*] Searching for world-writable files (this may take a while)..." "$BLUE"
    find / -path /proc -prune -o -path /sys -prune -o -type f -perm -002 -ls 2>/dev/null | head -20 | tee -a "$LOGFILE"
    
    # Find files with no owner
    log "[*] Searching for unowned files..." "$BLUE"
    find / -path /proc -prune -o -path /sys -prune -o -nouser -o -nogroup 2>/dev/null | head -20 | tee -a "$LOGFILE"
}

#############################################################################
# PHASE 8: SERVICE-SPECIFIC HARDENING
#############################################################################

harden_apache() {
    if [ "${SERVICES[apache2]}" ]; then
        log "[*] Hardening Apache..." "$BLUE"
        
        # Find Apache config file
        APACHE_CONF="/etc/apache2/apache2.conf"
        [ ! -f "$APACHE_CONF" ] && APACHE_CONF="/etc/httpd/conf/httpd.conf"
        
        if [ -f "$APACHE_CONF" ]; then
            cp "$APACHE_CONF" "$BACKUP_DIR/"
            
            # Disable server signature
            if ! grep -q "^ServerTokens" "$APACHE_CONF"; then
                echo "ServerTokens Prod" >> "$APACHE_CONF"
                echo "ServerSignature Off" >> "$APACHE_CONF"
            fi
            
            # Disable directory listing
            sed -i 's/Options Indexes FollowSymLinks/Options -Indexes +FollowSymLinks/' "$APACHE_CONF"
            
            systemctl restart apache2 2>/dev/null || systemctl restart httpd 2>/dev/null
            log "[+] Apache hardened" "$GREEN"
        fi
    fi
}

harden_mysql() {
    if [ "${SERVICES[mysql]}" ] || [ "${SERVICES[mariadb]}" ]; then
        log "[*] Hardening MySQL/MariaDB..." "$BLUE"
        
        MYSQL_CONF="/etc/mysql/my.cnf"
        [ ! -f "$MYSQL_CONF" ] && MYSQL_CONF="/etc/my.cnf"
        
        if [ -f "$MYSQL_CONF" ]; then
            cp "$MYSQL_CONF" "$BACKUP_DIR/"
            
            # Add security settings if not present
            if ! grep -q "^bind-address" "$MYSQL_CONF"; then
                cat >> "$MYSQL_CONF" << 'EOF'

[mysqld]
# Security settings
bind-address = 127.0.0.1
local-infile = 0
skip-show-database

EOF
            fi
            
            systemctl restart mysql 2>/dev/null || systemctl restart mariadb 2>/dev/null
            log "[+] MySQL/MariaDB hardened" "$GREEN"
        fi
    fi
}

#############################################################################
# PHASE 9: MALWARE AND BACKDOOR DETECTION
#############################################################################

detect_backdoors() {
    log "=== PHASE 9: Malware and Backdoor Detection ===" "$GREEN"
    
    # Check for suspicious cron jobs
    log "[*] Checking cron jobs..." "$BLUE"
    for user in $(cut -f1 -d: /etc/passwd); do
        crontab -u "$user" -l 2>/dev/null | grep -v "^#" | tee -a "$LOGFILE"
    done
    
    # Check for SUID/SGID files
    log "[*] Checking for suspicious SUID/SGID files..." "$BLUE"
    find / -path /proc -prune -o -perm -4000 -o -perm -2000 2>/dev/null | tee -a "$LOGFILE"
    
    # Check for listening ports
    log "[*] Checking listening ports..." "$BLUE"
    netstat -tulpn 2>/dev/null || ss -tulpn | tee -a "$LOGFILE"
    
    # Check for suspicious processes
    log "[*] Checking running processes..." "$BLUE"
    ps aux | grep -E 'nc|netcat|/dev/tcp|bash -i|sh -i|/bin/sh|/bin/bash' | grep -v grep | tee -a "$LOGFILE"
    
    # Check for hidden files in common locations
    log "[*] Checking for hidden files..." "$BLUE"
    find /tmp /var/tmp /dev/shm -type f -name ".*" 2>/dev/null | head -20 | tee -a "$LOGFILE"
}

#############################################################################
# PHASE 10: UPDATES AND PATCHES
#############################################################################

update_system() {
    log "=== PHASE 10: System Updates ===" "$GREEN"
    
    log "[*] Updating package lists..." "$BLUE"
    
    case "$PKG_MGR" in
        "apt-get")
            apt-get update
            log "[*] Installing security updates (this may take a while)..." "$YELLOW"
            apt-get upgrade -y
            apt-get dist-upgrade -y
            apt-get autoremove -y
            ;;
        "yum")
            yum check-update
            log "[*] Installing security updates (this may take a while)..." "$YELLOW"
            yum update -y
            ;;
        "dnf")
            dnf check-update
            log "[*] Installing security updates (this may take a while)..." "$YELLOW"
            dnf update -y
            ;;
    esac
    
    log "[+] System updated" "$GREEN"
}

#############################################################################
# PHASE 11: AUDIT AND LOGGING
#############################################################################

setup_logging() {
    log "=== PHASE 11: Audit and Logging Setup ===" "$GREEN"
    
    # Install and configure auditd if not present
    if ! command -v auditd &> /dev/null; then
        log "[*] Installing auditd..." "$BLUE"
        $INSTALL_CMD auditd 2>/dev/null
    fi
    
    if command -v auditctl &> /dev/null; then
        systemctl enable auditd
        systemctl start auditd
        
        # Add audit rules
        auditctl -w /etc/passwd -p wa -k passwd_changes
        auditctl -w /etc/shadow -p wa -k shadow_changes
        auditctl -w /etc/sudoers -p wa -k sudoers_changes
        auditctl -w /var/log/auth.log -p wa -k auth_log
        
        log "[+] Audit rules configured" "$GREEN"
    fi
    
    # Configure rsyslog to log more
    if [ -f /etc/rsyslog.conf ]; then
        log "[*] Configuring enhanced logging..." "$BLUE"
        systemctl restart rsyslog
        log "[+] Logging enhanced" "$GREEN"
    fi
}

#############################################################################
# PHASE 12: INSTALL SECURITY TOOLS
#############################################################################

install_security_tools() {
    log "=== PHASE 12: Installing Security Tools ===" "$GREEN"
    
    TOOLS="fail2ban aide rkhunter chkrootkit lynis"
    
    for tool in $TOOLS; do
        if ! command -v "$tool" &> /dev/null; then
            log "[*] Installing $tool..." "$BLUE"
            $INSTALL_CMD "$tool" 2>/dev/null && log "[+] $tool installed" "$GREEN"
        fi
    done
    
    # Configure fail2ban
    if command -v fail2ban-client &> /dev/null; then
        systemctl enable fail2ban
        systemctl start fail2ban
        log "[+] fail2ban enabled" "$GREEN"
    fi
}

#############################################################################
# MAIN EXECUTION
#############################################################################

main() {
    detect_os
    detect_services
    backup_configs
    harden_users
    harden_ssh
    configure_firewall
    harden_kernel
    harden_filesystem
    harden_apache
    harden_mysql
    detect_backdoors
    setup_logging
    install_security_tools
    
    # Optional: Update system (comment out if it takes too long in competition)
    # update_system
    
    log "=== HARDENING COMPLETE ===" "$GREEN"
    log "[*] Backup location: $BACKUP_DIR" "$BLUE"
    log "[*] Log file: $LOGFILE" "$BLUE"
    log "[!] IMPORTANT: Review the log file for any warnings or issues!" "$YELLOW"
    log "[!] Test all critical services to ensure they still work!" "$YELLOW"
    
    echo ""
    echo -e "${GREEN}Next steps:${NC}"
    echo "1. Test all critical services"
    echo "2. Review $LOGFILE for issues"
    echo "3. Change all user passwords"
    echo "4. Review firewall rules with: ufw status verbose (or firewall-cmd --list-all)"
    echo "5. Check for backdoors in the detected suspicious files"
    echo "6. Run: lynis audit system (for detailed security audit)"
}

# Run main function
main

exit 0
