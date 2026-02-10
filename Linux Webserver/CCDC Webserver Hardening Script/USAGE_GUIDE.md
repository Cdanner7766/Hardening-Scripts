# CCDC Web Security Defender - Usage Guide

## Overview

The CCDC Web Security Defender is a comprehensive Python 3 script designed for blue team competitors to quickly assess and harden unknown web server configurations during competition. It prioritizes service uptime, provides clear actionable guidance, and ensures all changes are reversible.

## Key Features

- **Universal Detection**: Automatically detects Apache, Nginx, Lighttpd, PHP, Node.js, and other web stacks
- **Deep Scanning**: Checks configs, permissions, TLS, auth, file exposure, default creds, and more
- **Safe by Default**: Audit mode first, all changes require confirmation and are backed up
- **Human-Optimized Output**: Clear severity levels, exact commands, and "why it matters" explanations
- **Reversible Changes**: Every modification is backed up with explicit rollback instructions
- **Resilient**: Handles missing tools, odd distros, and outdated systems gracefully

## Quick Start

### 1. Basic Audit (No Changes)

```bash
# Run as root to access all configs
sudo python3 ccdc_web_defender.py

# Output goes to terminal + timestamped report in /tmp/
```

**What it does:**
- Discovers OS, network, processes
- Detects all web servers and app runtimes
- Scans for vulnerabilities
- Generates prioritized findings
- Creates detailed text report

**Time estimate:** 30-60 seconds on typical system

### 2. Audit with Custom Report Location

```bash
sudo python3 ccdc_web_defender.py --report /root/web_security_audit.txt
```

### 3. Remediate After Review

```bash
# First, review the audit findings
sudo python3 ccdc_web_defender.py

# If comfortable with changes, run remediation
sudo python3 ccdc_web_defender.py --remediate

# You'll see all planned changes and get ONE confirmation prompt
# Services are automatically reloaded after config validation
```

### 4. Careful Remediation (Confirm Each Change)

```bash
sudo python3 ccdc_web_defender.py --remediate --per-change

# You'll confirm each individual fix
# Good for high-stakes or scoring-critical systems
```

### 5. Remediate Without Service Reloads

```bash
sudo python3 ccdc_web_defender.py --remediate --no-reload

# Apply fixes but don't restart/reload any services
# Manually reload when ready: systemctl reload apache2
```

## Understanding the Output

### Terminal Output

The script provides real-time progress with color-coded severity:

```
[CRITICAL] Default credentials in config file
Category: Authentication
Description: Found potential default or weak password
Evidence: Pattern match in /etc/apache2/sites-enabled/000-default.conf
Impact: Default credentials are publicly known and easily compromised
Recommendation: Change to strong, unique passwords immediately
```

**Severity Levels:**
- **CRITICAL** (Red): Immediate action required - active exploitation risk
- **HIGH** (Yellow): Serious issue - fix within competition timeframe
- **MEDIUM** (Blue): Should fix but lower priority
- **LOW** (Green): Good practice improvements
- **INFO** (Cyan): Informational - no immediate action needed

### Report File Structure

Generated report includes:

1. **System Baseline**: OS, kernel, processes, network
2. **Web Stack**: Detected servers, runtimes, doc roots, configs
3. **Findings Summary**: Count by severity
4. **Top 10 Priority**: Most critical issues first
5. **Detailed Findings**: Full evidence and recommendations
6. **Applied Remediations**: If --remediate was used

## What Gets Scanned

### 1. Baseline Discovery
- OS/distro version, kernel
- Init system (systemd, sysvinit, upstart)
- Network interfaces and listening ports
- All web-related processes (Apache, Nginx, PHP-FPM, Node, etc.)

### 2. Web Stack Mapping
- Server software and versions
- Configuration file locations
- Document roots and virtual hosts
- Enabled modules and sites
- Log file locations

### 3. Vulnerability Checks

**File Permissions:**
- World-writable doc roots or configs
- World-readable config files with secrets
- Writable log directories
- SUID/SGID files in web paths

**Sensitive File Exposure:**
- Backup files (*.bak, *.old, *~)
- Version control (.git, .svn)
- Environment files (.env)
- Database dumps (*.sql)
- Private keys (*.pem, id_rsa)
- Debug files (phpinfo.php)

**Server Misconfigurations:**
- Directory listing enabled
- Exposed status pages (/server-status)
- Debug endpoints
- Risky modules loaded

**TLS/HTTPS:**
- Certificate locations and expiry
- Weak TLS protocols (TLSv1.0, TLSv1.1)
- Weak cipher suites
- Missing HSTS

**Authentication:**
- Admin panels without auth
- Default credential patterns
- Weak passwords in configs
- Open status endpoints

**Web Applications:**
- WordPress, Drupal, Laravel detection
- Debug mode enabled
- .env files in web root
- Hardcoded secrets

**Logging:**
- Missing log files
- World-writable logs (tampering risk)

**Packages:**
- Installed versions of web software
- Outdated package warnings

## Remediation Behavior

### What Gets Auto-Fixed

When you use `--remediate`, the script will:

1. **Permission Fixes**
   - `chmod 755` on world-writable doc roots
   - `chmod 640` on world-readable config files
   - All original permissions backed up

2. **Config Changes** (with service reload)
   - Add security headers
   - Disable directory listing
   - Add include files (non-destructive)

### Safety Mechanisms

- **Config Testing**: Runs `apachectl -t` or `nginx -t` before reload
- **Backup Creation**: Original files saved with timestamp
- **Rollback Script**: Auto-generated for all changes
- **Service Validation**: Only reloads if config test passes
- **User Confirmation**: Global or per-change prompts

### What Requires Manual Review

The script will flag but NOT auto-fix:

- Weak passwords (you must change them)
- Sensitive file removal (you decide what to delete)
- TLS certificate issues (requires cert management)
- Application-specific configs (WordPress debug mode, etc.)

## Rollback

If remediation breaks something:

### Option 1: Use Generated Rollback Script

```bash
# Script is created alongside report
sudo /tmp/ccdc_web_report_20240210_143022_rollback.sh
```

### Option 2: Manual Revert

Each finding in the report includes:
- Original file path
- Backup location
- Exact revert command

Example from report:
```
Backup: /etc/apache2/apache2.conf.20240210_143022.bak
Revert: cp /etc/apache2/apache2.conf.20240210_143022.bak /etc/apache2/apache2.conf
```

## Handling Different Scenarios

### Scenario 1: Unknown Web Stack (The CCDC Special)

```bash
# Script auto-detects everything
sudo python3 ccdc_web_defender.py

# Check report for "Web Stack" section to see what was found
```

### Scenario 2: Multiple Web Servers on One Host

```bash
# Script handles Apache + Nginx + Node all running together
# Findings are categorized by server type
sudo python3 ccdc_web_defender.py --verbose
```

### Scenario 3: Minimal/Exotic Distribution

```bash
# Graceful degradation: uses 'ps auxww' if 'systemctl' missing
# Works on: Hannah Montana Linux, Alpine, BusyBox-based systems
sudo python3 ccdc_web_defender.py
```

### Scenario 4: Active Attack Suspected

```bash
# Quick audit, no changes:
sudo python3 ccdc_web_defender.py --report /root/incident_$(date +%s).txt

# Look for:
# - World-writable web roots (backdoor uploads)
# - Suspicious SUID files
# - Writable logs (covering tracks)
# - Exposed .git (source code leak)
```

### Scenario 5: Service Uptime is Critical

```bash
# Audit only, no service interruption
sudo python3 ccdc_web_defender.py

# Review findings, plan maintenance window

# During window, remediate without auto-reload:
sudo python3 ccdc_web_defender.py --remediate --no-reload

# Manually reload when ready:
sudo systemctl reload apache2
```

## Exit Codes

- `0`: Success, no critical/high findings
- `1`: Success but critical or high severity findings exist
- `2`: Error occurred (permission denied, exception, interrupt)

Use in scripts:
```bash
sudo python3 ccdc_web_defender.py
if [ $? -eq 1 ]; then
    echo "Critical issues found! Check report."
fi
```

## Common Issues & Solutions

### "Not running as root" Warning

**Problem**: Some checks fail without root
**Solution**: Always use `sudo`

```bash
sudo python3 ccdc_web_defender.py
```

### "No web servers detected"

**Possible causes:**
1. Web server not running: `ps aux | grep -E 'apache|nginx|httpd'`
2. Non-standard binary name: Script checks common names only
3. Running in container: May need to check processes differently

**Workaround**: Manually verify web server is running

### Config Test Fails During Remediation

```
Testing apache2 configuration...
✗ Config test failed: Syntax error on line 42
Skipping reload to avoid breaking service.
```

**What happened**: Script detected invalid config and prevented reload
**Action**: Fix syntax error manually, re-run remediation

### Changes Applied But Service Still Vulnerable

**Possible causes:**
1. Service wasn't reloaded: Check if you used `--no-reload`
2. Multiple config files: Change might be overridden elsewhere
3. Application-level issue: Script fixes server config, not app code

**Solution**: Check service status, review all config includes

## CCDC Competition Tips

### At Start of Competition

1. **Quick Triage** (2 minutes)
```bash
sudo python3 ccdc_web_defender.py | tee initial_scan.txt
```

2. **Check Top 10** - Focus on CRITICAL/HIGH findings first

3. **Document Changes** - Keep reports as evidence of hardening

### During Active Attack

1. **Don't break services** - Red team scores on service downtime
2. **Audit only** - Use `--no-remediate` to assess without changes
3. **Prioritize** - Fix credential issues first, cosmetic issues later

### Before Score Check

1. **Verify services** - Test each service manually
2. **Check logs** - Ensure access/error logs are working
3. **Backup configs** - Keep clean copies before changes

### Post-Remediation Checklist

- [ ] All scoring services responding
- [ ] No syntax errors in configs
- [ ] Logs are being written
- [ ] Credentials changed from defaults
- [ ] Sensitive files moved/removed
- [ ] Backups created and accessible

## Advanced Usage

### Integrate with Other Tools

```bash
# Run defender, then check specific findings
sudo python3 ccdc_web_defender.py
grep -i "critical" /tmp/ccdc_web_report_*.txt

# Chain with your hardening scripts
sudo python3 ccdc_web_defender.py && ./my_custom_hardening.sh
```

### Automated Monitoring

```bash
# Cron job for periodic scanning (audit only)
0 */2 * * * /usr/bin/python3 /root/ccdc_web_defender.py --report /var/log/web_scan_$(date +\%Y\%m\%d_\%H\%M).txt
```

### Custom Reporting

```bash
# Extract just high/critical findings
sudo python3 ccdc_web_defender.py
grep -A 5 "^\[CRITICAL\]\|^\[HIGH\]" /tmp/ccdc_web_report_*.txt > priority_issues.txt
```

## Limitations & Disclaimers

**What This Script Does:**
✓ Defensive security assessment
✓ Configuration hardening
✓ Permission fixes
✓ Misconfiguration detection

**What This Script Does NOT Do:**
✗ Offensive exploitation
✗ Password cracking
✗ Network scanning
✗ Code vulnerability analysis (SAST)
✗ Guarantee complete security

**Important Notes:**
- Always test in low-stakes environment first
- Understand each change before applying
- Keep original configs backed up
- Monitor service health after changes
- This is a tool, not a replacement for security knowledge

## Support & Troubleshooting

### Debug Mode

```bash
sudo python3 ccdc_web_defender.py --verbose 2>&1 | tee debug.log
```

### Check Python Version

```bash
python3 --version  # Requires Python 3.6+
```

### Dependencies

Script uses only Python 3 standard library, but requires these system tools:
- `ps`, `ls`, `find`, `chmod` (always present)
- `systemctl` OR `service` (for service management)
- `apachectl`/`nginx` (if respective server present)

## License & Credits

MIT License - Free to use, modify, and distribute for CCDC and educational purposes.

Created for CCDC blue team competitors who need fast, reliable security assessment under pressure.

## Version History

**v1.0** (Current)
- Initial release
- Full web stack detection
- Comprehensive vulnerability scanning
- Safe remediation with rollback
- Supports Apache, Nginx, PHP, and common frameworks
