# CCDC Web Defender - Quick Reference Card

## 🚀 Competition Commands (Copy-Paste Ready)

### Initial Assessment (2 minutes)
```bash
sudo python3 ccdc_web_defender.py | tee /root/web_scan.txt
```

### Safe Hardening (Low Risk)
```bash
sudo python3 ccdc_web_defender.py --remediate
# Review changes, confirm once, done
```

### Careful Hardening (High Stakes)
```bash
sudo python3 ccdc_web_defender.py --remediate --per-change --no-reload
# Confirm each change, manual reload
```

### Emergency Rollback
```bash
sudo /tmp/ccdc_web_report_*_rollback.sh
```

---

## 📊 Reading Results Fast

**Priority Order:**
1. CRITICAL (🔴) - Fix NOW
2. HIGH (🟡) - Fix this round
3. MEDIUM (🔵) - Fix if time
4. LOW/INFO - Note for later

**Top Report Sections:**
- "TOP 10 PRIORITY" ← Start here
- "DETAILED FINDINGS" → CRITICAL section
- Check file paths in "Evidence" field

---

## ⚡ Common Fixes (Manual)

### Found: Default Password
```bash
# Apache .htpasswd
htpasswd -c /etc/apache2/.htpasswd admin
# Enter strong password

# MySQL
mysql -u root -p
ALTER USER 'root'@'localhost' IDENTIFIED BY 'NewStrongP@ss123!';
```

### Found: .env in Web Root
```bash
# Block via Apache
echo "<Files .env>
    Require all denied
</Files>" > /etc/apache2/conf-available/block-env.conf
a2enconf block-env
systemctl reload apache2

# Or via Nginx
# Add to server block: location ~ /\.env { deny all; }
```

### Found: Directory Listing
```bash
# Apache - already fixed by script or:
# Edit vhost, change "Options Indexes" to "Options -Indexes"

# Nginx - already fixed by script or:
# Add to server block: autoindex off;
```

### Found: Weak TLS
```bash
# Apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite HIGH:!aNULL:!MD5:!RC4

# Nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
```

---

## 🛡️ Pre-Change Checklist

Before ANY remediation:
- [ ] Screenshot current scoring dashboard
- [ ] Test service: `curl http://localhost/`
- [ ] Note current config hash: `md5sum /etc/apache2/apache2.conf`
- [ ] Backup manually: `cp config config.$(date +%s).bak`

After remediation:
- [ ] Test service still works
- [ ] Check scoring dashboard
- [ ] Verify logs still writing
- [ ] Keep rollback script accessible

---

## 🔍 What Each Severity Means

| Severity | Meaning | Action |
|----------|---------|--------|
| CRITICAL | Active exploit risk | Fix immediately |
| HIGH | Major security gap | Fix this round |
| MEDIUM | Should address | Fix if time allows |
| LOW | Best practice | Note for later |
| INFO | FYI only | No action needed |

---

## 🚨 If Something Breaks

### Service Won't Start
```bash
# Check config syntax
apachectl configtest  # Apache
nginx -t              # Nginx

# Check systemd logs
journalctl -u apache2 -n 50

# Rollback last change
sudo /tmp/ccdc_web_report_*_rollback.sh

# Or manual restore
cp /etc/apache2/apache2.conf.TIMESTAMP.bak /etc/apache2/apache2.conf
systemctl restart apache2
```

### Scoring Check Fails
```bash
# Quick test
curl -I http://localhost/
curl -I https://localhost/

# Check process
ps aux | grep -E 'apache|nginx|httpd'

# Check ports
netstat -tlnp | grep ':80\|:443'

# Restart service
systemctl restart apache2  # or nginx
```

### Made Wrong Change
```bash
# Find backup
ls -lt /tmp/ccdc_backups/

# Restore specific file
cp /path/to/backup.bak /original/path/file
systemctl reload apache2
```

---

## 📋 Quick Validation Commands

### Test Config
```bash
apachectl -t        # Apache
nginx -t            # Nginx
php -i | head -20   # PHP
```

### Test Service
```bash
systemctl status apache2
curl http://localhost/
curl https://localhost/ -k
```

### Check Logs
```bash
tail -f /var/log/apache2/error.log
tail -f /var/log/nginx/error.log
```

### Verify Changes Applied
```bash
# Check permissions
ls -la /var/www/html/

# Check config
grep -i "Options.*Indexes" /etc/apache2/apache2.conf
grep -i "autoindex" /etc/nginx/nginx.conf

# Check modules
apache2ctl -M | grep -i userdir
```

---

## 💡 Competition Tips

**DO:**
- ✅ Run audit before ANY changes
- ✅ Read TOP 10 section first
- ✅ Fix credentials/auth issues first
- ✅ Test after each major change
- ✅ Keep all reports as evidence
- ✅ Use --no-reload if unsure

**DON'T:**
- ❌ Apply fixes blindly
- ❌ Restart services during score check
- ❌ Delete files without backup
- ❌ Change configs without testing
- ❌ Ignore service validation
- ❌ Skip reading the evidence field

---

## 🔥 Emergency Priority Order

1. **Critical Auth Issues** (seconds)
   - Default passwords
   - Exposed admin panels
   - Weak credentials in configs

2. **File Exposure** (1-2 min)
   - .git directories
   - .env files
   - Backup files with credentials

3. **Dangerous Configs** (2-5 min)
   - World-writable web roots
   - Directory listing
   - Debug mode enabled

4. **TLS/Crypto** (5-10 min)
   - Weak protocols
   - Expired certificates
   - Missing HTTPS

5. **Permissions** (ongoing)
   - World-readable configs
   - Writable logs
   - SUID files

---

## 🎯 Success Metrics

After remediation, you should have:
- ✅ No default passwords
- ✅ No exposed .git/.env files
- ✅ No world-writable web directories
- ✅ No directory listing enabled
- ✅ All services still scoring
- ✅ Logs still being written
- ✅ Rollback script created
- ✅ Report saved for documentation

---

## 📞 Quick Troubleshooting

| Problem | Quick Fix |
|---------|-----------|
| Script won't run | Use `sudo` |
| No servers detected | Verify process: `ps aux \| grep apache` |
| Config test fails | Script will skip reload - fix syntax manually |
| Service down after fix | Run rollback script immediately |
| Can't find report | Check `/tmp/ccdc_web_report_*.txt` |
| Changes not applied | Did you use `--remediate`? |

---

## 🏁 Competition Workflow

```
START
  ↓
[1] Initial Scan → Save report
  ↓
[2] Review TOP 10
  ↓
[3] Fix CRITICAL manually (passwords)
  ↓
[4] Run --remediate for safe fixes
  ↓
[5] Test all services
  ↓
[6] Fix remaining HIGH issues
  ↓
[7] Monitor & maintain
  ↓
END
```

**Time Budget:**
- Initial scan: 1-2 min
- Review findings: 2-3 min
- Critical fixes: 5-10 min
- Remediation: 3-5 min
- Testing: 2-3 min
- **Total: ~15-25 minutes for first hardening pass**

---

## 📁 File Locations

- Script: `ccdc_web_defender.py`
- Report: `/tmp/ccdc_web_report_TIMESTAMP.txt`
- Rollback: `/tmp/ccdc_web_report_TIMESTAMP_rollback.sh`
- Backups: `/tmp/ccdc_backups/`

---

**Remember: Service uptime > Perfect security**
**When in doubt: Audit, don't remediate**

Good luck! 🎮
