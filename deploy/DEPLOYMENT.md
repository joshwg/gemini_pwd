# Gemini PWD Deployment Guide

This guide will help you deploy the Gemini PWD application to a Linux server using Apache2 as a reverse proxy and systemd for service management.

## Prerequisites

- Ubuntu/Debian Linux server
- Root or sudo access
- Domain name pointing to your server (recommended)
- Basic knowledge of Linux administration

## Files Overview

The deployment package (`gemini-pwd-<timestamp>.tar.gz`) extracts to a single `gemini_pwd/` directory containing:

- `gemini-pwd` - The compiled Go binary (linux/amd64)
- `templates/` - HTML templates directory
- `static/` - JavaScript and favicon
- `gemini_pwd.service` - Systemd service configuration
- `apache-gemini_pwd.conf` - Apache virtual host configuration
- `deploy.sh` - Automated first-time deployment script
- `README.md`

## Quick Deployment

### Step 1: Build the Application

On your development machine, in WSL or another linux/amd64 host (the SQLite driver needs CGO, so the script refuses to cross-compile unless `CC` names a cross C compiler). Tests run first; set `SKIP_TESTS=1` to skip them:

```bash
# Make the build script executable and run it
chmod +x deploy/build-for-deployment.sh
./deploy/build-for-deployment.sh
```

This creates a deployment package in the `deploy/` directory.

### Step 2: Transfer to Server

Copy the generated tar.gz file to your server:

```bash
# Example using scp
scp deploy/gemini-pwd-*.tar.gz user@your-server:/tmp/
```

### Step 3: Deploy on Server

On your Linux server:

```bash
# Extract the deployment package
cd /tmp
tar -xzf gemini-pwd-<timestamp>.tar.gz   # creates /tmp/gemini_pwd/

# Run the deployment script (included in the package)
sudo /tmp/gemini_pwd/deploy.sh
```

## Manual Deployment

If you prefer manual deployment:

### 1. Install Dependencies

```bash
sudo apt update
sudo apt install -y apache2 ufw fail2ban
```

### 2. Enable Apache Modules

```bash
sudo a2enmod ssl proxy proxy_http headers deflate rewrite
```

### 3. Create Application User

```bash
sudo useradd --system --shell /bin/false --home-dir /opt/gemini-pwd --create-home geminipwd
```

### 4. Install Application

```bash
# Create directory and copy files
sudo mkdir -p /opt/gemini-pwd
sudo cp gemini-pwd /opt/gemini-pwd/
sudo cp -r templates /opt/gemini-pwd/
sudo cp -r static /opt/gemini-pwd/

# Set permissions
sudo chown -R geminipwd:geminipwd /opt/gemini-pwd
sudo chmod +x /opt/gemini-pwd/gemini-pwd
```

### 5. Create the Environment File and Database Directory

The service refuses to start without `PWD_SECRET_KEY` and `PWD_DB_FILE`. Put them in a root-only
environment file (this is what `deploy.sh` does):

```bash
sudo install -m 600 -o root -g root /dev/null /etc/gemini_pwd.env
sudo nano /etc/gemini_pwd.env
# PWD_SECRET_KEY='<exactly 32 bytes>'
# PWD_DB_FILE='/var/lib/gemini-pwd/passwords.db'

# The database directory must exist and be writable by geminipwd
sudo install -d -m 700 -o geminipwd -g geminipwd /var/lib/gemini-pwd
```

Back up `/etc/gemini_pwd.env` somewhere safe: if the key is lost, every stored password is unrecoverable.

### 6. Install Systemd Service

```bash
sudo cp gemini_pwd.service /etc/systemd/system/

# Drop-in that loads the env file and allows writes to the database directory
# (the unit uses ProtectSystem=strict)
sudo mkdir -p /etc/systemd/system/gemini_pwd.service.d
sudo tee /etc/systemd/system/gemini_pwd.service.d/deploy.conf > /dev/null << 'EOF'
[Service]
EnvironmentFile=/etc/gemini_pwd.env
ReadWritePaths=/var/lib/gemini-pwd
EOF

sudo systemctl daemon-reload
sudo systemctl enable gemini_pwd
sudo systemctl start gemini_pwd
```

### 7. Configure Apache

```bash
# Copy Apache configuration
sudo cp apache-gemini_pwd.conf /etc/apache2/sites-available/gemini_pwd.conf

# Edit the configuration to update your domain name
sudo nano /etc/apache2/sites-available/gemini_pwd.conf

# Enable the site
sudo a2dissite 000-default
sudo a2ensite gemini_pwd
sudo systemctl reload apache2
```

### 8. Configure Firewall

```bash
sudo ufw enable
sudo ufw allow ssh
sudo ufw allow 'Apache Full'
```

## SSL Certificate Setup

### Using Let's Encrypt (Recommended)

```bash
# Install Certbot
sudo apt install -y certbot python3-certbot-apache

# Get certificate (replace with your domain)
sudo certbot --apache -d your-domain.com -d www.your-domain.com

# Test auto-renewal
sudo certbot renew --dry-run
```

### Using Custom Certificates

Edit `/etc/apache2/sites-available/gemini_pwd.conf` and update the SSL certificate paths:

```apache
SSLCertificateFile /path/to/your/certificate.crt
SSLCertificateKeyFile /path/to/your/private.key
```

## Configuration

### Application Configuration

The application uses environment variables:

| Variable | Required | Default | Notes |
|---|---|---|---|
| `PWD_SECRET_KEY` | **Yes** | none | AES-256 key, exactly 32 bytes. Fatal error if missing or the wrong length. Never change it on an existing database. |
| `PWD_DB_FILE` | **Yes** | none | Absolute path to the SQLite database file. Fatal error if missing or relative. |
| `PORT` | No | `7000` | Must match the `ProxyPass` port in the Apache vhost. |
| `PWD_BIND_ADDR` | No | `127.0.0.1` | Interface to listen on. Keep loopback behind Apache. |
| `PWD_SESSION_TIMEOUT` | No | `2h` | Idle session timeout as a Go duration (`90m`, `8h`); minimum `10m`. Also drives the browser's idle-logout timer. |
| `PWD_INSECURE_COOKIES` | No | unset | `1`/`true`/`yes` drops the `Secure` cookie flag. Plain-HTTP development only; leave unset in production. |

Where they are set:

- `/etc/gemini_pwd.env` (root, mode 600), loaded by the drop-in
  `/etc/systemd/system/gemini_pwd.service.d/deploy.conf`: `PWD_SECRET_KEY`, `PWD_DB_FILE`, and any
  optional overrides such as `PWD_SESSION_TIMEOUT=4h`. `deploy.sh` creates both files on first deployment
  and never overwrites an existing env file.
- `gemini_pwd.service`: `PORT=7000`.

Run `sudo systemctl restart gemini_pwd` after changing either.

### Database

The application creates the database at `PWD_DB_FILE` on first run if it doesn't exist. Its directory must already exist and be writable by `geminipwd`.

### Security Features

The deployment includes:

- **Firewall**: UFW with restricted access
- **Fail2ban**: Protection against brute force attacks  
- **HTTPS**: SSL/TLS encryption
- **Security Headers**: XSS protection, HSTS, etc.
- **Reverse Proxy**: Apache handles SSL termination

## Service Management

```bash
# Start the service
sudo systemctl start gemini_pwd

# Stop the service
sudo systemctl stop gemini_pwd

# Restart the service
sudo systemctl restart gemini_pwd

# Check status
sudo systemctl status gemini_pwd

# View logs
sudo journalctl -u gemini_pwd -f

# View Apache logs
sudo tail -f /var/log/apache2/gemini-pwd_error.log
sudo tail -f /var/log/apache2/gemini-pwd_access.log
```

## Backup Strategy

### Database Backup

```bash
# Create backup script
sudo nano /opt/gemini-pwd/backup.sh

#!/bin/bash
set -euo pipefail
# cron has no PWD_DB_FILE in its environment; read it from the service's env file
PWD_DB_FILE="$(sed -n "s/^PWD_DB_FILE=//p" /etc/gemini_pwd.env | tail -n 1 | sed "s/^'\(.*\)'$/\1/")"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/opt/gemini-pwd/backups"
mkdir -p -m 700 "$BACKUP_DIR"
# The database runs in WAL mode; use SQLite's online backup rather than cp
# so recent writes still in the -wal file are included (apt install sqlite3)
sqlite3 "$PWD_DB_FILE" ".backup '$BACKUP_DIR/passwords_$DATE.db'"
find "$BACKUP_DIR" -name "passwords_*.db" -mtime +30 -delete

# Make executable and add to root's cron
sudo chmod +x /opt/gemini-pwd/backup.sh
sudo crontab -e
# Add: 0 2 * * * /opt/gemini-pwd/backup.sh
```

## Troubleshooting

### Service Won't Start

```bash
# Check service status and logs
sudo systemctl status gemini_pwd
sudo journalctl -u gemini_pwd -n 50

# Common issues:
# - PWD_SECRET_KEY missing or not exactly 32 bytes
# - PWD_DB_FILE missing or not an absolute path
# - PWD_SESSION_TIMEOUT not a valid duration, or under 10m
# - Port already in use
# - Permission problems / database directory not in ReadWritePaths
# - Missing files
```

### Apache Issues

```bash
# Check Apache configuration
sudo apache2ctl configtest

# Check Apache status
sudo systemctl status apache2

# Check error logs
sudo tail -f /var/log/apache2/error.log
```

### Database Issues

```bash
# Find the configured path
sudo grep PWD_DB_FILE /etc/gemini_pwd.env

# Check database permissions (the -wal and -shm files too)
ls -la /path/to/passwords.db*

# Ensure the geminipwd user can read/write the file and its directory
sudo chown geminipwd:geminipwd /path/to/passwords.db*
```

The directory must also be listed in `ReadWritePaths=` in the service drop-in, because `ProtectSystem=strict` makes the rest of the filesystem read-only.

## Monitoring

### Log Monitoring

```bash
# Real-time application logs
sudo journalctl -u gemini_pwd -f

# Real-time Apache logs
sudo tail -f /var/log/apache2/gemini-pwd_access.log
```

### Performance Monitoring

Consider installing monitoring tools like:

- **htop** - Process monitoring
- **iotop** - Disk I/O monitoring  
- **netstat** - Network connections
- **logwatch** - Log analysis

## Security Considerations

1. **Regular Updates**: Keep the system and packages updated
2. **Strong Passwords**: Use strong passwords for all accounts
3. **SSH Keys**: Use SSH key authentication instead of passwords
4. **Fail2ban**: Monitor and adjust fail2ban rules
5. **Backups**: Implement automated, tested backup procedures
6. **Monitoring**: Set up log monitoring and alerting
7. **Network**: Consider using a VPN or restricting access by IP

## Updating the Application

Do not re-run `deploy.sh` on an existing server (it does a full system setup and overwrites the Apache vhost). Instead:

1. Build new version using `build-for-deployment.sh`, copy it to the server, and extract it in `/tmp` (creates `/tmp/gemini_pwd/`)
2. Stop the service: `sudo systemctl stop gemini_pwd`
3. Backup the database: `sudo cp <your PWD_DB_FILE> <your PWD_DB_FILE>.bak-$(date +%F)`
4. Replace the binary: `sudo cp /tmp/gemini_pwd/gemini-pwd /opt/gemini-pwd/`
5. Replace templates and static files: `sudo rm -rf /opt/gemini-pwd/templates /opt/gemini-pwd/static && sudo cp -r /tmp/gemini_pwd/templates /tmp/gemini_pwd/static /opt/gemini-pwd/`
6. Set ownership: `sudo chown -R geminipwd:geminipwd /opt/gemini-pwd`
7. Start the service: `sudo systemctl start gemini_pwd`
8. Check the logs: `sudo journalctl -u gemini_pwd -n 20`

