# Gemini PWD Deployment Guide

This guide will help you deploy the Gemini PWD application to a Linux server using Apache2 as a reverse proxy and systemd for service management.

## Prerequisites

- Ubuntu/Debian Linux server
- Root or sudo access
- Domain name pointing to your server (recommended)
- Basic knowledge of Linux administration

## Files Overview

The deployment package includes:

- `gemini-pwd` - The compiled Go binary
- `templates/` - HTML templates directory
- `gemini_pwd.service` - Systemd service configuration
- `apache-gemini-pwd.conf` - Apache virtual host configuration
- `deploy.sh` - Automated deployment script

## Quick Deployment

### Step 1: Build the Application

On your development machine (Windows):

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

### 5. Install Systemd Service

```bash
sudo cp gemini_pwd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable gemini_pwd
sudo systemctl start gemini_pwd
```

### 6. Configure Apache

```bash
# Copy Apache configuration
sudo cp apache-gemini-pwd.conf /etc/apache2/sites-available/gemini-pwd.conf

# Edit the configuration to update your domain name
sudo nano /etc/apache2/sites-available/gemini-pwd.conf

# Enable the site
sudo a2dissite 000-default
sudo a2ensite gemini-pwd
sudo systemctl reload apache2
```

### 7. Configure Firewall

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

Edit `/etc/apache2/sites-available/gemini-pwd.conf` and update the SSL certificate paths:

```apache
SSLCertificateFile /path/to/your/certificate.crt
SSLCertificateKeyFile /path/to/your/private.key
```

## Configuration

### Application Configuration

The application uses environment variables:

- `PWD_DB_FILE` - **Required** absolute path to the database file (no default; set it in the service file)
- `PORT` - Port to run on (default: 7000 for deployment)
- `PWD_SESSION_TIMEOUT` - Idle session timeout, Go duration (default `2h`, minimum `10m`), e.g. `PWD_SESSION_TIMEOUT=4h` in `/etc/gemini_pwd.env`
- `PWD_BIND_ADDR` - Interface to listen on (default `127.0.0.1`; Apache proxies to `127.0.0.1:7000`)
- `PWD_INSECURE_COOKIES` - Leave unset in production (session cookies are `Secure` by default)

These are set in the systemd service file.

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
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/opt/gemini-pwd/backups"
mkdir -p "$BACKUP_DIR"
cp $PWD_DB_FILE "$BACKUP_DIR/passwords_$DATE.db"
find "$BACKUP_DIR" -name "passwords_*.db" -mtime +30 -delete

# Make executable and add to cron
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
# - Port already in use
# - Permission problems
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
# Check database permissions
ls -la $PWD_DB_FILE

# Ensure the geminipwd user can read/write
sudo chown geminipwd:geminipwd $PWD_DB_FILE
```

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

