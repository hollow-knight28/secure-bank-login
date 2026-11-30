# Deploying to AWS EC2 (Ubuntu) with HTTPS

Architecture:

```
Internet ──443/HTTPS──▶ Caddy (TLS, auto Let's Encrypt) ──127.0.0.1:8000──▶ gunicorn ──▶ Flask app ──▶ SQLite
         ──80/HTTP───▶ Caddy (redirects to HTTPS)
```

Only Caddy is exposed. gunicorn listens on localhost only, runs as an unprivileged
`aurelia` system user, and is sandboxed by systemd.

---

## 0. AWS Console — Security Group

Inbound rules on the instance's Security Group:

| Port | Source | Why |
|---|---|---|
| 22 | **My IP** only | SSH — never 0.0.0.0/0 |
| 80 | 0.0.0.0/0 | Let's Encrypt validation + redirect to HTTPS |
| 443 | 0.0.0.0/0 | The website |

Do **not** open 8000 — gunicorn should only be reachable through Caddy.

## 1. Connect and patch

```bash
ssh -i ~/.ssh/<your-key>.pem ubuntu@<PUBLIC-IP>
sudo apt update && sudo apt upgrade -y
```

## 2. Host firewall

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw status verbose        # 22 must still be allowed before you log out!
```

## 3. Install packages and create the service user

```bash
sudo apt install -y python3-venv git caddy
sudo useradd --system --no-create-home --shell /usr/sbin/nologin aurelia
```

## 4. Get the code (owned by root → the app can't modify its own code)

```bash
sudo git clone https://github.com/hollow-knight28/secure-bank-login.git /opt/aurelia
sudo python3 -m venv /opt/aurelia/.venv
sudo /opt/aurelia/.venv/bin/pip install -r /opt/aurelia/requirements.txt
```

## 5. Secrets (root-only file, never in git)

```bash
sudo mkdir -p /etc/aurelia
sudo install -m 600 -o root -g root /opt/aurelia/deploy/aurelia.env.example /etc/aurelia/aurelia.env
python3 -c "import secrets; print(secrets.token_hex(32))"     # copy the output
sudo nano /etc/aurelia/aurelia.env    # paste SECRET_KEY, set a strong DEMO_PASSWORD
sudo ls -l /etc/aurelia/aurelia.env   # expect: -rw------- root root
```

## 6. Run the app with systemd

```bash
sudo cp /opt/aurelia/deploy/aurelia.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aurelia
systemctl status aurelia --no-pager
curl -I http://127.0.0.1:8000        # expect HTTP/1.1 200 OK
sudo ss -tlnp | grep 8000            # expect 127.0.0.1:8000, NOT 0.0.0.0
```

## 7. HTTPS with Caddy

Get the public IP via IMDSv2 and build an `sslip.io` hostname (a free DNS name that
resolves to the IP inside it, e.g. `3-104-55-12.sslip.io` → `3.104.55.12`):

```bash
TOKEN=$(curl -sX PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
IP=$(curl -sH "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)
HOST="${IP//./-}.sslip.io"; echo "$HOST"

sed "s/YOUR-IP-WITH-DASHES.sslip.io/$HOST/" /opt/aurelia/deploy/Caddyfile | sudo tee /etc/caddy/Caddyfile
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
sudo journalctl -u caddy -n 30 --no-pager     # look for "certificate obtained successfully"
```

## 8. Verify (from your laptop)

```bash
curl -I http://<HOST>        # expect 308 redirect to https://
curl -I https://<HOST>       # expect 200 + CSP, HSTS, X-Frame-Options headers
nmap -Pn -p 22,80,443,8000 <PUBLIC-IP>   # 8000 must be closed/filtered
```

Open `https://<HOST>` and sign in as `demo` with the `DEMO_PASSWORD` you set.

---

## Updating after pushing new code

```bash
cd /opt/aurelia && sudo git pull
sudo /opt/aurelia/.venv/bin/pip install -r requirements.txt
sudo systemctl restart aurelia
```

## Logs

```bash
sudo journalctl -u aurelia -f            # app logs (failed logins appear here)
sudo tail -f /var/log/caddy/aurelia-access.log
```

## Gotchas

- **Stop/start changes the public IP** → the sslip.io hostname breaks. Redo step 7, or attach an
  Elastic IP (free while attached to a running instance).
- **Database** lives at `/var/lib/aurelia/bank.db`. Back it up with `sudo cp`; delete it to reset.
- **Cost**: the instance and its public IPv4 are billed hourly outside free tier. Stop it when not demoing.
- **Phishing flags**: keep the demo banner. Never use a real bank's name or branding.

## Teardown

```bash
sudo systemctl disable --now aurelia
sudo rm /etc/systemd/system/aurelia.service /etc/caddy/Caddyfile
sudo rm -rf /opt/aurelia /etc/aurelia /var/lib/aurelia
sudo systemctl reload caddy
```
Then remove the 80/443 Security Group rules.
