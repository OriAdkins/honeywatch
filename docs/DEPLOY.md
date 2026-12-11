# Deploying HoneyWatch publicly

## Public demo (free, about 10 minutes)

A demo-only deployment on Render's free tier, built from this repo by [render.yaml](../render.yaml).
It shows synthetic data (clearly labelled **DEMO DATA**), regenerated every hour so the 24h charts
stay current. Ingestion is disabled, so nobody can write to it.

1. Sign in at <https://render.com> with GitHub.
2. **New → Blueprint**, select the `honeywatch` repo, and click **Apply**.
3. Wait for the first build (about 3–5 min), then open `https://honeywatch-demo.onrender.com`
   (Render shows the exact URL; it may add a suffix if the name is taken).

Every push to `master` redeploys automatically. On the free plan the service sleeps after 15
minutes without visitors, and the next visit takes 30–60s to wake it.

The rest of this guide is the full setup with a real honeypot.

---

## Full deployment with live data

Two machines, kept separate on purpose (see [THREAT_MODEL.md](THREAT_MODEL.md)):

```
 Honeypot VPS                              Dashboard VPS  (https://your-domain)
 ├─ real sshd on port 22222                ├─ caddy  :80/:443, automatic HTTPS
 ├─ Cowrie on 2222, port 22 → 2222         ├─ api    (not published; only Caddy reaches it)
 └─ ship_cowrie.py ──HTTPS + X-API-Key──►  └─ postgres (private)
```

The honeypot box gets attacked all day and holds nothing but the ingest key. The dashboard box
holds the database and never runs attacker-facing services.

Do part 1 first: the dashboard can go public on demo data while you set up the honeypot.

---

## 1. Dashboard

### 1.1 Prerequisites
- A domain or subdomain you control (e.g. `honeywatch.example.com`). A free DuckDNS name works.
- A small Linux VPS (1 vCPU / 1 GB RAM is plenty), Ubuntu 24.04, logged in with an SSH key.

### 1.2 Prepare the server
```bash
sudo apt update && sudo apt -y upgrade && sudo apt -y install unattended-upgrades ufw git
sudo ufw allow OpenSSH && sudo ufw allow 80/tcp && sudo ufw allow 443 && sudo ufw enable
curl -fsSL https://get.docker.com | sudo sh          # official Docker install script
sudo usermod -aG docker $USER && newgrp docker
```
Note: Docker's published ports bypass ufw. That's why only Caddy publishes any ports in
`docker-compose.yml`.

### 1.3 DNS
Create an **A record** for your domain pointing to the VPS's IPv4 address (and AAAA for IPv6 if
it has one). Check it has propagated with `dig +short your-domain` before continuing. Caddy needs
it to get the TLS certificate.

### 1.4 Configure and start
```bash
git clone https://github.com/OriAdkins/honeywatch.git && cd honeywatch
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"   # run twice: ingest key + db password
nano .env
```
`.env` for a public deployment:
```
HONEYWATCH_ENVIRONMENT=prod          # hides /docs, enables HSTS
HONEYWATCH_INGEST_API_KEY=<random>
HONEYWATCH_DEMO_MODE=true            # flip to false when real data starts flowing (step 3)
HONEYWATCH_PUBLIC_RATE_LIMIT_PER_MINUTE=60
HONEYWATCH_DOMAIN=honeywatch.example.com
POSTGRES_PASSWORD=<random>
```
```bash
chmod 600 .env
docker compose up -d --build
docker compose logs -f caddy          # wait for "certificate obtained successfully"
```

Optional demo data so the page isn't empty:
```bash
docker compose run --rm api python -m scripts.seed_demo --count 3000
```

Open `https://your-domain`. The badge should say **DEMO DATA**.

---

## 2. Honeypot

Use a **different** VPS, with no keys or credentials from your other machines on it.

### 2.1 Move your real SSH out of the way first
```bash
sudo ufw allow 22222/tcp
sudo sed -i 's/^#\?Port .*/Port 22222/' /etc/ssh/sshd_config
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket ssh
```
**From a new terminal**, confirm `ssh -p 22222 you@honeypot` works before you close the
current session. Then: `sudo ufw allow 22/tcp`.

### 2.2 Install Cowrie
Follow the official guide: <https://docs.cowrie.org/en/latest/INSTALL.html> (creates a `cowrie`
user, a virtualenv, and listens on port 2222). Then redirect port 22 to it:
```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo apt -y install iptables-persistent      # answer "yes" to save the current rules
```
From another machine, `ssh root@honeypot-ip` should now show a fake login prompt, and lines
should appear in Cowrie's `var/log/cowrie/cowrie.json`.

### 2.3 Country lookup (optional, fills the "Top source countries" panel)
1. Create a free MaxMind account and download **GeoLite2-Country.mmdb**.
2. `sudo mkdir -p /opt/honeywatch && sudo cp GeoLite2-Country.mmdb /opt/honeywatch/`
3. `sudo apt -y install python3-geoip2`

Skipping this? Delete the `--geoip-db` line from the service file below.

### 2.4 Install the shipper
```bash
sudo cp collector/ship_cowrie.py /opt/honeywatch/
sudo cp collector/honeywatch-shipper.service /etc/systemd/system/
sudo install -m 600 /dev/null /etc/honeywatch-shipper.env
sudoedit /etc/honeywatch-shipper.env
```
```
HONEYWATCH_URL=https://honeywatch.example.com
HONEYWATCH_INGEST_API_KEY=<same value as the dashboard's .env>
```
If Cowrie isn't at `/home/cowrie/cowrie`, fix the `--log` path in the service file. Then:
```bash
sudo systemctl daemon-reload && sudo systemctl enable --now honeywatch-shipper
journalctl -u honeywatch-shipper -f     # expect "shipped N events" after a test login
```

---

## 3. Switch the dashboard to live

On the dashboard VPS, remove the demo rows and relabel:
```bash
docker compose exec db psql -U honeywatch -c "TRUNCATE events;"
sed -i 's/^HONEYWATCH_DEMO_MODE=.*/HONEYWATCH_DEMO_MODE=false/' .env
docker compose up -d
```
The badge now reads **LIVE**. Internet scanners usually find a new SSH honeypot within minutes.

---

## Operating it
| Task | Command (dashboard VPS) |
|---|---|
| Deploy a new version | `git pull && docker compose up -d --build` |
| Back up the database | `docker compose exec db pg_dump -U honeywatch honeywatch \| gzip > backup-$(date +%F).sql.gz` |
| Logs | `docker compose logs -f api` |
| Rotate the ingest key | edit `.env` + `/etc/honeywatch-shipper.env`, restart both |

Known limitation: delivery is at-least-once. If an upload succeeds but the response is lost, the
shipper re-sends that batch and those events are stored twice. That's rare and only a few events
at a time. Fixing it properly needs a unique event ID column (with Alembic migrations).
