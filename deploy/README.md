# Deploying PenScan to penscan.cachebrains.com

Everything in this folder automates the VM-side setup. The parts that
can't be automated — because they happen in accounts only you control —
are the manual steps below. Do them in this order.

## 1. Get a VM (Oracle Cloud Always Free, recommended)

1. Create an account at [cloud.oracle.com/free](https://cloud.oracle.com/free).
2. Create a Compute instance:
   - Shape: **VM.Standard.A1.Flex** (Ampere ARM) — set it to 4 OCPUs / 24 GB
     memory, both inside the Always Free allowance.
   - Image: **Ubuntu** (22.04 or newer).
   - Create/download an SSH key pair if you don't already have one.
3. In the instance's **Virtual Cloud Network → Security List**, add ingress
   rules for TCP ports **80** and **443** from `0.0.0.0/0` (everything
   else stays closed to the internet — `deploy/docker-compose.prod.yml`
   and the backend's own systemd unit already keep every other service
   bound to the VM's own loopback, this is the second half of that).
4. Note the instance's **public IP address**.

If the ARM shape says "out of capacity": that's a known, common Oracle
free-tier issue — try a different Availability Domain, or just retry
over the next day or two.

## 2. Point your subdomain at it

In cachebrains.com's DNS settings (wherever the domain is registered /
managed), add:

```
Type: A
Name: penscan
Value: <the VM's public IP>
TTL:  (default is fine)
```

Give it a few minutes to propagate, then confirm with:

```bash
dig +short penscan.cachebrains.com
```

## 3. Update your OAuth Apps' callback URLs

Both of these currently point at `localhost` from local development —
switch them to the real domain, or sign-in will fail with a redirect
mismatch error from the provider itself:

- **GitHub** (github.com/settings/developers → your OAuth App):
  Authorization callback URL → `https://penscan.cachebrains.com/api/github/callback`
- **Google** (console.cloud.google.com → your OAuth Client → Credentials):
  Authorized redirect URI → `https://penscan.cachebrains.com/api/auth/google/callback`

(If you're not ready to flip these yet, that's fine — the app still
runs without them, "Sign in with X" just reports "not configured" for
whichever one isn't switched over, same as it does on localhost today.)

## 4. SSH in, clone the repo, write your .env

```bash
ssh ubuntu@<the VM's public IP>
git clone <your repo's URL> penscan
cd penscan
cp deploy/.env.production.example .env
nano .env   # fill in every <...> placeholder — see that file's own comments
```

## 5. Run the setup script

```bash
sudo bash deploy/setup.sh
```

This installs Docker, Caddy, Python, Node; builds the frontend for
production; brings up the lab infrastructure with every port restricted
to the VM's own loopback; installs and starts the backend as a systemd
service; and installs the Caddyfile (which gets you a free HTTPS
certificate automatically, the first time it starts).

It prints what to check when it's done. If something's wrong:

```bash
systemctl status penscan-backend      # the FastAPI app
systemctl status caddy                # the reverse proxy / TLS
docker ps                             # lab infra containers
tail -f /var/log/penscan/backend.log
tail -f /var/log/caddy/penscan.log
```

## 6. Visit it

`https://penscan.cachebrains.com` — log in with the admin account you
set in `.env` (`DEFAULT_ADMIN_USERNAME`/`DEFAULT_ADMIN_PASSWORD`), and
change that password from the Users tab once you're in.

## Staying in scope

Nothing about this deployment changes what the agent is allowed to
scan — engagements still only permit the lab's own hosts/CIDR range
(`config.py`'s `ALLOWED_TARGET_HOSTS`/`ALLOWED_TARGET_CIDRS`), which all
live on the Docker network this same VM owns. Keep it that way: widening
an engagement's scope to a real external host turns this from "your own
private lab" into "an internet-facing attack tool launched from a cloud
provider's IP range," which is a Terms of Service violation on
essentially every cloud provider, free or not, and can get the account
suspended.

## Redeploying after a code change

```bash
cd /opt/penscan
sudo -u penscan git pull
sudo -u penscan .venv/bin/pip install -r requirements.txt
sudo -u penscan bash -c "cd frontend && npm ci --silent && npm run build --silent"
sudo systemctl restart penscan-backend
sudo systemctl reload caddy   # only needed if deploy/Caddyfile itself changed
```
