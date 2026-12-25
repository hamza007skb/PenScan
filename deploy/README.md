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

## 4. Push the `production` branch once

Everyday work stays on `main` exactly as today — this repo now also has
a `production` branch, which is the one thing the VM ever checks out
and the one thing that triggers an auto-deploy (step 7). If it doesn't
exist on GitHub yet:

```bash
bash deploy/ship.sh
```

(This is the same script you'll use for every future deploy — see step 8.)

## 5. SSH in, clone the repo, write your .env

```bash
ssh ubuntu@<the VM's public IP>
git clone --branch production <your repo's URL> penscan-setup
cd penscan-setup
cp deploy/.env.production.example .env
nano .env   # fill in every <...> placeholder — see that file's own comments
```

## 6. Run the setup script

```bash
sudo bash deploy/setup.sh <your repo's clone URL>
```

This installs Docker, Caddy, Python, Node; clones the repo for real into
`/opt/penscan` (tracking the `production` branch — this is what lets
every later deploy be a plain `git fetch`/`reset`, not a fresh copy);
builds the frontend for production; brings up the lab infrastructure
with every port restricted to the VM's own loopback; installs and
starts the backend as a systemd service; installs the Caddyfile (which
gets you a free HTTPS certificate automatically, the first time it
starts); and generates a dedicated SSH keypair + a narrowed sudoers rule
for a `penscan` user that GitHub Actions will deploy as from now on.

It prints what to check when it's done, and — at the very end — a
private key and three values to turn into **GitHub Actions secrets**
(your repo → Settings → Secrets and variables → Actions → New repository
secret): `PROD_HOST`, `PROD_SSH_USER`, `PROD_SSH_KEY`. Once those three
are set, step 8 below goes live automatically on every push.

If something's wrong:

```bash
systemctl status penscan-backend      # the FastAPI app
systemctl status caddy                # the reverse proxy / TLS
docker ps                             # lab infra containers
tail -f /var/log/penscan/backend.log
tail -f /var/log/caddy/penscan.log
```

## 7. Visit it

`https://penscan.cachebrains.com` — log in with the admin account you
set in `.env` (`DEFAULT_ADMIN_USERNAME`/`DEFAULT_ADMIN_PASSWORD`), and
change that password from the Users tab once you're in.

## 8. Shipping changes from now on

Keep developing and pushing to `main` exactly as before — that alone
never touches the deployed site. When you want whatever's on `main`
right now to go live:

```bash
bash deploy/ship.sh
```

This merges `main` into `production` and pushes it; `.github/workflows/
deploy.yml` picks that push up, SSHes into the VM as the `penscan` user,
and runs `deploy/redeploy.sh` there (pull, reinstall, rebuild the
frontend, restart the backend) — usually live within a minute or two.
Watch it with `gh run watch` or the repo's Actions tab.

A few things that script doesn't cover, because they're not a plain code
change — do these by hand, on the VM, when they come up: a new `.env`
variable, an edited `deploy/Caddyfile`, or a new/changed container in
`docker/docker-compose.yml` or `deploy/docker-compose.prod.yml` (each
file's own header comment says the one command to re-apply it).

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

