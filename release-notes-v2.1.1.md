## SALAMANDA WIDS v2.1.1

### Windows Desktop (Recommended)

Download and run **`SALAMANDA.WIDS.Setup.2.1.1.exe`** — the full installer with the complete app, ML models, and detection engine. Requires admin privileges during install (for Npcap live capture).

### Docker (All Platforms — Linux Recommended)

```bash
docker pull ghcr.io/k227-arch/salamanda-wids:2.1.1
```

Then start it with port 3001 mapped to container port 3000, restart policy unless-stopped.

Dashboard: **http://localhost:3001**

Or use the bundled `docker-compose.yml` + `.env.example` below.

### What's in v2.1.1

- Fixed Dockerfile (2-stage build, runs healthy on all platforms)
- Fixed live traffic tab + packet simulator
- Fixed user account persistence across reinstalls
- Supabase optional cloud sync (app runs fully local without it)

### Notes

- **Windows**: live packet capture requires [Npcap](https://npcap.com) — the installer prompts for it. Without Npcap the app runs in simulator mode.
- **Linux**: live capture with `--cap-add=NET_RAW --cap-add=NET_ADMIN` (see `docker-compose.override.example.yml`).
