# Docker Deployment Guide

## Prerequisites
- Docker Engine & Docker Compose v2
- `.env` copied from `.env.example` with a strong `SECRET_KEY` and `POSTGRES_PASSWORD`

## Commands
```bash
docker compose up -d --build
docker compose exec backend alembic upgrade head
docker compose logs -f
docker compose exec backend pytest
docker compose stop
docker compose down
```

## Database Backup & Restore
```bash
# Backup
docker compose exec -T postgres pg_dump -U sentinelx sentinelx > backup_$(date +%Y%m%d).sql

# Restore
cat backup_YYYYMMDD.sql | docker compose exec -T postgres psql -U sentinelx -d sentinelx
```
