# Mini Telegram Backend

HTTPS Express service for the Mini Telegram frontend.

## Deploy

Use Enzonic Deploy with:
- Framework preset: Express
- Node.js: 22.x
- Root directory: ./
- Install command: npm install
- Build command: leave empty
- Output directory: leave empty
- Server entry point: server.js
- Server port: 3000 (the app also respects PORT)

## Environment variables

Set these in Enzonic Environment, never in Git:
- TG_API_ID
- TG_API_HASH
- FRONTEND_ORIGIN (optional; defaults to https://mini-telegram.hatchable.site)

## Current endpoints

- GET / — service status
- GET /health — health check
- GET /api/telegram-check — reports library availability and whether API credentials are configured

Telegram login and messaging are intentionally not enabled in this initial deployment. Do not send Telegram login codes, passwords, or session data until the authentication flow is implemented and tested over HTTPS.
