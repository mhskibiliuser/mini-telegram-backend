# Cloudflare background upload worker

This Worker wakes the Mini Telegram backend once per minute. Telegram media
is downloaded and streamed to UDrop by the existing Node backend; Cloudflare
does not proxy the media bytes.

## Required Worker secrets

Set these under Worker Settings -> Variables and Secrets:
- `BACKEND_ACCESS_KEY` (Secret): the existing Mini Telegram backend bearer key.
- `WORKER_CONTROL_TOKEN` (Secret): a new random token used only to protect the manual /tick endpoint.

Do not put either value in source control or chat.

## Deployment safety

The scheduled trigger must remain disabled until the backend branch
`cloudflare-background-queue` has been deployed to Enzonic and tested.
The Worker cron is every minute. It only calls `POST /api/cloud-worker/tick`;
the backend owns the durable PostgreSQL queue and file transfers.

A task that was interrupted after UDrop may have accepted its file is marked
`uncertain` rather than automatically retried, to avoid duplicate files.
