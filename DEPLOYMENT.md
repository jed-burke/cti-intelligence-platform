# Deployment Notes

This project is in a good place for a private demo deployment.

## Recommended Sharing Model

Use the app as a protected live demo for:

- your own daily use
- a small group of trusted colleagues
- selective sharing with potential employers

Avoid broad public exposure for now. The current best fit is a password-protected portal rather than a fully open site.

## Recommended First Hosting Option

The simplest path is a hosted Streamlit deployment with:

- HTTPS enabled by the platform
- secrets stored in the host's secrets manager
- the in-app password gate turned on

That gives you a stable URL without requiring you to publish your `.env` file or expose the full archive publicly.

## Secrets To Set

For a hosted deployment, set these in the hosting platform's secrets or environment settings:

```toml
OPENAI_API_KEY="your_api_key_here"
PORTAL_ACCESS_PASSWORD="your_shared_portal_password"
```

If you want chat and AI-backed products in the hosted app, `OPENAI_API_KEY` is required.

If you want the portal protected, `PORTAL_ACCESS_PASSWORD` is required.

The app now supports both:

- local `.env`
- hosted `st.secrets`

## What Not To Publish

Do not expose these directly:

- `.env`
- raw `logs`
- OpenAI keys
- SMTP credentials

Also avoid making the underlying project folders browsable as static files. Keep downloads routed through the app UI.

## Pre-Share Checklist

- Confirm the password gate works
- Confirm the app loads without local-only assumptions
- Verify any visible content is acceptable for external viewing
- Decide whether the archive and chat should be available to all shared users or only to a smaller group
- Make sure your `data`, `summaries`, and `Briefings` folders are backed up

## Resume / Portfolio Positioning

A good near-term approach is:

- list this as a protected live demo
- note that access is available on request

That lets you show a real working product without making it fully public.
