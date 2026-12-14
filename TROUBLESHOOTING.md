# Troubleshooting Guide

- **401 Unauthorized after refresh**: Refresh tokens are single-use and rotated on every `/auth/refresh` call. Re-using an older refresh token revokes the session as a replay protection measure; sign in again.
- **Database locked on SQLite**: Ensure only one uvicorn worker is used with SQLite in local dev. Use PostgreSQL (`docker compose up postgres`) for multi-worker deployments.
- **CORS errors in development**: Verify `AEGIS_CORS_ORIGINS` includes the Vite dev server origin (`http://localhost:5173`) or access `/api` through the Vite proxy.
