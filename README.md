# Capstone: Authenticated Task Tracker

Full-stack task manager with salted password hashing (`crypto.scrypt`), HMAC-signed bearer tokens, user-scoped SQLite storage (`capstone.db`), and a responsive frontend.

## Live Demo
- Live URL: *(paste your Render URL here once deployed)*

## Database Schema
- **`users` table**: `id` (PK), `username` (UNIQUE), `password_hash`, `created_at`
- **`tasks` table**: `id` (PK), `user_id` (FK -> `users.id`), `title`, `category`, `priority`, `completed`, `created_at`

## Run Locally
```bash
npm install
node server.js