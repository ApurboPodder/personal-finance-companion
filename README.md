# Personal Finance Companion

A responsive personal finance tracker with separate income and expense ledgers, wallet and bank balances, and daily, weekly, and monthly reports.

## Install on a phone

Deploy the app to Vercel (or another HTTPS host), then open its URL in your phone's browser. On Android, use the **Install app** button when it appears, or the browser menu's **Install app** option. On iPhone, use **Share → Add to Home Screen** in Safari. The app shell is cached for offline loading; sign-in and cloud data still need a connection.

Signed-in sessions end after 15 minutes without activity. Activity in another open Daybook tab counts too.

## Accounts and private storage

The app uses email and password sign-in. Passwords are hashed on the server; the browser receives an HTTP-only session cookie. Each user's data is stored in that user's own JSON object in a **private Vercel Blob store**. The server checks the session before it reads or writes that object.

To enable sign-in and cloud saves on Vercel:

1. In the Vercel project, create or connect a Blob store and set its access mode to **Private**. Connect the store to this project so Vercel provides its Blob credentials to the functions.
2. Add `SESSION_SECRET` in the Vercel project environment settings. Generate a unique value with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"` and set it for Preview and Production.
3. Redeploy the project. The root `index.html` is served as the app and the `api/` directory provides the sign-in and data endpoints.

For local development, install dependencies with `npm install`, link the project with the Vercel CLI, pull its environment variables into `.env.local`, then run `vercel dev`. Do not commit `.env.local` or any Blob credentials.

Passwords must be at least 10 characters. Users can create accounts from the sign-in screen. Existing browser-only finance data is copied into the first account created on that browser; later accounts get their own data. Password recovery is not implemented yet.
