# Working in this repository

This is a public, encrypted feed. Rules:
- Only encrypted `feed/p/*.bin`, `feed/index.json`, `recipients.json`, signed app releases in `app/` (`*.apk` + `latest.json`), the tools and docs are committed. Never commit `.trip` files, ZIPs, names, places, dates or any readable trip data, and never put names in commit messages (use "Update feed").
- Publish with `python3 tools/publish_feed.py publish <pack.trip>` after granting keys with `add-key` / `grant`. Run `python3 tools/test_feed.py <pack.trip>` with throwaway keys before changing the tools.
- Commit and push to `main`; the app reads `main`.
- App releases: keep only the two newest APKs in `app/`; never commit keystores, keystore.properties or passwords.
