# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Set up

```bash
cp deploy/.env.example deploy/.env      # fill in the three secrets
docker compose -f deploy/docker-compose.yml up -d --build
cd web && npm ci && npm run dev         # UI on :5173, proxies /api to :8080
```

## Before you open a PR

```bash
# backend: lint + tests run inside the image, so the scanners are available
docker compose -f deploy/docker-compose.yml run --rm --no-deps -v "$PWD/backend:/src" -w /src -e PYTHONPATH=/src worker ruff check .
docker compose -f deploy/docker-compose.yml run --rm --no-deps -v "$PWD/backend:/src" -w /src -e PYTHONPATH=/src worker python -m pytest -q
# frontend
cd web && npm run build
```

- New API route with an object id? Add it to `ROUTES` in `backend/tests/test_isolation.py`, or CI fails.
- New parser? Commit a real tool output under `backend/tests/fixtures/` and test against it.
- Changing a pinned scanner version? Update the version *and* SHA-256 in `backend/Dockerfile`, and say where you got the checksum.
- Never commit real secrets, even in tests. Use obviously fake values.

## Commit messages

`[type](scope): short description`, for example `fix(worker): keep partial results when an engine times out`.
Types: feat, fix, chore, docs, refactor, test.

## License

By contributing you agree that your contribution is licensed under Apache-2.0.
