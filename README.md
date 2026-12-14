# env-drift

The deploy goes out, the container restarts, and the app dies on boot:

```
KeyError: 'STRIPE_WEBHOOK_SECRET'
```

Somebody added that variable to the code three weeks ago. It never made
it into `.env.example`, so nobody else knew to set it. Or it did make it
into `.env.example`, but your local `.env` predates it. Or it's in
`.env`, set to an empty string, which is somehow worse than missing.

env-drift compares the three places that are supposed to agree: your
code, your `.env`, and your `.env.example` (`.env.sample` and
`.env.template` work too). It tells you where they have drifted apart,
with file and line numbers. Standard-library Python, no dependencies,
read-only. It never prints a value from your `.env`, only key names, so
the output is safe to paste into an issue or a CI log.

It's not on PyPI. Clone it and install from source:

```bash
git clone https://github.com/Doooo4love/env-drift
cd env-drift
pip install .
env-drift /path/to/your/project
```

Or skip the install and run it from the checkout:

```bash
python3 -m env_drift /path/to/your/project
```

## What it looks like

There's a small fake project in `examples/` with one of almost every
problem in it. Every value in there is made up, including the one that
gets flagged. Running `python3 -m env_drift examples` gives:

```
env-drift: examples
.env found, .env.example found, 1 source file scanned

Errors
  Used in code but not in the example file:
    STRIPE_WEBHOOK_SECRET  app.py:9
  In the example file but not set in .env:
    OLD_FEATURE_FLAG  .env.example:7
    SMTP_HOST  .env.example:6
  Set in .env but empty:
    REDIS_URL  .env:4
  Defined more than once:
    DEBUG  .env:5, .env:6
      defined 2 times in .env; only the last one counts
  Example value looks like a real secret:
    API_KEY  .env.example:3
      value in .env.example looks like a real secret rather than a placeholder; if it is real, rotate it and replace it with a placeholder

Warnings
  In the example file but never used in code:
    OLD_FEATURE_FLAG  .env.example:7
    SMTP_HOST  .env.example:6
  In .env but not in the example file and not used:
    LOCAL_ONLY_THING  .env:7

Summary: 6 errors, 3 warnings
```

That last error category is the one I care about most. `.env.example`
is the file everyone commits, and sooner or later somebody pastes a real
key into it while "just updating the docs". env-drift flags values in
the example file that look like real secrets instead of placeholders:
known token prefixes, or a long random-looking string, with a lower bar
when the key name says SECRET or TOKEN or API_KEY. Placeholders like
`changeme`, `your-api-key`, `xxx`, and `<your-key-here>` are left
alone, and so are example URLs like
`postgres://app:changeme@localhost:5432/app`. The flagged value itself
is never printed. If it turns out to be real, rotate it; deleting the
line does not un-commit it.

## What it catches

Errors, which make it exit 1:

- A variable used in code but missing from `.env.example`. This is the
  2am KeyError.
- A variable in `.env.example` but missing from `.env` (only checked
  when a `.env` exists, so it stays quiet in CI where there usually
  isn't one).
- A variable set in `.env` with an empty value.
- The same key defined twice in one file. Most loaders take the last
  one and silently ignore the first, which is a fun afternoon.
- An example-file value that looks like a real secret, as above.

Warnings, which only fail the run with `--strict`:

- A variable documented in `.env.example` but never referenced in code.
  Stale docs, or code that got deleted.
- A variable in `.env` that is neither documented nor used. Leftovers.

Code scanning is plain pattern matching over `.py`, `.js`, `.ts`,
`.jsx`, `.tsx`, `.rb`, `.go`, `.php`, `.java`, and `.sh` files,
skipping `.git`, `node_modules`, `venv`, `__pycache__`, `dist`, and
`build`. It recognizes the usual shapes: `os.environ["X"]`,
`os.environ.get("X")`, `os.getenv("X")`, `process.env.X`,
`process.env["X"]`, `ENV["X"]`, `$_ENV["X"]`, `getenv("X")`,
`System.getenv("X")`, `os.Getenv("X")`, and `$X` / `${X}` in shell
scripts.

Well-known system variables (`PATH`, `HOME`, `USER`, `SHELL`, `PWD`,
`LANG`, `TERM`, `HOSTNAME`, `CI`) are ignored when they show up in
code, because your `.env.example` does not need to document `HOME`.
`NODE_ENV` and `PORT` are deliberately not on that list; apps do break
over those. `--include-system` turns the filter off.

If a reference is legitimately not your problem, say so on the line:

```python
LEGACY_FLAG = os.environ.get("LEGACY_FLAG")  # env-drift: ignore
```

## Flags

```
env-drift [PATH] [--json] [--strict] [--include-system]
```

`PATH` defaults to the current directory. `--json` prints the same
report as JSON for scripting. Exit codes: 0 when clean (warnings
allowed unless `--strict`), 1 when errors are found, 2 for usage
errors like a path that does not exist.

That makes it a decent CI step. Run it against the repo and a pull
request that adds `os.environ["NEW_THING"]` without touching
`.env.example` fails before it merges, instead of after it deploys.

## What it does not do

It is not a secrets manager and it does not validate values. A
`DATABASE_URL` pointing at the wrong database looks fine to env-drift
as long as it is set, documented, and used. It also cannot see
variables whose names are built at runtime, like `os.environ[name]`,
or config that lives outside env files entirely. The secret check is a
heuristic, not a proof: it will miss a short real password in
`.env.example`, and it can flag a long random-looking string that
turns out to be harmless. Treat it as a prompt to look, not a verdict.

## Privacy

env-drift reads your `.env` to learn which keys exist and whether they
are empty. The values never appear in the report, in JSON output, or
anywhere else. Same for a flagged secret in `.env.example`: you get
the key name and the line number, not the value.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
