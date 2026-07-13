# StackVeil

Secure deployment orchestration for encrypted Docker Swarm stacks.

StackVeil is a single compiled binary, baked per deploy server, that clones
a git repository of Docker Swarm stacks, decrypts it in memory, and lets an
operator deploy either a whole stack or a single service — without any
plaintext credential ever touching persistent disk.

## Why

Most Docker Swarm setups pass database passwords and API keys to containers
as plain `environment`/`env_file` values. Anyone with `docker inspect` or
`docker service inspect` access can read them straight off the running
service spec. StackVeil doesn't invent a new secrets backend — it
orchestrates an existing pipeline (git-based encryption at rest +
content-addressed Docker Swarm secrets) so that:

- Nothing sensitive is ever written to a persistent filesystem. The repo is
  cloned and decrypted entirely inside `/dev/shm` (tmpfs, RAM-backed), and
  the workspace is shredded and removed on every exit path — success,
  failure, or interrupt.
- Deploying a stack automatically classifies which environment values are
  sensitive, wires them into Docker Swarm secrets, and rotates them safely
  (content-hashed object names, since Swarm secrets are immutable).
- Zero application code changes and zero manual per-service setup are
  required — this is all pipeline-level.

## What it doesn't claim

StackVeil closes the routine `docker inspect`/`docker service inspect`
exposure path. It does not, and cannot, defend against someone with root
access to the specific host or explicit `docker exec` rights into a
container — no secrets architecture (Docker secrets, HashiCorp Vault, Azure
Key Vault, or anything else) can stop an already-privileged or already-
compromised process from reading what it's authorized to use. That's a
distinct problem, addressed by host access control, RCE prevention, and
runtime monitoring — not by where the secret is stored.

## How it works

Each run:

1. Creates a fresh scratch directory under `/dev/shm`.
2. Clones the configured repo/branch into it (`--depth 1`, always fresh —
   never a stale local checkout).
3. Prompts for the decryption passphrase (or reads a pre-exported
   `PASSPHRASE` env var for non-interactive use) and runs the repo's own
   `ed.sh` to decrypt in place. Git credentials for the clone itself are
   handled natively by `git`/`ssh` through the inherited terminal —
   StackVeil never intercepts or stores them.
4. Walks the configured `stack_roots`, finds every directory containing a
   `docker-compose.yml`, and parses each one for its service list.
5. Presents a menu: pick a stack, then either "deploy entire stack" or one
   specific service within it.
6. Regenerates the stack's secrets-wired compose file via the repo's own
   `generate_secrets_override.py`, then runs `docker stack deploy`.
7. Guarantees cleanup on any exit path — every file in the workspace is
   overwritten before being unlinked, then the whole tmpfs directory is
   removed.

## Requirements (on the deploy server)

- Linux with `/dev/shm` mounted as tmpfs (virtually all Linux systems, by
  default).
- `git`, `openssl`, `docker` CLI with Swarm access.
- `python3` + PyYAML, since `generate_secrets_override.py` is a Python
  script invoked from within the decrypted repo (already a dependency of
  the existing deploy pipeline).

The StackVeil binary itself has no runtime dependency beyond the above —
it's a self-contained executable.

## Installation

Get the binary for your server's architecture (`amd64` or `arm64` — see
**Downloading a release** or **Building** below) and place a config file
at `/etc/stackveil/config.yaml`:

```yaml
repo_url: git@yourgit:devops/devops-azcrpzanevla04.git
branch: main
crypt_script: ed.sh
stack_roots:
  - path: zauat
    nested: true
  - path: system
    nested: false
```

See `config.example.yaml` for the full set of options.

## Usage

Interactive:

```
stackveil
```

Non-interactive (scripted use, e.g. CI):

```
PASSPHRASE=... stackveil --stack zauat/admin --service zauat-mn-bat-admin-api --yes
```

```
usage: stackveil [-h] [--version] [--config CONFIG] [--stack STACK]
                  [--service SERVICE] [--yes]
```

| Flag | Meaning |
|---|---|
| `--config PATH` | Path to `config.yaml`. Defaults to `/etc/stackveil/config.yaml`, then `./config.yaml`. |
| `--stack LABEL` | Skip the stack menu, e.g. `zauat/admin` (nested) or `system` (flat). |
| `--service NAME` | Skip the whole-stack-vs-single-service menu; must be a service in `--stack`. |
| `--yes` | Skip the confirmation prompt before deploying. |
| `--version` | Print the version and exit. |

## Building

```
pip install pyinstaller pyyaml
pyinstaller --onefile --name stackveil stackveil.py
```

The resulting binary is at `dist/stackveil`. Build on a machine matching
your target server's OS and CPU architecture.

## Project layout

| File | Purpose |
|---|---|
| `stackveil.py` | Source. Review this before trusting the compiled binary — it holds your decryption passphrase and git credentials in memory for the duration of a run. |
| `config.example.yaml` | Annotated example per-server config. |
| `LICENSE` | MIT license. |

StackVeil is deliberately not part of the encrypted git repo it deploys —
it's what bootstraps decryption of that repo, so it can't itself depend on
the repo's own encrypt-at-rest workflow. Install it once, out of band, on
each deploy server.

## Security notes

- The decryption passphrase is read via a non-echoing prompt (or
  `PASSPHRASE` env var) and passed to `ed.sh` through the child process's
  environment only — it is never written to disk or logged.
- All cloned/decrypted content lives under `/dev/shm` for the lifetime of
  a single run and is overwritten-then-deleted on every exit path,
  including `Ctrl-C` and `SIGTERM`.
- StackVeil does not change the underlying secrets model — see **What it
  doesn't claim** above.

## Author

Carlos Camponuevo

## License

MIT — see [LICENSE](LICENSE).
