#!/usr/bin/env python3
"""
StackVeil — secure deployment orchestration for encrypted Docker Swarm stacks.

Ephemeral, in-memory deploy tool. Generalizes the tmpfs-based orchestrator
pattern into a menu-driven tool that auto-discovers every stack in the repo
(currently ~40 across zauat/zaprod/brprod/plprod plus the flat
system/sysmon/systools stacks) and lets an operator deploy either a whole
stack or a single service within it.

Meant to be built into a single executable with PyInstaller and "baked"
onto each deploy server, per-server behavior coming entirely from a
config.yaml (see config.example.yaml) — the binary itself is generic.

What this does, each run:
  1. Creates a fresh scratch directory under /dev/shm (tmpfs — RAM backed;
     no explicit mount call or root needed).
  2. Clones the configured repo/branch into it (--depth 1, always fresh).
  3. Prompts for the decrypt passphrase (or reads it from a pre-exported
     PASSPHRASE env var for non-interactive use) and runs the repo's own
     ed.sh (crypt_script in config) to decrypt in place. Git credentials
     for the clone itself are handled by git/ssh natively through the
     inherited terminal — this tool does not intercept or store them.
  4. Walks the configured stack_roots, finds every directory containing a
     docker-compose.yml, and parses each one for its service list.
  5. Presents a menu: pick a stack, then either "deploy entire stack" or
     one specific service within it.
  6. Reuses the existing generate_secrets_override.py pipeline (shared/
     generate_secrets_override.py in the cloned repo) to produce
     docker-compose.generated.yml, then `docker stack deploy` it — same
     two steps pull_deploy.sh's pullDeploy() already does in production,
     called directly rather than through deploy.sh/pull_deploy.sh, so this
     tool doesn't need to take a position on the pull_deploy.sh vs
     pull_deploy_ds.sh question. Worth reconciling with the ds variant
     before this replaces those scripts outright.
  7. Guaranteed cleanup on any exit path (success, error, Ctrl-C, SIGTERM)
     via atexit + signal handlers: every file in the workspace is
     overwritten before unlink, then the whole tmpfs directory is removed.
     Nothing from a run, encrypted or plaintext, is meant to touch
     persistent disk.

Single-service deploy note: this regenerates the FULL stack's compose
(secret/entrypoint classification needs the whole file for correct shared-
secret dedup) but only actually changes the service(s) whose generated
spec differs from what's already deployed — Swarm's own diffing does that
part, this tool just makes clear to the operator which service is expected
to change before they confirm.

Usage:
    stackveil [--config PATH] [--stack zauat/admin] [--service NAME]

Interactive by default; --stack (and optionally --service) skip the menu
for scripted/non-interactive use. PASSPHRASE may be pre-exported to skip
the passphrase prompt too.

Author: Carlos Camponuevo
License: MIT (see LICENSE)
"""

import argparse
import atexit
import getpass
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML is required (pip install pyyaml)", file=sys.stderr)
    sys.exit(1)


__version__ = "1.0.0"

COMPOSE_FILENAME = "docker-compose.yml"
GENERATED_FILENAME = "docker-compose.generated.yml"
SHM_BASE = Path("/dev/shm")

DEFAULT_CONFIG_PATHS = [
    Path("/etc/stackveil/config.yaml"),
    Path(__file__).resolve().parent / "config.yaml",
]


class DeployError(Exception):
    """Any expected, user-facing failure — printed cleanly, no traceback."""


# --------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------

def find_config(explicit_path):
    if explicit_path:
        p = Path(explicit_path)
        if not p.is_file():
            raise DeployError(f"config file not found: {p}")
        return p
    for p in DEFAULT_CONFIG_PATHS:
        if p.is_file():
            return p
    looked = ", ".join(str(p) for p in DEFAULT_CONFIG_PATHS)
    raise DeployError(f"no config file found (looked at: {looked}); pass --config explicitly")


def load_config(path):
    with open(path) as f:
        cfg = yaml.safe_load(f) or {}
    required = ["repo_url", "branch", "crypt_script", "stack_roots"]
    missing = [k for k in required if k not in cfg]
    if missing:
        raise DeployError(f"{path}: missing required key(s): {', '.join(missing)}")
    if not isinstance(cfg["stack_roots"], list) or not cfg["stack_roots"]:
        raise DeployError(f"{path}: stack_roots must be a non-empty list")
    return cfg


# --------------------------------------------------------------------------
# ephemeral tmpfs workspace
# --------------------------------------------------------------------------

def shred_file(path, passes=1):
    """Best-effort overwrite-then-unlink (mirrors `shred -u`)."""
    try:
        size = os.path.getsize(path)
        with open(path, "r+b", buffering=0) as f:
            for _ in range(passes):
                f.seek(0)
                f.write(os.urandom(size))
                f.flush()
                os.fsync(f.fileno())
    except Exception:
        pass
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


class Workspace:
    def __init__(self):
        if not SHM_BASE.is_dir() or not os.access(SHM_BASE, os.W_OK):
            raise DeployError(
                f"{SHM_BASE} not available/writable — this system may not have tmpfs "
                "at the usual location. Refusing to fall back to persistent disk silently; "
                "fix the tmpfs mount before running this tool."
            )
        os.umask(0o077)
        self.path = Path(tempfile.mkdtemp(prefix="stackveil-", dir=str(SHM_BASE)))
        os.chmod(self.path, 0o700)
        self._cleaned = False

    @property
    def repo_path(self):
        return self.path / "repo"

    def cleanup(self):
        if self._cleaned:
            return
        self._cleaned = True
        print(f"Cleaning up ephemeral workspace ({self.path})...")
        if self.path.exists():
            for root, _dirs, files in os.walk(self.path, topdown=False):
                for name in files:
                    shred_file(os.path.join(root, name))
            shutil.rmtree(self.path, ignore_errors=True)
        print("Done — workspace destroyed, nothing left on disk.")


# --------------------------------------------------------------------------
# clone + decrypt
# --------------------------------------------------------------------------

def clone_repo(repo_url, branch, dest):
    print(f"Cloning {repo_url} ({branch}) into {dest} ...")
    result = subprocess.run(
        ["git", "clone", "--quiet", "--depth", "1", "--branch", branch, repo_url, str(dest)]
    )
    if result.returncode != 0:
        raise DeployError("git clone failed (see git output above)")


def decrypt_repo(repo_path, crypt_script_rel, passphrase):
    crypt_script = repo_path / crypt_script_rel
    if not crypt_script.is_file():
        raise DeployError(f"crypt script not found at {crypt_script} (check crypt_script in config)")
    os.chmod(crypt_script, os.stat(crypt_script).st_mode | stat.S_IXUSR)

    env = os.environ.copy()
    env["PASSPHRASE"] = passphrase
    print("Decrypting...")
    result = subprocess.run(
        [f"./{crypt_script.name}", "d"],
        cwd=str(crypt_script.parent),
        env=env,
    )
    if result.returncode != 0:
        raise DeployError("decrypt failed (ed.sh exited non-zero) — check the passphrase")


# --------------------------------------------------------------------------
# stack discovery
# --------------------------------------------------------------------------

class StackInfo:
    def __init__(self, market, name, path, stack_name, services):
        self.market = market      # None for flat roots (system/sysmon/systools)
        self.name = name
        self.path = path
        self.stack_name = stack_name
        self.services = services

    @property
    def label(self):
        return f"{self.market}/{self.name}" if self.market else self.name


_STACK_NAME_RE = re.compile(r'STACK_NAME\s*=\s*"([^"]+)"|STACK_NAME\s*=\s*\'([^\']+)\'|STACK_NAME\s*=\s*([A-Za-z0-9_.-]+)')


def extract_stack_name(deploy_sh_path, fallback):
    if not deploy_sh_path.is_file():
        return fallback
    try:
        content = deploy_sh_path.read_text(errors="replace")
    except OSError:
        return fallback
    m = _STACK_NAME_RE.search(content)
    if not m:
        return fallback
    return next(g for g in m.groups() if g)


def parse_services(compose_path):
    try:
        with open(compose_path) as f:
            data = yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        raise DeployError(f"failed to parse {compose_path}: {e}")
    services = (data or {}).get("services") or {}
    if not isinstance(services, dict):
        raise DeployError(f"{compose_path}: 'services' is not a mapping")
    return sorted(services.keys())


def build_stack_info(market, name, stack_dir):
    services = parse_services(stack_dir / COMPOSE_FILENAME)
    fallback_name = f"{market}-{name}" if market else name
    stack_name = extract_stack_name(stack_dir / "deploy.sh", fallback_name)
    return StackInfo(market, name, stack_dir, stack_name, services)


def discover_stacks(repo_path, stack_roots):
    stacks = []
    for root_cfg in stack_roots:
        root_rel = root_cfg["path"]
        nested = root_cfg.get("nested", True)
        root_path = repo_path / root_rel
        if not root_path.is_dir():
            print(f"WARNING: configured stack root not found, skipping: {root_rel}", file=sys.stderr)
            continue
        if nested:
            for entry in sorted(os.listdir(root_path)):
                stack_dir = root_path / entry
                if stack_dir.is_dir() and (stack_dir / COMPOSE_FILENAME).is_file():
                    stacks.append(build_stack_info(root_rel, entry, stack_dir))
        else:
            if (root_path / COMPOSE_FILENAME).is_file():
                stacks.append(build_stack_info(None, root_rel, root_path))
    return stacks


# --------------------------------------------------------------------------
# generate + deploy
# --------------------------------------------------------------------------

def find_generator_script(repo_path, config):
    rel = config.get("generator_script", "shared/generate_secrets_override.py")
    p = repo_path / rel
    if not p.is_file():
        raise DeployError(f"generator script not found at {p} (check generator_script in config)")
    return p


def find_wrapper_script(repo_path, config):
    rel = config.get("wrapper_script", "shared/secrets-entrypoint.sh")
    p = repo_path / rel
    if not p.is_file():
        raise DeployError(f"secrets-entrypoint wrapper not found at {p} (check wrapper_script in config)")
    return p


def find_manifest(repo_path, stack):
    # Optional: missing file means "no overrides", not an error — the
    # generator handles that itself. Per-market config/ dir if the stack
    # is nested under one (zauat/config, zaprod/config, ...), else repo root.
    if stack.market:
        return repo_path / stack.market / "config" / "secrets.manifest"
    return repo_path / "config" / "secrets.manifest"


def generate_compose(repo_path, config, stack):
    generator = find_generator_script(repo_path, config)
    wrapper = find_wrapper_script(repo_path, config)
    manifest = find_manifest(repo_path, stack)
    compose_in = stack.path / COMPOSE_FILENAME
    compose_out = stack.path / GENERATED_FILENAME

    print(f"Generating secrets-wired compose for {stack.label} ...")
    # NOTE: invoke the generator via its own shebang, NOT sys.executable —
    # when this tool itself is a PyInstaller-frozen binary, sys.executable
    # points back at this binary, not a python3 interpreter, which makes
    # the generator's own argv get swallowed by *this* tool's argparse.
    # Running it directly (matching how ed.sh/deploy.sh are already
    # invoked elsewhere in this repo) sidesteps that entirely.
    os.chmod(generator, os.stat(generator).st_mode | stat.S_IXUSR)
    result = subprocess.run(
        [str(generator), str(compose_in), str(compose_out), str(manifest), str(wrapper)],
        cwd=str(stack.path),
    )
    if result.returncode != 0:
        raise DeployError(f"generate_secrets_override.py failed for {stack.label}")
    return compose_out


def deploy_stack(compose_out, stack):
    print(f"Deploying stack '{stack.stack_name}' from {compose_out.name} ...")
    result = subprocess.run(
        [
            "docker", "stack", "deploy",
            "-c", str(compose_out),
            "--resolve-image", "always",
            "--with-registry-auth",
            "--prune",
            "--detach=false",
            stack.stack_name,
        ]
    )
    if result.returncode != 0:
        raise DeployError(f"docker stack deploy failed for '{stack.stack_name}'")
    print(f"Deploy of '{stack.stack_name}' complete.")


# --------------------------------------------------------------------------
# interactive menu
# --------------------------------------------------------------------------

def prompt_choice(prompt, options):
    while True:
        for i, opt in enumerate(options, 1):
            print(f"  {i}) {opt}")
        raw = input(f"{prompt}: ").strip()
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(options):
                return idx - 1
        print("Invalid choice, try again.\n")


def interactive_select(stacks):
    print("\nDiscovered stacks:")
    idx = prompt_choice("Select a stack (number)", [s.label for s in stacks])
    stack = stacks[idx]

    print(f"\nStack: {stack.label}  (docker stack name: {stack.stack_name})")
    if not stack.services:
        raise DeployError(f"{stack.label}: no services found in {COMPOSE_FILENAME}")
    deploy_opts = ["Deploy entire stack"] + [f"Deploy single service: {s}" for s in stack.services]
    idx2 = prompt_choice("Select action", deploy_opts)
    if idx2 == 0:
        return stack, None
    return stack, stack.services[idx2 - 1]


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="stackveil",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"StackVeil {__version__}")
    parser.add_argument("--config", help="Path to config.yaml (default: /etc/stackveil/config.yaml or ./config.yaml)")
    parser.add_argument("--stack", help="Non-interactive: stack label, e.g. zauat/admin or system")
    parser.add_argument("--service", help="Non-interactive: single service within --stack (omit for whole-stack deploy)")
    parser.add_argument("--yes", action="store_true", help="Skip the confirmation prompt before deploying")
    args = parser.parse_args(argv)

    try:
        config = load_config(find_config(args.config))
    except DeployError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    try:
        workspace = Workspace()
    except DeployError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    atexit.register(workspace.cleanup)

    def handle_signal(signum, _frame):
        print(f"\nReceived signal {signum}, aborting...", file=sys.stderr)
        sys.exit(1)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        clone_repo(config["repo_url"], config["branch"], workspace.repo_path)

        passphrase = os.environ.get("PASSPHRASE") or getpass.getpass("Decryption passphrase: ")
        decrypt_repo(workspace.repo_path, config["crypt_script"], passphrase)
        del passphrase

        stacks = discover_stacks(workspace.repo_path, config["stack_roots"])
        if not stacks:
            raise DeployError("no stacks discovered — check stack_roots in config")
        print(f"\nDiscovered {len(stacks)} stack(s).")

        if args.stack:
            matches = [s for s in stacks if s.label == args.stack]
            if not matches:
                available = ", ".join(s.label for s in stacks)
                raise DeployError(f"stack '{args.stack}' not found. Available: {available}")
            stack = matches[0]
            service = args.service
            if service and service not in stack.services:
                available = ", ".join(stack.services)
                raise DeployError(f"service '{service}' not in stack '{stack.label}'. Available: {available}")
        else:
            stack, service = interactive_select(stacks)

        compose_out = generate_compose(workspace.repo_path, config, stack)

        if service:
            print(
                f"\nNOTE: single-service deploy selected for '{service}'. The full stack "
                f"manifest is regenerated and submitted, but Swarm only restarts services "
                f"whose spec actually changed — other services in '{stack.label}' should "
                f"remain untouched unless a shared secret they also reference was rotated "
                f"by this same change."
            )
            question = f"Proceed deploying stack '{stack.stack_name}' (expecting only '{service}' to change)? [y/N] "
        else:
            question = f"Proceed deploying entire stack '{stack.stack_name}'? [y/N] "

        if not args.yes:
            confirm = input(question).strip().lower()
            if confirm not in ("y", "yes"):
                print("Aborted.")
                return 1

        deploy_stack(compose_out, stack)
        return 0

    except DeployError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nInterrupted.", file=sys.stderr)
        return 1
    except Exception as e:  # last resort: never dump a raw traceback at an operator
        print(f"ERROR: unexpected failure: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
