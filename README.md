# sgit

Single-file Python 3 wrapper over native `git` enforcing isolated identity, monotonic UTC timestamps, proxy-bound transport, commit signing, multi-remote mirroring, phantom repo paths, and history erasure.

Zero external dependencies (Python 3.8+ standard library only). Per-repo state is stored inside `.git/sgit.json` (`0600`) with zero working-tree files. Every mutating command prints a preview and requires confirmation unless `-y` is passed.

[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-0060DF?style=flat&logo=mozilla&logoColor=white&labelColor=202124)](https://opensource.org/licenses/MPL-2.0)

## Invariants

- Process execution: `subprocess` with `shell=False`; inherits zero global `commit.gpgsign` or `credential.helper`.
- Identity: forces `user.name`, `user.email`, `GIT_AUTHOR_*`, and `GIT_COMMITTER_*`; rejects matches against `~/.gitconfig` when `enforceIsolatedIdentity` is enabled.
- Commit signing: detects SSH key files (`gpg.format=ssh`) vs OpenPGP key IDs (`gpg.format=openpgp`) and passes `-S` directly to `git commit-tree`; supports shared or per-remote signing keys.
- Timestamps: sets both `GIT_AUTHOR_DATE` and `GIT_COMMITTER_DATE` (`midnight_utc`, `fixed`, `utc`, `real`) and enforces `commitTs >= parentMaxTs + monotonicStepSec`.
- Transport: pins SSH keys with `-F none -i <key> -o IdentitiesOnly=yes`; routes HTTPS via `http.proxy`/`ALL_PROXY` and SSH via internal `_relay` (`ProxyCommand`) speaking RFC 1928 SOCKS5 (`ATYP=0x03`, remote DNS) and HTTP `CONNECT` with fail-closed TCP probing.
- HTTPS tokens: internal `_cred` helper reads `SGIT_AUTH_USER` and `SGIT_AUTH_TOKEN` from process env; tokens never appear in `.git/config` URLs or `argv`.
- Multi-remote mirrors: fans out `ship`, `push`, `erase`, `flatten`, `purge`, and `burn` across all enabled remotes (or `-r a,b`); each remote inherits or overrides `identity`, `signingKey`, `sshKey`, `token`/`tokenEnv`, `branch`, and `network.proxy`. Pre-flight checks run fail-closed across every target before any commit or push.
- Shipping: constructs commits in a temporary `GIT_INDEX_FILE` via `hash-object -w --stdin` (exact scanned bytes), `update-index --cacheinfo`, `write-tree`, and `commit-tree`; non-local and phantom paths are marked `skip-worktree` so no directories are created on disk and `git status` stays clean.
- Scanner: checks blocked filename globs, JPEG EXIF/XMP/IPTC/COM, PNG `eXIf`/`tEXt`/`iTXt`/`zTXt`, PDF info dictionaries, OS home/user/hostname paths, built-in patterns, and `customRegex`.

## Install

```sh
install -m 755 sgit.py /usr/local/bin/sgit
```

Termux:

```sh
cp sgit.py "$PREFIX/bin/sgit"
sed -i "1s|^#!.*|#!$PREFIX/bin/python3|" "$PREFIX/bin/sgit"
chmod +x "$PREFIX/bin/sgit"
```

## Usage

```sh
sgit init --name "alice" --email "alice@example.org" --time-mode midnight_utc --remote-url "https://example.com/org/repo.git"
sgit login --remote-url "https://example.com/org/repo.git"
sgit login --token-env SGIT_PAT --remote-url "https://example.com/org/repo.git"

sgit remote add mirror "https://example.org/org/repo.git" --user "alice" --token-prompt --signing-key "~/.ssh/id_sign" --proxy "socks5h://127.0.0.1:9050"
sgit remote list
sgit remote disable mirror
sgit remote enable mirror
sgit remote remove mirror

sgit ship app.py src/ -m "update"
sgit ship tool.py --into a/b/c -m "add phantom"
sgit ship --map localdir=virtual/v1 -m "map folder"
sgit ship --rm a/b/c/tool.py -m "drop phantom"
sgit ship app.py -r origin -m "single remote"
sgit ship app.py --wipe -m "replace repo"

sgit status
sgit scan app.py docs/
sgit config --add-regex tokenRule='TOK_[0-9a-f]{32}'
sgit push
sgit erase 2
sgit purge secret.txt --unshallow
sgit flatten -m "init"
sgit burn
```

Default `ship` mode is `inject` (`--depth=1` fetch per target remote; appends or overwrites listed paths while preserving unlisted remote files and history). All mutating commands accept `--dry-run` and `-y`.

## Config

Merge order: defaults -> `~/.config/sgit/config.json` -> `.git/sgit.json` -> `remotes.<name>` overrides. Inspect with `sgit config` and edit with `sgit config --set key.path=val`.

## Limits

- POSIX target (Linux, macOS, Termux) with native `git` and OpenSSH; `purge` uses `git filter-branch` shell quoting and does not target Windows `cmd.exe`.
- Force-pushing (`erase`, `flatten`, `purge`, `burn`, `ship --wipe`) updates remote refs, but remote Git servers retain dangling objects until server-side GC and external archivers may snapshot public pushes immediately.
- `burn` overwrites `.git/` files with random bytes before unlinking, which does not guarantee physical erasure on flash/SSD wear-leveling or copy-on-write filesystems.
- `purge` aborts on shallow repos unless `--unshallow` is passed so older remote commits are not skipped.
