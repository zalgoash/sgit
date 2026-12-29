#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import fnmatch
import getpass
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from urllib.parse import unquote, urlparse

globalConfigPath = Path.home() / ".config" / "sgit" / "config.json"
repoConfigFileName = "sgit.json"

defaultConfig = {
    "identity": {
        "name": "",
        "email": "",
        "sshKey": "",
        "isolateSshConfig": True,
        "sshStrictHostKey": "accept-new",
        "enforceIsolatedIdentity": True,
        "gpgSign": False,
        "signingKey": "",
        "signFormat": "auto",
        "authUser": "x-access-token",
        "token": "",
        "tokenEnv": "",
    },
    "time": {
        "mode": "midnight_utc",
        "fixed": "2020-01-01T00:00:00Z",
        "monotonicStepSec": 1,
    },
    "network": {
        "proxy": "",
        "failClosed": True,
        "probeTimeoutSec": 3.0,
    },
    "scanner": {
        "enabled": True,
        "blockOsIdentity": True,
        "checkBinaryMeta": True,
        "maxScanBytes": 2097152,
        "disabledBuiltinRegex": [],
        "blockedFilenames": [
            ".env",
            ".env.*",
            ".DS_Store",
            "Thumbs.db",
            "desktop.ini",
            "*.pem",
            "*.key",
            "*.p12",
            "*.pfx",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            ".netrc",
            "*.kdbx",
        ],
        "customRegex": {},
    },
    "remotes": {},
}

builtinRegex = {
    "awsKey": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "privateKey": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    "githubToken": r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b",
    "gitlabToken": r"\bglpat-[A-Za-z0-9_-]{20,}\b",
    "slackToken": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    "privateIp": r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b",
    "localFileUri": r"file:///[A-Za-z0-9_./:-]+",
}


def emit(msg: str) -> None:
    sys.stdout.write(f"{msg}\n")
    sys.stdout.flush()


def die(msg: str, code: int = 1) -> None:
    sys.stderr.write(f"err: {msg}\n")
    sys.stderr.flush()
    sys.exit(code)


def confirmAction(label: str, skipConfirm: bool) -> bool:
    if skipConfirm:
        return True
    if not sys.stdin.isatty():
        die("tty required or pass -y")
    sys.stdout.write(f"{label} [y/N]: ")
    sys.stdout.flush()
    ans = sys.stdin.readline().strip().lower()
    return ans in ("y", "yes")


def deepMerge(base: dict, override: dict) -> dict:
    out = {}
    for k, v in base.items():
        if isinstance(v, dict):
            out[k] = deepMerge(v, {})
        elif isinstance(v, list):
            out[k] = list(v)
        else:
            out[k] = v
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deepMerge(out[k], v)
        elif isinstance(v, list):
            out[k] = list(v)
        else:
            out[k] = v
    return out


def loadJsonFile(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        die(f"bad json {path}: {exc}")
    if not isinstance(data, dict):
        die(f"json root must be object: {path}")
    return data


def writeJsonFile(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, indent=2, sort_keys=False) + "\n"
    tmpPath = path.parent / f".{path.name}.tmp.{os.getpid()}"
    tmpPath.write_text(raw, encoding="utf-8")
    try:
        os.chmod(tmpPath, 0o600)
    except OSError:
        pass
    os.replace(tmpPath, path)


def runRawGit(
    args: list[str],
    env: dict[str, str] | None = None,
    stdinData: bytes | None = None,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        args,
        input=stdinData,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        shell=False,
    )
    if check and proc.returncode != 0:
        errTxt = proc.stderr.decode("utf-8", errors="replace").strip()
        die(f"git fail ({proc.returncode}): {errTxt or ' '.join(args)}")
    return proc


def findGitDir(required: bool = True) -> Path | None:
    proc = runRawGit(["git", "rev-parse", "--git-dir"], check=False)
    if proc.returncode != 0:
        errTxt = proc.stderr.decode("utf-8", errors="replace").strip()
        if required:
            die(f"not a git repo: {errTxt}" if errTxt else "not a git repo")
        return None
    raw = proc.stdout.decode("utf-8", errors="replace").strip()
    return Path(raw).resolve()


def findRepoRoot(required: bool = True) -> Path | None:
    proc = runRawGit(["git", "rev-parse", "--show-toplevel"], check=False)
    if proc.returncode != 0:
        if required:
            die("not in git worktree")
        return None
    raw = proc.stdout.decode("utf-8", errors="replace").strip()
    return Path(raw).resolve()


def loadConfig(gitDir: Path | None) -> dict:
    cfg = deepMerge(defaultConfig, {})
    cfg = deepMerge(cfg, loadJsonFile(globalConfigPath))
    if gitDir is not None:
        cfg = deepMerge(cfg, loadJsonFile(gitDir / repoConfigFileName))
    return cfg


def isSshUrl(url: str) -> bool:
    if not url:
        return False
    if url.startswith(("http://", "https://", "file://", "git://")):
        return False
    if url.startswith("ssh://"):
        return True
    if ":" in url and "://" not in url:
        if len(url) >= 2 and url[1] == ":" and url[0].isalpha():
            return False
        return True
    return False


def isHttpUrl(url: str) -> bool:
    return url.startswith(("http://", "https://"))


def resolveAuthToken(cfg: dict) -> tuple[str, str, str]:
    ident = cfg["identity"]
    authUser = str(ident.get("authUser", "x-access-token")).strip() or "x-access-token"
    tokenEnv = str(ident.get("tokenEnv", "")).strip()
    if tokenEnv:
        val = os.environ.get(tokenEnv, "").strip()
        if val:
            return authUser, val, f"env:{tokenEnv}"
        return authUser, "", f"env:{tokenEnv}:unset"
    tokenVal = str(ident.get("token", "")).strip()
    if tokenVal:
        return authUser, tokenVal, "config"
    return authUser, "", "none"


def buildCredHelperCommand() -> str:
    scriptPath = str(Path(__file__).resolve())
    return "!" + " ".join([shlex.quote(sys.executable), shlex.quote(scriptPath), "_cred"])


def resolveSigning(cfg: dict) -> tuple[bool, str, str]:
    ident = cfg["identity"]
    if not ident.get("gpgSign", False):
        return False, "", ""
    key = str(ident.get("signingKey", "")).strip()
    fmt = str(ident.get("signFormat", "auto")).strip().lower() or "auto"
    if fmt == "auto":
        if key.startswith(("key::", "~", "/", "./", "../")) or (key and Path(key).expanduser().is_file()):
            fmt = "ssh"
        else:
            fmt = "openpgp"
    if fmt == "ssh" and key and not key.startswith("key::"):
        key = str(Path(key).expanduser())
    return True, fmt, key


def buildRemoteConfig(cfg: dict, remoteName: str) -> dict:
    remotes = cfg.get("remotes", {})
    entry = remotes.get(remoteName) if isinstance(remotes, dict) else None
    if not isinstance(entry, dict):
        return deepMerge(cfg, {})
    merged = deepMerge(cfg, {})
    rIdent = entry.get("identity")
    if isinstance(rIdent, dict):
        merged["identity"] = deepMerge(merged["identity"], rIdent)
        if str(rIdent.get("token", "")).strip() and "tokenEnv" not in rIdent:
            merged["identity"]["tokenEnv"] = ""
        if str(rIdent.get("tokenEnv", "")).strip() and "token" not in rIdent:
            merged["identity"]["token"] = ""
    rNet = entry.get("network")
    if isinstance(rNet, dict):
        merged["network"] = deepMerge(merged["network"], rNet)
    return merged


def ensureOriginSeeded(rawData: dict, addingName: str) -> None:
    remotes = rawData.get("remotes")
    if not isinstance(remotes, dict):
        remotes = {}
        rawData["remotes"] = remotes
    if remotes or addingName == "origin":
        return
    originProc = runRawGit(["git", "remote", "get-url", "origin"], check=False)
    if originProc.returncode == 0:
        originUrl = originProc.stdout.decode("utf-8", errors="replace").strip()
        if originUrl:
            remotes["origin"] = {"url": originUrl, "enabled": True}


def resolveTargetNames(cfg: dict, remoteArg: str | None) -> list[str]:
    remotes = cfg.get("remotes", {})
    if not isinstance(remotes, dict):
        remotes = {}
    if remoteArg is None or remoteArg.strip() == "all":
        enabled = [k for k, v in remotes.items() if isinstance(v, dict) and v.get("enabled", True)]
        return enabled if enabled else ["origin"]
    names = [x.strip() for x in remoteArg.split(",") if x.strip()]
    if not names:
        die("empty remote list")
    return names


def getRemoteEffectiveBranch(cfg: dict, remoteName: str, defaultBranch: str) -> str:
    remotes = cfg.get("remotes", {})
    if isinstance(remotes, dict) and isinstance(remotes.get(remoteName), dict):
        b = str(remotes[remoteName].get("branch", "")).strip()
        if b:
            return b
    return defaultBranch


def getRemoteEffectiveUrl(cfg: dict, remoteName: str, required: bool = True) -> str:
    remotes = cfg.get("remotes", {})
    cfgUrl = ""
    if isinstance(remotes, dict) and isinstance(remotes.get(remoteName), dict):
        cfgUrl = str(remotes[remoteName].get("url", "")).strip()
    gitUrl = getRemoteUrl(cfg, remoteName, required=False)
    if cfgUrl and not gitUrl:
        runRawGit(["git", "remote", "add", remoteName, cfgUrl], check=True)
        return cfgUrl
    if gitUrl:
        return gitUrl
    if required:
        die(f"missing remote: {remoteName}")
    return ""


def resolveTargets(cfg: dict, remoteArg: str | None, defaultBranch: str, requireNetwork: bool) -> list[tuple[str, dict, str, str]]:
    names = resolveTargetNames(cfg, remoteArg)
    out: list[tuple[str, dict, str, str]] = []
    for rName in names:
        rCfg = buildRemoteConfig(cfg, rName)
        rBranch = getRemoteEffectiveBranch(cfg, rName, defaultBranch)
        rUrl = getRemoteEffectiveUrl(cfg, rName, required=requireNetwork)
        verifyGuard(rCfg, rUrl, requireNetwork=requireNetwork)
        out.append((rName, rCfg, rUrl, rBranch))
    return out


def commitTreeArgs(cfg: dict, treeOid: str, parentCommit: str | None, message: str) -> list[str]:
    args = ["commit-tree", treeOid]
    if parentCommit:
        args.extend(["-p", parentCommit])
    signEnabled, _, _ = resolveSigning(cfg)
    if signEnabled:
        args.append("-S")
    args.extend(["-m", message])
    return args


def pushTargets(targets: list[tuple[str, dict, str, str]], refMap: dict[str, str], force: bool = False, allBranches: bool = False) -> list[str]:
    failures: list[str] = []
    for rName, rCfg, _, rBranch in targets:
        rEnv = buildGitEnv(rCfg)
        if allBranches:
            p1 = runGit(rCfg, ["push", "--force", "--all", rName], env=rEnv, check=False)
            p2 = runGit(rCfg, ["push", "--force", "--tags", rName], env=rEnv, check=False)
            if p1.returncode != 0 or p2.returncode != 0:
                errMsg = (p1.stderr + p2.stderr).decode("utf-8", errors="replace").strip()
                failures.append(f"{rName}: {errMsg}")
            else:
                emit(f"ok {rName} (--all)")
            continue
        srcRef = refMap[rName]
        pArgs = ["push"]
        if force:
            pArgs.append("--force")
        pArgs.extend([rName, f"{srcRef}:refs/heads/{rBranch}"])
        proc = runGit(rCfg, pArgs, env=rEnv, check=False)
        if proc.returncode != 0:
            errMsg = proc.stderr.decode("utf-8", errors="replace").strip()
            failures.append(f"{rName}/{rBranch}: {errMsg}")
        else:
            if not srcRef.startswith("refs/"):
                runGit(rCfg, ["update-ref", f"refs/remotes/{rName}/{rBranch}", srcRef], env=rEnv, check=False)
            emit(f"ok {rName}/{rBranch}")
    return failures


def buildSshCommand(cfg: dict) -> str:
    ident = cfg["identity"]
    net = cfg["network"]
    sshKey = str(ident.get("sshKey", "")).strip()
    proxy = str(net.get("proxy", "")).strip()
    if not sshKey and not proxy:
        return ""
    parts = ["ssh"]
    if sshKey:
        if ident.get("isolateSshConfig", True):
            parts.extend(["-F", "none"])
        parts.extend(["-i", str(Path(sshKey).expanduser()), "-o", "IdentitiesOnly=yes"])
        strictOpt = str(ident.get("sshStrictHostKey", "accept-new")).strip()
        if strictOpt:
            parts.extend(["-o", f"StrictHostKeyChecking={strictOpt}"])
    if proxy:
        scriptPath = str(Path(__file__).resolve())
        relayCmd = " ".join(
            [
                shlex.quote(sys.executable),
                shlex.quote(scriptPath),
                "_relay",
                shlex.quote(proxy),
                "%h",
                "%p",
            ]
        )
        parts.extend(["-o", f"ProxyCommand={relayCmd}"])
    return " ".join(shlex.quote(p) for p in parts)


def buildGitPrefix(cfg: dict) -> list[str]:
    args = ["git"]
    ident = cfg["identity"]
    name = str(ident.get("name", "")).strip()
    email = str(ident.get("email", "")).strip()
    if name:
        args.extend(["-c", f"user.name={name}"])
    if email:
        args.extend(["-c", f"user.email={email}"])
    signEnabled, signFmt, signKey = resolveSigning(cfg)
    if signEnabled:
        args.extend(["-c", "commit.gpgsign=true", "-c", f"gpg.format={signFmt}"])
        if signKey:
            args.extend(["-c", f"user.signingkey={signKey}"])
    else:
        args.extend(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
    _, tokenVal, _ = resolveAuthToken(cfg)
    if ident.get("enforceIsolatedIdentity", True) or tokenVal:
        args.extend(["-c", "credential.helper="])
    if tokenVal:
        args.extend(["-c", f"credential.helper={buildCredHelperCommand()}"])
    proxy = str(cfg["network"].get("proxy", "")).strip()
    if proxy:
        args.extend(["-c", f"http.proxy={proxy}"])
    return args


def buildGitEnv(
    cfg: dict,
    commitTs: int | None = None,
    tzOffset: str = "+0000",
    indexFile: Path | None = None,
    extraEnv: dict[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
    ident = cfg["identity"]
    name = str(ident.get("name", "")).strip()
    email = str(ident.get("email", "")).strip()
    if name:
        env["GIT_AUTHOR_NAME"] = name
        env["GIT_COMMITTER_NAME"] = name
    if email:
        env["GIT_AUTHOR_EMAIL"] = email
        env["GIT_COMMITTER_EMAIL"] = email
    if commitTs is not None:
        dateVal = f"{int(commitTs)} {tzOffset}"
        env["GIT_AUTHOR_DATE"] = dateVal
        env["GIT_COMMITTER_DATE"] = dateVal
    proxy = str(cfg["network"].get("proxy", "")).strip()
    if proxy:
        for k in ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            env[k] = proxy
    sshCmd = buildSshCommand(cfg)
    if sshCmd:
        env["GIT_SSH_COMMAND"] = sshCmd
    authUser, tokenVal, _ = resolveAuthToken(cfg)
    if tokenVal:
        env["SGIT_AUTH_USER"] = authUser
        env["SGIT_AUTH_TOKEN"] = tokenVal
        env["GIT_TERMINAL_PROMPT"] = "0"
    else:
        env.pop("SGIT_AUTH_USER", None)
        env.pop("SGIT_AUTH_TOKEN", None)
    if indexFile is not None:
        env["GIT_INDEX_FILE"] = str(indexFile)
    if extraEnv:
        env.update(extraEnv)
    return env


def runGit(
    cfg: dict,
    gitArgs: list[str],
    env: dict[str, str] | None = None,
    stdinData: bytes | None = None,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    fullArgs = buildGitPrefix(cfg) + gitArgs
    useEnv = env if env is not None else buildGitEnv(cfg)
    return runRawGit(fullArgs, env=useEnv, stdinData=stdinData, cwd=cwd, check=check)


def gitText(
    cfg: dict,
    gitArgs: list[str],
    env: dict[str, str] | None = None,
    stdinData: bytes | None = None,
    check: bool = True,
) -> str:
    proc = runGit(cfg, gitArgs, env=env, stdinData=stdinData, check=check)
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode("utf-8", errors="replace").strip()


def gitLines(
    cfg: dict,
    gitArgs: list[str],
    env: dict[str, str] | None = None,
    check: bool = True,
) -> list[str]:
    txt = gitText(cfg, gitArgs, env=env, check=check)
    if not txt:
        return []
    return txt.splitlines()


def getGlobalGitValue(key: str) -> str:
    proc = runRawGit(["git", "config", "--global", "--get", key], check=False)
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode("utf-8", errors="replace").strip()


def getCurrentBranch(cfg: dict) -> str:
    proc = runGit(cfg, ["symbolic-ref", "--short", "HEAD"], check=False)
    if proc.returncode == 0:
        val = proc.stdout.decode("utf-8", errors="replace").strip()
        if val:
            return val
    die("detached HEAD; checkout a branch")


def getHeadCommit(cfg: dict) -> str | None:
    proc = runGit(cfg, ["rev-parse", "--verify", "HEAD"], check=False)
    if proc.returncode != 0:
        return None
    val = proc.stdout.decode("utf-8", errors="replace").strip()
    return val or None


def getParentMaxTimestamp(cfg: dict, headCommit: str | None) -> int | None:
    if not headCommit:
        return None
    raw = gitText(cfg, ["show", "-s", "--format=%at:%ct", headCommit], check=False)
    if ":" not in raw:
        return None
    aStr, cStr = raw.split(":", 1)
    try:
        return max(int(aStr), int(cStr))
    except ValueError:
        return None


def getHeadTreeEntries(cfg: dict, headCommit: str | None) -> dict[str, tuple[str, str]]:
    if not headCommit:
        return {}
    proc = runGit(cfg, ["ls-tree", "-r", "-z", headCommit], check=True)
    entries: dict[str, tuple[str, str]] = {}
    for rec in proc.stdout.split(b"\x00"):
        if not rec:
            continue
        metaPart, sep, pathPart = rec.partition(b"\t")
        if not sep:
            continue
        fields = metaPart.decode("ascii", errors="replace").split()
        if len(fields) < 3:
            continue
        mode, _, oid = fields[0], fields[1], fields[2]
        entries[pathPart.decode("utf-8", errors="replace")] = (mode, oid)
    return entries


def getRemoteUrl(cfg: dict, remoteName: str, required: bool = True) -> str:
    proc = runGit(cfg, ["remote", "get-url", remoteName], check=False)
    if proc.returncode != 0:
        if required:
            die(f"missing remote: {remoteName}")
        return ""
    return proc.stdout.decode("utf-8", errors="replace").strip()


def fetchRemoteTip(cfg: dict, remoteName: str, branchName: str) -> str | None:
    proc = runGit(cfg, ["ls-remote", "--heads", remoteName, f"refs/heads/{branchName}"], check=True)
    out = proc.stdout.decode("utf-8", errors="replace").strip()
    if not out:
        return None
    remoteSha = out.splitlines()[0].split()[0]
    hasLocal = runGit(cfg, ["cat-file", "-e", remoteSha + "^{commit}"], check=False).returncode == 0
    if not hasLocal:
        runGit(cfg, ["fetch", "--no-tags", "--depth=1", remoteName, f"refs/heads/{branchName}"], check=True)
    return remoteSha


def getLocalIndexEntries(cfg: dict) -> dict[str, tuple[str, str]]:
    proc = runGit(cfg, ["ls-files", "-s", "-z"], check=False)
    if proc.returncode != 0:
        return {}
    entries: dict[str, tuple[str, str]] = {}
    for rec in proc.stdout.split(b"\x00"):
        if not rec:
            continue
        metaPart, sep, pathPart = rec.partition(b"\t")
        if not sep:
            continue
        fields = metaPart.decode("ascii", errors="replace").split()
        if len(fields) < 2:
            continue
        entries[pathPart.decode("utf-8", errors="replace")] = (fields[0], fields[1])
    return entries


def syncIndexEntries(
    cfg: dict,
    baseEnv: dict[str, str],
    repoRoot: Path,
    shipMode: str,
    newCommit: str,
    baseEntries: dict[str, tuple[str, str]],
    stagedRecords: dict[str, tuple[str, str, bytes, Path, bool, str]],
    deleteRecords: list[str],
) -> None:
    if shipMode == "wipe":
        runGit(cfg, ["read-tree", newCommit], env=baseEnv)
        skipPaths = [rp for rp, rec in stagedRecords.items() if rec[4]]
        refreshPaths = [rp for rp, rec in stagedRecords.items() if not rec[4]]
        for idx in range(0, len(skipPaths), 200):
            runGit(cfg, ["update-index", "--skip-worktree", "--"] + skipPaths[idx : idx + 200], env=baseEnv)
        for idx in range(0, len(refreshPaths), 200):
            chunk = refreshPaths[idx : idx + 200]
            runGit(cfg, ["update-index", "--no-skip-worktree", "--"] + chunk, env=baseEnv, check=False)
            runGit(cfg, ["update-index", "--refresh", "-q", "--"] + chunk, env=baseEnv, check=False)
        return
    if shipMode == "inject":
        localIdx = getLocalIndexEntries(cfg)
        indexInfoLines: list[str] = []
        directAdds: list[tuple[str, str, str]] = []
        skipPaths = []
        refreshPaths = []
        for rp, (mode, oid) in baseEntries.items():
            if rp in stagedRecords or rp in deleteRecords:
                continue
            diskExists = os.path.lexists(repoRoot / rp)
            needWrite = (rp not in localIdx) or (not diskExists and localIdx[rp] != (mode, oid))
            if needWrite:
                if "\n" in rp or "\t" in rp or rp[:1] == chr(34):
                    directAdds.append((mode, oid, rp))
                else:
                    indexInfoLines.append(f"{mode} {oid}\t{rp}\n")
                if not diskExists:
                    skipPaths.append(rp)
        for rp, (mode, oid, _, _, isPhantom, _) in stagedRecords.items():
            if "\n" in rp or "\t" in rp or rp[:1] == chr(34):
                directAdds.append((mode, oid, rp))
            else:
                indexInfoLines.append(f"{mode} {oid}\t{rp}\n")
            if isPhantom:
                skipPaths.append(rp)
            else:
                refreshPaths.append(rp)
        if indexInfoLines:
            runGit(cfg, ["update-index", "--index-info"], env=baseEnv, stdinData="".join(indexInfoLines).encode("utf-8"))
        for mode, oid, rp in directAdds:
            runGit(cfg, ["update-index", "--add", "--cacheinfo", f"{mode},{oid},{rp}"], env=baseEnv)
        for idx in range(0, len(skipPaths), 200):
            runGit(cfg, ["update-index", "--skip-worktree", "--"] + skipPaths[idx : idx + 200], env=baseEnv)
        for idx in range(0, len(refreshPaths), 200):
            chunk = refreshPaths[idx : idx + 200]
            runGit(cfg, ["update-index", "--no-skip-worktree", "--"] + chunk, env=baseEnv, check=False)
            runGit(cfg, ["update-index", "--refresh", "-q", "--"] + chunk, env=baseEnv, check=False)
        stalePhantoms = [rp for rp in localIdx if rp not in baseEntries and rp not in stagedRecords and not os.path.lexists(repoRoot / rp)]
        for rp in list(deleteRecords) + stalePhantoms:
            runGit(cfg, ["update-index", "--no-skip-worktree", "--", rp], env=baseEnv, check=False)
            runGit(cfg, ["update-index", "--force-remove", "--", rp], env=baseEnv)
        return
    for rp, (mode, oid, _, _, isPhantom, _) in stagedRecords.items():
        runGit(cfg, ["update-index", "--add", "--cacheinfo", f"{mode},{oid},{rp}"], env=baseEnv)
        if isPhantom:
            runGit(cfg, ["update-index", "--skip-worktree", "--", rp], env=baseEnv)
        else:
            runGit(cfg, ["update-index", "--no-skip-worktree", "--", rp], env=baseEnv, check=False)
            runGit(cfg, ["update-index", "--refresh", "-q", "--", rp], env=baseEnv, check=False)
    for rp in deleteRecords:
        runGit(cfg, ["update-index", "--no-skip-worktree", "--", rp], env=baseEnv, check=False)
        runGit(cfg, ["update-index", "--force-remove", "--", rp], env=baseEnv)


def probeProxy(proxyUrl: str, timeoutSec: float) -> tuple[bool, str]:
    parsed = urlparse(proxyUrl)
    host = parsed.hostname
    port = parsed.port
    if not host or port is None:
        return False, "bad proxy url"
    try:
        sock = socket.create_connection((host, port), timeout=timeoutSec)
        sock.close()
        return True, f"{host}:{port}"
    except OSError as exc:
        return False, f"{host}:{port} ({exc.strerror or exc})"


def verifyGuard(cfg: dict, remoteUrl: str, requireNetwork: bool) -> None:
    ident = cfg["identity"]
    name = str(ident.get("name", "")).strip()
    email = str(ident.get("email", "")).strip()
    if ident.get("enforceIsolatedIdentity", True):
        if not name or not email:
            die("identity unset; run sgit init")
        globalEmail = getGlobalGitValue("user.email")
        globalName = getGlobalGitValue("user.name")
        if globalEmail and globalEmail.lower() == email.lower():
            die("email matches global git config")
        if globalName and globalName.lower() == name.lower():
            die("name matches global git config")
    signEnabled, signFmt, signKey = resolveSigning(cfg)
    if signEnabled:
        if not signKey:
            die("signingKey unset while gpgSign enabled")
        if signFmt == "ssh" and not signKey.startswith("key::") and not Path(signKey).is_file():
            die(f"signingKey missing: {signKey}")
    if requireNetwork:
        if isSshUrl(remoteUrl):
            sshKey = str(ident.get("sshKey", "")).strip()
            if sshKey:
                keyPath = Path(sshKey).expanduser()
                if not keyPath.is_file():
                    die(f"sshKey missing: {keyPath}")
            elif ident.get("enforceIsolatedIdentity", True):
                die("sshKey unset for ssh remote")
        elif isHttpUrl(remoteUrl):
            _, _, tokenSrc = resolveAuthToken(cfg)
            if tokenSrc.endswith(":unset"):
                die(f"token env unset: {tokenSrc}")
        proxy = str(cfg["network"].get("proxy", "")).strip()
        if proxy:
            timeoutSec = float(cfg["network"].get("probeTimeoutSec", 3.0))
            ok, detail = probeProxy(proxy, timeoutSec)
            if not ok and cfg["network"].get("failClosed", True):
                die(f"proxy unreachable: {detail}")


def resolveTimestamp(cfg: dict, parentMaxTs: int | None) -> tuple[int, str, bool]:
    timeCfg = cfg["time"]
    mode = str(timeCfg.get("mode", "midnight_utc")).strip()
    step = max(1, int(timeCfg.get("monotonicStepSec", 1)))
    nowUtc = datetime.now(timezone.utc)
    bumped = False
    if mode == "real":
        localDt = datetime.now().astimezone()
        offSec = int(localDt.utcoffset().total_seconds()) if localDt.utcoffset() else 0
        sign = "+" if offSec >= 0 else "-"
        offAbs = abs(offSec)
        tzOffset = f"{sign}{offAbs // 3600:02d}{(offAbs % 3600) // 60:02d}"
        ts = int(localDt.timestamp())
    elif mode == "utc":
        tzOffset = "+0000"
        ts = int(nowUtc.timestamp())
    elif mode == "midnight_utc":
        tzOffset = "+0000"
        ts = int(datetime(nowUtc.year, nowUtc.month, nowUtc.day, 0, 0, 0, tzinfo=timezone.utc).timestamp())
    elif mode == "fixed":
        tzOffset = "+0000"
        fixedRaw = str(timeCfg.get("fixed", "2020-01-01T00:00:00Z")).strip()
        try:
            parsedDt = datetime.fromisoformat(fixedRaw.replace("Z", "+00:00"))
        except ValueError:
            die(f"bad fixed timestamp: {fixedRaw}")
        if parsedDt.tzinfo is None:
            parsedDt = parsedDt.replace(tzinfo=timezone.utc)
        ts = int(parsedDt.timestamp())
    else:
        die(f"unknown time mode: {mode}")
    if parentMaxTs is not None and ts <= parentMaxTs:
        ts = parentMaxTs + step
        bumped = True
    return ts, tzOffset, bumped


def formatTimestamp(ts: int, tzOffset: str) -> str:
    sign = 1 if tzOffset.startswith("+") else -1
    hh = int(tzOffset[1:3])
    mm = int(tzOffset[3:5])
    offsetSec = sign * (hh * 3600 + mm * 60)
    dt = datetime.fromtimestamp(ts + offsetSec, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + tzOffset


def scanJpegMeta(rawBytes: bytes) -> list[str]:
    hits: list[str] = []
    pos = 2
    n = len(rawBytes)
    while pos + 2 <= n:
        if rawBytes[pos] != 0xFF:
            break
        while pos < n and rawBytes[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        code = rawBytes[pos]
        pos += 1
        if code in (0xD9, 0xDA):
            break
        if (0xD0 <= code <= 0xD7) or code == 0x01:
            continue
        if pos + 2 > n:
            break
        segLen = struct.unpack("!H", rawBytes[pos : pos + 2])[0]
        if segLen < 2 or pos + segLen > n:
            break
        seg = rawBytes[pos + 2 : pos + segLen]
        if code == 0xE1 and (seg.startswith(b"Exif\x00") or b"http://ns.adobe.com/xap" in seg[:64]):
            hits.append("meta:jpeg-exif-xmp")
        elif code == 0xED:
            hits.append("meta:jpeg-iptc")
        elif code == 0xFE:
            hits.append("meta:jpeg-comment")
        pos += segLen
    return sorted(set(hits))


def scanPngMeta(rawBytes: bytes) -> list[str]:
    hits: list[str] = []
    pos = 8
    n = len(rawBytes)
    while pos + 12 <= n:
        chunkLen = struct.unpack("!I", rawBytes[pos : pos + 4])[0]
        chunkType = rawBytes[pos + 4 : pos + 8]
        if chunkType in (b"eXIf", b"tEXt", b"iTXt", b"zTXt"):
            hits.append(f"meta:png-{chunkType.decode('ascii')}")
        if chunkType == b"IEND":
            break
        pos += 12 + chunkLen
    return sorted(set(hits))


def scanPdfMeta(rawBytes: bytes) -> list[str]:
    sample = rawBytes[:262144] + (rawBytes[-65536:] if len(rawBytes) > 262144 else b"")
    if re.search(rb"/(Author|Creator|Producer|CreationDate|ModDate)\s*(\(|<)", sample):
        return ["meta:pdf-info"]
    return []


def compileScanRules(cfg: dict) -> list[tuple[str, re.Pattern]]:
    scanCfg = cfg["scanner"]
    disabled = set(scanCfg.get("disabledBuiltinRegex", []))
    rawRules: dict[str, str] = {}
    for k, pat in builtinRegex.items():
        if k not in disabled:
            rawRules[k] = pat
    custom = scanCfg.get("customRegex", {})
    if isinstance(custom, dict):
        for k, pat in custom.items():
            rawRules[str(k)] = str(pat)
    if scanCfg.get("blockOsIdentity", True):
        homeStr = str(Path.home())
        if homeStr and homeStr not in ("/", "\\"):
            rawRules["osHomePath"] = re.escape(homeStr)
            posixHome = homeStr.replace("\\", "/")
            if posixHome != homeStr:
                rawRules["osHomePosix"] = re.escape(posixHome)
        try:
            userName = getpass.getuser()
        except Exception:
            userName = ""
        if len(userName) >= 2:
            rawRules["osUserPath"] = rf"(?i)(?:/home/|/Users/|\\Users\\){re.escape(userName)}(?:[/\\]|$)"
        try:
            hostName = socket.gethostname()
        except Exception:
            hostName = ""
        if len(hostName) >= 4 and hostName.lower() not in ("localhost", "localhost.localdomain"):
            rawRules["osHostname"] = rf"\b{re.escape(hostName)}\b"
    compiled: list[tuple[str, re.Pattern]] = []
    for name, pat in rawRules.items():
        try:
            compiled.append((name, re.compile(pat)))
        except re.error as exc:
            die(f"bad regex {name}: {exc}")
    return compiled


def scanBytes(labelPath: str, rawBytes: bytes, cfg: dict, compiledRules: list[tuple[str, re.Pattern]]) -> list[str]:
    scanCfg = cfg["scanner"]
    if not scanCfg.get("enabled", True):
        return []
    findings: list[str] = []
    pObj = PurePosixPath(labelPath.replace("\\", "/"))
    baseName = pObj.name
    blockedList = scanCfg.get("blockedFilenames", [])
    for globPat in blockedList:
        if (
            fnmatch.fnmatch(baseName, globPat)
            or fnmatch.fnmatch(baseName.lower(), globPat.lower())
            or fnmatch.fnmatch(str(pObj), globPat)
        ):
            findings.append(f"{labelPath} [blockedName:{globPat}]")
            break
    if scanCfg.get("checkBinaryMeta", True):
        if rawBytes.startswith(b"\xff\xd8"):
            for m in scanJpegMeta(rawBytes):
                findings.append(f"{labelPath} [{m}]")
        elif rawBytes.startswith(b"\x89PNG\r\n\x1a\n"):
            for m in scanPngMeta(rawBytes):
                findings.append(f"{labelPath} [{m}]")
        elif rawBytes.startswith(b"%PDF-"):
            for m in scanPdfMeta(rawBytes):
                findings.append(f"{labelPath} [{m}]")
    if b"\x00" in rawBytes[:8192]:
        return findings
    maxBytes = int(scanCfg.get("maxScanBytes", 2097152))
    text = rawBytes[:maxBytes].decode("utf-8", errors="replace")
    for lineNo, line in enumerate(text.splitlines(), 1):
        for ruleName, pattern in compiledRules:
            if pattern.search(line):
                findings.append(f"{labelPath}:{lineNo} [{ruleName}]")
    return findings


def readTargetPayload(localPath: Path) -> tuple[str, bytes]:
    st = os.lstat(localPath)
    if stat.S_ISLNK(st.st_mode):
        targetStr = os.readlink(localPath)
        return "120000", targetStr.encode("utf-8")
    mode = "100755" if (st.st_mode & stat.S_IXUSR) else "100644"
    return mode, localPath.read_bytes()


def normalizeRepoPath(rawPath: str) -> str:
    cleaned = rawPath.replace("\\", "/").strip("/")
    if not cleaned:
        die("empty repo path")
    parts = cleaned.split("/")
    for seg in parts:
        if seg in ("", ".", "..", ".git"):
            die(f"invalid repo path: {rawPath}")
    return "/".join(parts)


def getRepoRelative(localPath: Path, repoRoot: Path) -> tuple[bool, str]:
    absLocal = Path(os.path.abspath(str(localPath)))
    absRoot = Path(os.path.abspath(str(repoRoot)))
    for rootCandidate in (absRoot, repoRoot.resolve()):
        try:
            rel = absLocal.relative_to(rootCandidate)
            return True, rel.as_posix()
        except ValueError:
            continue
    return False, ""


def filterIgnoredPaths(cfg: dict, relPaths: list[str], repoRoot: Path) -> set[str]:
    if not relPaths:
        return set()
    payload = ("\x00".join(relPaths) + "\x00").encode("utf-8")
    proc = runGit(cfg, ["check-ignore", "--stdin", "-z"], stdinData=payload, cwd=repoRoot, check=False)
    if proc.returncode not in (0, 1):
        errTxt = proc.stderr.decode("utf-8", errors="replace").strip()
        die(f"check-ignore fail: {errTxt}")
    return {p.decode("utf-8", errors="replace") for p in proc.stdout.split(b"\x00") if p}


def walkDirectory(
    dirPath: Path,
    repoRoot: Path,
    targetPrefix: str,
    isPhantom: bool,
    includeIgnored: bool,
    cfg: dict,
) -> list[tuple[str, Path, bool]]:
    candidates: list[tuple[str, Path, str | None]] = []
    for rootStr, dirNames, fileNames in os.walk(dirPath, followlinks=False):
        dirNames[:] = sorted(d for d in dirNames if d != ".git")
        rootPath = Path(rootStr)
        for fn in sorted(fileNames):
            fullPath = rootPath / fn
            relFromDir = fullPath.relative_to(dirPath).as_posix()
            dstRepo = normalizeRepoPath(f"{targetPrefix}/{relFromDir}") if targetPrefix else normalizeRepoPath(relFromDir)
            inRepo, relFromRepo = getRepoRelative(fullPath, repoRoot)
            candidates.append((dstRepo, fullPath, relFromRepo if inRepo else None))
    ignoredSet: set[str] = set()
    if not includeIgnored:
        repoRelList = [c[2] for c in candidates if c[2] is not None]
        if repoRelList:
            ignoredSet = filterIgnoredPaths(cfg, repoRelList, repoRoot)
    out: list[tuple[str, Path, bool]] = []
    for dstRepo, fullPath, relFromRepo in candidates:
        if relFromRepo is not None and relFromRepo in ignoredSet:
            continue
        out.append((dstRepo, fullPath, isPhantom))
    return out


def assertNoPathTreeCollision(repoPaths: list[str]) -> None:
    seenFiles = set(repoPaths)
    for rp in repoPaths:
        parts = rp.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if prefix in seenFiles:
                die(f"path collision: {prefix} vs {rp}")


def clearShallowFile(gitDir: Path) -> None:
    shallowPath = gitDir / "shallow"
    if shallowPath.is_file():
        try:
            shallowPath.unlink()
        except OSError:
            pass


def pruneLocalObjects(cfg: dict) -> None:
    origRefs = gitLines(cfg, ["for-each-ref", "--format=%(refname)", "refs/original/"], check=False)
    for ref in origRefs:
        runGit(cfg, ["update-ref", "-d", ref], check=False)
    runGit(cfg, ["reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"], check=True)
    runGit(cfg, ["gc", "--prune=now", "--aggressive"], check=True)


def overwriteAndRemoveDir(targetDir: Path) -> None:
    for rootStr, dirNames, fileNames in os.walk(targetDir, topdown=False, followlinks=False):
        rootPath = Path(rootStr)
        for fn in fileNames:
            fp = rootPath / fn
            try:
                st = os.lstat(fp)
                if not stat.S_ISLNK(st.st_mode):
                    try:
                        os.chmod(fp, stat.S_IRUSR | stat.S_IWUSR)
                    except OSError:
                        pass
                    size = st.st_size
                    if size > 0:
                        with open(fp, "r+b") as fh:
                            remaining = size
                            while remaining > 0:
                                chunk = min(65536, remaining)
                                fh.write(os.urandom(chunk))
                                remaining -= chunk
                            fh.flush()
                            os.fsync(fh.fileno())
                    randName = rootPath / f".z{os.urandom(8).hex()}"
                    try:
                        os.replace(fp, randName)
                        fp = randName
                    except OSError:
                        pass
                os.unlink(fp)
            except OSError as exc:
                die(f"unlink fail {fp}: {exc}")
        for dn in dirNames:
            dp = rootPath / dn
            try:
                if dp.is_symlink():
                    os.unlink(dp)
                else:
                    os.rmdir(dp)
            except OSError as exc:
                die(f"rmdir fail {dp}: {exc}")
    try:
        os.rmdir(targetDir)
    except OSError as exc:
        die(f"rmdir fail {targetDir}: {exc}")


def recvExact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("eof")
        buf.extend(chunk)
    return bytes(buf)


def writeAllFd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        written += os.write(fd, view[written:])


def pumpFdToSock(fd: int, sock: socket.socket) -> None:
    try:
        while True:
            chunk = os.read(fd, 16384)
            if not chunk:
                break
            sock.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def pumpSockToFd(sock: socket.socket, fd: int) -> None:
    try:
        while True:
            chunk = sock.recv(16384)
            if not chunk:
                break
            writeAllFd(fd, chunk)
    except OSError:
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass


def relayProxy(proxyUrl: str, targetHost: str, targetPort: int) -> None:
    parsed = urlparse(proxyUrl)
    scheme = (parsed.scheme or "").lower()
    proxyHost = parsed.hostname
    proxyPort = parsed.port
    if not proxyHost or proxyPort is None:
        die("bad proxy url")
    proxyUser = unquote(parsed.username) if parsed.username is not None else None
    proxyPass = unquote(parsed.password) if parsed.password is not None else None
    try:
        sock = socket.create_connection((proxyHost, proxyPort), timeout=15.0)
        if scheme in ("socks5", "socks5h"):
            if proxyUser is not None:
                sock.sendall(b"\x05\x02\x00\x02")
            else:
                sock.sendall(b"\x05\x01\x00")
            ver, method = recvExact(sock, 2)
            if ver != 5:
                raise OSError("socks5 bad ver")
            if method == 2:
                if proxyUser is None:
                    raise OSError("socks5 auth req")
                uBytes = proxyUser.encode("utf-8")
                pBytes = (proxyPass or "").encode("utf-8")
                if len(uBytes) > 255 or len(pBytes) > 255:
                    raise OSError("socks5 auth len")
                sock.sendall(b"\x01" + bytes([len(uBytes)]) + uBytes + bytes([len(pBytes)]) + pBytes)
                aVer, aStatus = recvExact(sock, 2)
                if aVer != 1 or aStatus != 0:
                    raise OSError("socks5 auth fail")
            elif method != 0:
                raise OSError("socks5 no method")
            hostBytes = targetHost.encode("idna")
            if len(hostBytes) > 255:
                raise OSError("host too long")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hostBytes)]) + hostBytes + struct.pack("!H", targetPort))
            rVer, rep, _, atyp = recvExact(sock, 4)
            if rVer != 5 or rep != 0:
                raise OSError(f"socks5 rep {rep}")
            if atyp == 1:
                recvExact(sock, 6)
            elif atyp == 3:
                dLen = recvExact(sock, 1)[0]
                recvExact(sock, dLen + 2)
            elif atyp == 4:
                recvExact(sock, 18)
            else:
                raise OSError("socks5 bad atyp")
        elif scheme in ("http", "https"):
            reqLines = [
                f"CONNECT {targetHost}:{targetPort} HTTP/1.1",
                f"Host: {targetHost}:{targetPort}",
            ]
            if proxyUser is not None:
                cred = base64.b64encode(f"{proxyUser}:{proxyPass or ''}".encode("utf-8")).decode("ascii")
                reqLines.append(f"Proxy-Authorization: Basic {cred}")
            sock.sendall(("\r\n".join(reqLines) + "\r\n\r\n").encode("ascii"))
            hdrBuf = bytearray()
            while b"\r\n\r\n" not in hdrBuf:
                b1 = sock.recv(1)
                if not b1:
                    raise OSError("proxy eof")
                hdrBuf.extend(b1)
                if len(hdrBuf) > 16384:
                    raise OSError("proxy hdr overflow")
            statusLine = hdrBuf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            statusParts = statusLine.split()
            if len(statusParts) < 2 or statusParts[1] != "200":
                raise OSError(f"proxy reject: {statusLine}")
        else:
            raise OSError(f"unsupported proxy scheme: {scheme}")
        sock.settimeout(None)
    except OSError as exc:
        die(f"relay fail: {exc}")
    tIn = threading.Thread(target=pumpFdToSock, args=(sys.stdin.fileno(), sock), daemon=True)
    tOut = threading.Thread(target=pumpSockToFd, args=(sock, sys.stdout.fileno()), daemon=True)
    tIn.start()
    tOut.start()
    tOut.join()


def parseConfigValue(rawVal: str):
    low = rawVal.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    try:
        return json.loads(rawVal)
    except json.JSONDecodeError:
        return rawVal


def setNestedValue(obj: dict, dottedKey: str, value) -> None:
    parts = [p for p in dottedKey.split(".") if p]
    if not parts:
        die("empty config key")
    cur = obj
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


def promptField(label: str, defaultVal: str) -> str:
    if not sys.stdin.isatty():
        return defaultVal
    sys.stdout.write(f"{label} [{defaultVal}]: ")
    sys.stdout.flush()
    val = sys.stdin.readline().strip()
    return val if val else defaultVal


def cmdInit(args: argparse.Namespace) -> None:
    if args.isGlobal:
        existing = loadJsonFile(globalConfigPath)
        merged = deepMerge(defaultConfig, existing)
        if args.name is not None:
            merged["identity"]["name"] = args.name
        if args.email is not None:
            merged["identity"]["email"] = args.email
        if args.sshKey is not None:
            merged["identity"]["sshKey"] = args.sshKey
        if args.authUser is not None:
            merged["identity"]["authUser"] = args.authUser
        if args.tokenEnv is not None:
            merged["identity"]["tokenEnv"] = args.tokenEnv
        if args.signingKey is not None:
            merged["identity"]["signingKey"] = args.signingKey
            if args.signingKey.strip():
                merged["identity"]["gpgSign"] = True
        if args.signFormat is not None:
            merged["identity"]["signFormat"] = args.signFormat
        if args.gpgSign:
            merged["identity"]["gpgSign"] = True
        if args.timeMode is not None:
            merged["time"]["mode"] = args.timeMode
        if args.fixedTime is not None:
            merged["time"]["fixed"] = args.fixedTime
        if args.proxy is not None:
            merged["network"]["proxy"] = args.proxy
        writeJsonFile(globalConfigPath, merged)
        emit(f"wrote {globalConfigPath}")
        return
    envC = dict(os.environ)
    if envC.get("LC_ALL") and not envC.get("LC_CTYPE"):
        envC["LC_CTYPE"] = envC["LC_ALL"]
    envC.pop("LC_ALL", None)
    envC["LC_MESSAGES"] = "C"
    pre = runRawGit(["git", "rev-parse", "--git-dir"], env=envC, check=False)
    if pre.returncode == 0:
        gitDir = Path(pre.stdout.decode("utf-8", errors="replace").strip()).resolve()
    else:
        preErr = pre.stderr.decode("utf-8", errors="replace").strip()
        if preErr and "not a git repository" not in preErr.lower():
            die(f"git fail ({pre.returncode}): {preErr}")
        initProc = runRawGit(["git", "init", "-b", args.branch], check=False)
        if initProc.returncode != 0:
            runRawGit(["git", "init"], check=True)
            runRawGit(["git", "symbolic-ref", "HEAD", f"refs/heads/{args.branch}"], check=True)
        gitDir = findGitDir(required=True)
    assert gitDir is not None
    cfgPath = gitDir / repoConfigFileName
    existing = loadConfig(gitDir)
    interactive = not args.nonInteractive and all(
        v is None for v in (args.name, args.email, args.sshKey, args.timeMode, args.proxy)
    )
    nameVal = args.name if args.name is not None else (
        promptField("identity.name", existing["identity"]["name"] or "dev") if interactive else (existing["identity"]["name"] or "dev")
    )
    emailVal = args.email if args.email is not None else (
        promptField("identity.email", existing["identity"]["email"] or "dev@example.org") if interactive else (existing["identity"]["email"] or "dev@example.org")
    )
    sshKeyVal = args.sshKey if args.sshKey is not None else (
        promptField("identity.sshKey", existing["identity"]["sshKey"]) if interactive else existing["identity"]["sshKey"]
    )
    timeModeVal = args.timeMode if args.timeMode is not None else (
        promptField("time.mode (midnight_utc|utc|fixed|real)", existing["time"]["mode"]) if interactive else existing["time"]["mode"]
    )
    proxyVal = args.proxy if args.proxy is not None else (
        promptField("network.proxy", existing["network"]["proxy"]) if interactive else existing["network"]["proxy"]
    )
    repoCfg = loadJsonFile(cfgPath)
    repoCfg = deepMerge(
        repoCfg,
        {
            "identity": {
                "name": nameVal,
                "email": emailVal,
                "sshKey": sshKeyVal,
            },
            "time": {
                "mode": timeModeVal,
            },
            "network": {
                "proxy": proxyVal,
            },
        },
    )
    if args.fixedTime is not None:
        repoCfg["time"]["fixed"] = args.fixedTime
    if args.authUser is not None:
        repoCfg["identity"]["authUser"] = args.authUser
    if args.tokenEnv is not None:
        repoCfg["identity"]["tokenEnv"] = args.tokenEnv
    if args.signingKey is not None:
        repoCfg["identity"]["signingKey"] = args.signingKey
        if args.signingKey.strip():
            repoCfg["identity"]["gpgSign"] = True
    if args.signFormat is not None:
        repoCfg["identity"]["signFormat"] = args.signFormat
    if args.gpgSign:
        repoCfg["identity"]["gpgSign"] = True
    writeJsonFile(cfgPath, repoCfg)
    runRawGit(["git", "config", "--local", "user.name", nameVal], check=True)
    runRawGit(["git", "config", "--local", "user.email", emailVal], check=True)
    runRawGit(["git", "config", "--local", "commit.gpgsign", "false"], check=True)
    if args.remoteUrl:
        hasOrigin = runRawGit(["git", "remote", "get-url", args.remote], check=False).returncode == 0
        if hasOrigin:
            runRawGit(["git", "remote", "set-url", args.remote, args.remoteUrl], check=True)
        else:
            runRawGit(["git", "remote", "add", args.remote, args.remoteUrl], check=True)
    emit(f"initialized {cfgPath}")


def cmdConfig(args: argparse.Namespace) -> None:
    gitDir = None if args.isGlobal else findGitDir(required=False)
    targetPath = globalConfigPath if args.isGlobal else (gitDir / repoConfigFileName if gitDir else globalConfigPath)
    if args.setItems or args.addRegex:
        rawData = loadJsonFile(targetPath)
        for item in args.setItems or []:
            if "=" not in item:
                die(f"bad --set item: {item}")
            k, v = item.split("=", 1)
            setNestedValue(rawData, k.strip(), parseConfigValue(v))
        for item in args.addRegex or []:
            if "=" not in item:
                die(f"bad --add-regex item: {item}")
            k, pat = item.split("=", 1)
            try:
                re.compile(pat)
            except re.error as exc:
                die(f"bad regex {k}: {exc}")
            setNestedValue(rawData, f"scanner.customRegex.{k.strip()}", pat)
        writeJsonFile(targetPath, rawData)
        emit(f"updated {targetPath}")
        return
    cfg = loadConfig(gitDir)
    emit(json.dumps(cfg, indent=2, sort_keys=False))


def cmdStatus(args: argparse.Namespace) -> None:
    gitDir = findGitDir(required=True)
    repoRoot = findRepoRoot(required=True)
    assert gitDir is not None and repoRoot is not None
    cfg = loadConfig(gitDir)
    branch = getCurrentBranch(cfg)
    headCommit = getHeadCommit(cfg)
    commitCount = gitText(cfg, ["rev-list", "--count", "HEAD"], check=False) if headCommit else "0"
    shortHead = headCommit[:10] if headCommit else "unborn"
    parentMaxTs = getParentMaxTimestamp(cfg, headCommit)
    nextTs, tzOff, bumped = resolveTimestamp(cfg, parentMaxTs)
    ident = cfg["identity"]
    porcelain = gitLines(cfg, ["status", "--porcelain"], check=False)
    lsProc = runGit(cfg, ["ls-files", "-v", "-z"], check=False)
    phantomPaths: list[str] = []
    if lsProc.returncode == 0:
        for rec in lsProc.stdout.split(b"\x00"):
            if rec.startswith(b"S "):
                phantomPaths.append(rec[2:].decode("utf-8", errors="replace"))
    cfgMark = "present" if (gitDir / repoConfigFileName).is_file() else "missing"
    shallowTag = ", shallow" if (gitDir / "shallow").is_file() else ""
    bumpTag = ", monotonic-bump" if bumped else ""
    timeModeVal = cfg["time"]["mode"]
    identName = ident.get("name", "")
    identEmail = ident.get("email", "")
    emit(f"repo      : {repoRoot}")
    emit(f"config    : {gitDir / repoConfigFileName} ({cfgMark})")
    emit(f"branch    : {branch} ({shortHead}, {commitCount} commits{shallowTag})")
    emit(f"identity  : {identName} <{identEmail}>")
    emit(f"nextTime  : {formatTimestamp(nextTs, tzOff)} (mode={timeModeVal}{bumpTag})")
    emit(f"dirty     : {len(porcelain)}")
    emit(f"phantom   : {len(phantomPaths)}")
    for pp in sorted(phantomPaths):
        emit(f"  [phantom] {pp}")
    rNames = resolveTargetNames(cfg, args.remote)
    emit(f"remotes   : {len(rNames)}")
    for rName in rNames:
        rCfg = buildRemoteConfig(cfg, rName)
        rUrl = getRemoteEffectiveUrl(cfg, rName, required=False) or "(none)"
        rBranch = getRemoteEffectiveBranch(cfg, rName, branch)
        rIdent = rCfg["identity"]
        rProxy = str(rCfg["network"].get("proxy", "")).strip()
        if rProxy:
            ok, detail = probeProxy(rProxy, float(rCfg["network"].get("probeTimeoutSec", 3.0)))
            pState = "up" if ok else "down"
            proxyDesc = f"{rProxy}[{pState}:{detail}]"
        else:
            proxyDesc = "(none)"
        rSsh = str(rIdent.get("sshKey", "")).strip()
        if rSsh:
            kState = "ok" if Path(rSsh).expanduser().is_file() else "missing"
            sshDesc = f"{rSsh}[{kState}]"
        else:
            sshDesc = "(none)"
        authUser, _, tokSrc = resolveAuthToken(rCfg)
        tokDesc = "(none)" if tokSrc == "none" else f"{tokSrc}({authUser})"
        sOn, sFmt, sKey = resolveSigning(rCfg)
        signDesc = f"{sFmt}:{sKey}" if sOn else "off"
        emit(f"  - {rName} ({rBranch}) -> {rUrl}")
        emit(f"      auth: ssh={sshDesc} token={tokDesc} sign={signDesc} proxy={proxyDesc}")

def cmdScan(args: argparse.Namespace) -> None:
    gitDir = findGitDir(required=False)
    repoRoot = findRepoRoot(required=False)
    cfg = loadConfig(gitDir)
    compiled = compileScanRules(cfg)
    targets: list[tuple[str, bytes]] = []
    if args.paths:
        for raw in args.paths:
            p = Path(raw)
            if not os.path.lexists(p):
                die(f"missing path: {raw}")
            if p.is_dir() and not p.is_symlink():
                for rootStr, dirNames, fileNames in os.walk(p, followlinks=False):
                    dirNames[:] = sorted(d for d in dirNames if d != ".git")
                    rPath = Path(rootStr)
                    for fn in sorted(fileNames):
                        fp = rPath / fn
                        _, rawBytes = readTargetPayload(fp)
                        targets.append((fp.as_posix(), rawBytes))
            else:
                _, rawBytes = readTargetPayload(p)
                targets.append((p.as_posix(), rawBytes))
    else:
        if gitDir is None or repoRoot is None:
            die("provide paths or run inside git repo")
        stagedProc = runGit(cfg, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], check=True)
        stagedPaths = [x.decode("utf-8", errors="replace") for x in stagedProc.stdout.split(b"\x00") if x]
        for sp in stagedPaths:
            blobProc = runGit(cfg, ["show", f":{sp}"], check=True)
            targets.append((sp, blobProc.stdout))
    allFindings: list[str] = []
    for label, payload in targets:
        allFindings.extend(scanBytes(label, payload, cfg, compiled))
    emit(f"scanned {len(targets)} item(s); findings={len(allFindings)}")
    for f in allFindings:
        emit(f"  {f}")
    if allFindings:
        sys.exit(2)


def cmdShip(args: argparse.Namespace) -> None:
    if not args.paths and not args.maps and not args.removals:
        die("specify paths, --map, or --rm")
    if args.wipe and args.localBase:
        die("cannot combine --wipe and --local-base")
    gitDir = findGitDir(required=True)
    repoRoot = findRepoRoot(required=True)
    assert gitDir is not None and repoRoot is not None
    cfg = loadConfig(gitDir)
    branchName = args.branch or getCurrentBranch(cfg)
    shipMode = "wipe" if args.wipe else ("local" if (args.noPush or args.localBase) else "inject")
    if args.noPush:
        verifyGuard(cfg, "", requireNetwork=False)
        targets: list[tuple[str, dict, str, str]] = [("local", cfg, "", branchName)]
    else:
        targets = resolveTargets(cfg, args.remote, branchName, requireNetwork=True)
    remoteBases: dict[str, tuple[str | None, dict[str, tuple[str, str]]]] = {}
    localHead = getHeadCommit(cfg)
    localHeadEntries = getHeadTreeEntries(cfg, localHead) if shipMode == "local" else {}
    for rName, rCfg, _, rBranch in targets:
        if shipMode == "wipe":
            remoteBases[rName] = (None, {})
        elif shipMode == "inject":
            rBase = fetchRemoteTip(rCfg, rName, rBranch)
            remoteBases[rName] = (rBase, getHeadTreeEntries(rCfg, rBase))
        else:
            remoteBases[rName] = (localHead, localHeadEntries)
    primaryName = targets[0][0]
    primaryBase, primaryEntries = remoteBases[primaryName]
    intoPrefix = normalizeRepoPath(args.into) if args.into else ""
    upserts: dict[str, tuple[Path, bool]] = {}
    deletes: set[str] = set()
    for rawTarget in args.paths or []:
        localPath = Path(rawTarget)
        if os.path.lexists(localPath):
            inRepo, relPosix = getRepoRelative(localPath, repoRoot)
            if intoPrefix:
                baseName = localPath.name or Path(os.path.abspath(str(localPath))).name
                targetRepo = normalizeRepoPath(f"{intoPrefix}/{baseName}")
                isPhantom = (not inRepo) or (targetRepo != relPosix)
            else:
                if inRepo:
                    targetRepo = "" if relPosix == "." else normalizeRepoPath(relPosix)
                    isPhantom = False
                else:
                    baseName = localPath.name or Path(os.path.abspath(str(localPath))).name
                    targetRepo = normalizeRepoPath(baseName)
                    isPhantom = True
            if localPath.is_dir() and not localPath.is_symlink():
                walked = walkDirectory(localPath, repoRoot, targetRepo, isPhantom, args.includeIgnored, cfg)
                for dstRepo, fp, ph in walked:
                    upserts[dstRepo] = (fp, ph)
                    deletes.discard(dstRepo)
                if shipMode == "local" and not isPhantom and primaryBase:
                    prefixWithSlash = f"{targetRepo}/" if targetRepo else ""
                    for trackedPath in primaryEntries:
                        if (not prefixWithSlash) or trackedPath.startswith(prefixWithSlash):
                            diskCandidate = repoRoot / trackedPath
                            if not os.path.lexists(diskCandidate):
                                deletes.add(trackedPath)
                                upserts.pop(trackedPath, None)
            else:
                if not targetRepo:
                    die(f"cannot resolve target path: {rawTarget}")
                upserts[targetRepo] = (localPath, isPhantom)
                deletes.discard(targetRepo)
        else:
            if intoPrefix or shipMode == "wipe":
                die(f"missing path: {rawTarget}")
            inRepo, relPosix = getRepoRelative(localPath, repoRoot)
            if not inRepo or relPosix == ".":
                die(f"missing path: {rawTarget}")
            repoPath = normalizeRepoPath(relPosix)
            matched: set[str] = set()
            for _, rEnt in remoteBases.values():
                for pKey in rEnt:
                    if pKey == repoPath or pKey.startswith(f"{repoPath}/"):
                        matched.add(pKey)
            if not matched:
                die(f"missing path: {rawTarget}")
            for pKey in matched:
                deletes.add(pKey)
                upserts.pop(pKey, None)
    for mapItem in args.maps or []:
        if "=" not in mapItem:
            die(f"bad --map syntax (use SRC=DST): {mapItem}")
        srcRaw, dstRaw = mapItem.split("=", 1)
        srcPath = Path(srcRaw)
        if not os.path.lexists(srcPath):
            die(f"missing --map src: {srcRaw}")
        dstRepo = normalizeRepoPath(dstRaw)
        if intoPrefix:
            dstRepo = normalizeRepoPath(f"{intoPrefix}/{dstRepo}")
        inRepo, relPosix = getRepoRelative(srcPath, repoRoot)
        isPhantom = (not inRepo) or (dstRepo != relPosix)
        if srcPath.is_dir() and not srcPath.is_symlink():
            walked = walkDirectory(srcPath, repoRoot, dstRepo, isPhantom, args.includeIgnored, cfg)
            for rp, fp, ph in walked:
                upserts[rp] = (fp, ph)
                deletes.discard(rp)
        else:
            upserts[dstRepo] = (srcPath, isPhantom)
            deletes.discard(dstRepo)
    for rmRaw in args.removals or []:
        rmRepo = normalizeRepoPath(rmRaw)
        if intoPrefix:
            rmRepo = normalizeRepoPath(f"{intoPrefix}/{rmRepo}")
        matchedRm: set[str] = set()
        for _, rEnt in remoteBases.values():
            for pKey in rEnt:
                if pKey == rmRepo or pKey.startswith(f"{rmRepo}/"):
                    matchedRm.add(pKey)
        if not matchedRm:
            die(f"not in base tree: {rmRepo}")
        for pKey in matchedRm:
            deletes.add(pKey)
            upserts.pop(pKey, None)
    compiledRules = [] if args.noScan else compileScanRules(cfg)
    scanFindings: list[str] = []
    payloadCache: dict[str, tuple[str, str, bytes, Path, bool]] = {}
    baseEnv = buildGitEnv(cfg)
    for repoPath in sorted(upserts.keys()):
        localPath, isPhantom = upserts[repoPath]
        mode, rawBytes = readTargetPayload(localPath)
        if not args.noScan:
            scanFindings.extend(scanBytes(repoPath, rawBytes, cfg, compiledRules))
        oid = gitText(cfg, ["hash-object", "--stdin"], env=baseEnv, stdinData=rawBytes)
        payloadCache[repoPath] = (mode, oid, rawBytes, localPath, isPhantom)
    if scanFindings:
        emit(f"scan blocked ({len(scanFindings)} finding(s)):")
        for f in scanFindings:
            emit(f"  {f}")
        sys.exit(2)
    remotePlans: dict[str, tuple[dict[str, tuple[str, str, bytes, Path, bool, str]], list[str]]] = {}
    for rName, _, _, _ in targets:
        _, rEnt = remoteBases[rName]
        finalTreePaths = (set(rEnt.keys()) - deletes) | set(upserts.keys())
        assertNoPathTreeCollision(sorted(finalTreePaths))
        rStaged: dict[str, tuple[str, str, bytes, Path, bool, str]] = {}
        for rp, (mode, oid, rawBytes, localPath, isPhantom) in payloadCache.items():
            prev = rEnt.get(rp)
            if prev == (mode, oid):
                continue
            rStaged[rp] = (mode, oid, rawBytes, localPath, isPhantom, "A" if prev is None else "M")
        rDeletes = sorted(pKey for pKey in deletes if pKey in rEnt)
        remotePlans[rName] = (rStaged, rDeletes)
    activeTargets = [t for t in targets if remotePlans[t[0]][0] or remotePlans[t[0]][1]]
    if not activeTargets:
        emit("noop: no changes")
        return
    modeLabel = "wipe [FORCE]" if shipMode == "wipe" else shipMode
    emit("=== SHIP PREVIEW ===")
    emit(f"mode     : {modeLabel}")
    emit(f"message  : {args.message}")
    emit(f"targets  : {len(activeTargets)}/{len(targets)}")
    for rName, rCfg, rUrl, rBranch in targets:
        rBase, rEnt = remoteBases[rName]
        rStaged, rDeletes = remotePlans[rName]
        rIdent = rCfg["identity"]
        rNameStr = rIdent.get("name", "")
        rEmailStr = rIdent.get("email", "")
        rProxy = str(rCfg["network"].get("proxy", "")).strip() or "(none)"
        _, _, rTok = resolveAuthToken(rCfg)
        rSsh = str(rIdent.get("sshKey", "")).strip() or "(none)"
        sOn, sFmt, _ = resolveSigning(rCfg)
        sDesc = sFmt if sOn else "off"
        bTag = rBase[:10] if rBase else "empty"
        parentMaxTs = getParentMaxTimestamp(rCfg, rBase)
        cTs, tzOff, bumped = resolveTimestamp(rCfg, parentMaxTs)
        bNote = ", monotonic-bump" if bumped else ""
        tMode = rCfg["time"]["mode"]
        uDesc = "local-only" if args.noPush else rUrl
        if not rStaged and not rDeletes:
            emit(f"  - {rName} ({rBranch}) base={bTag} [up-to-date] -> {uDesc}")
            continue
        kept = len(set(rEnt.keys()) - set(rStaged.keys()) - set(rDeletes))
        keepTag = f" keep={kept}" if shipMode == "inject" and kept > 0 else ""
        emit(f"  - {rName} ({rBranch}) base={bTag} chg={len(rStaged) + len(rDeletes)}{keepTag} -> {uDesc}")
        emit(f"      id={rNameStr} <{rEmailStr}> time={formatTimestamp(cTs, tzOff)}({tMode}{bNote})")
        emit(f"      net: proxy={rProxy} ssh={rSsh} token={rTok} sign={sDesc}")
    previewStaged, previewDeletes = remotePlans[activeTargets[0][0]]
    emit(f"changes  : {len(previewStaged) + len(previewDeletes)}")
    for rp in sorted(set(previewStaged.keys()) | set(previewDeletes)):
        if rp in previewStaged:
            _, _, rawBytes, localPath, isPhantom, statusCode = previewStaged[rp]
            tag = f" <- {localPath} [phantom]" if isPhantom else ""
            emit(f"  {statusCode}  {rp} ({len(rawBytes)}B){tag}")
        else:
            emit(f"  D  {rp}")
    if shipMode == "wipe" and not args.noPush:
        emit("warn: wipe replaces remote branch history and deletes unlisted remote files")
    if args.dryRun:
        emit("dry-run: no objects written")
        return
    promptTxt = "commit locally" if args.noPush else ("wipe and force-push" if shipMode == "wipe" else "commit and push")
    if not confirmAction(promptTxt, args.yes):
        emit("aborted")
        return
    writtenOids: dict[str, str] = {}
    for rp, (_, _, rawBytes, _, _) in payloadCache.items():
        if any(rp in remotePlans[t[0]][0] for t in activeTargets):
            writtenOids[rp] = gitText(cfg, ["hash-object", "-w", "--stdin"], env=baseEnv, stdinData=rawBytes)
    groupCommits: dict[tuple, str] = {}
    commitByRemote: dict[str, str] = {}
    for rName, rCfg, _, _ in activeTargets:
        rBase, _ = remoteBases[rName]
        rStaged, rDeletes = remotePlans[rName]
        rIdent = rCfg["identity"]
        gKey = (rBase, rIdent.get("name", ""), rIdent.get("email", ""), resolveSigning(rCfg), tuple(sorted(rStaged.keys())), tuple(rDeletes))
        if gKey in groupCommits:
            commitByRemote[rName] = groupCommits[gKey]
            continue
        parentMaxTs = getParentMaxTimestamp(rCfg, rBase)
        cTs, tzOff, _ = resolveTimestamp(rCfg, parentMaxTs)
        fd, tmpPathStr = tempfile.mkstemp(prefix="sgit-idx-", dir=str(gitDir))
        os.close(fd)
        os.unlink(tmpPathStr)
        tmpIndex = Path(tmpPathStr)
        tmpEnv = buildGitEnv(rCfg, indexFile=tmpIndex)
        try:
            if rBase:
                runGit(rCfg, ["read-tree", rBase], env=tmpEnv)
            for rp, (mode, _, _, _, _, _) in rStaged.items():
                runGit(rCfg, ["update-index", "--add", "--cacheinfo", f"{mode},{writtenOids[rp]},{rp}"], env=tmpEnv)
            for rp in rDeletes:
                runGit(rCfg, ["update-index", "--force-remove", "--", rp], env=tmpEnv)
            treeOid = gitText(rCfg, ["write-tree"], env=tmpEnv)
            cArgs = commitTreeArgs(rCfg, treeOid, rBase, args.message)
            commitEnv = buildGitEnv(rCfg, commitTs=cTs, tzOffset=tzOff)
            newCommit = gitText(rCfg, cArgs, env=commitEnv)
        finally:
            if tmpIndex.exists():
                try:
                    tmpIndex.unlink()
                except OSError:
                    pass
        groupCommits[gKey] = newCommit
        commitByRemote[rName] = newCommit
    failures: list[str] = []
    if not args.noPush:
        failures = pushTargets(activeTargets, commitByRemote, force=(shipMode == "wipe"))
    primaryOk = primaryName in commitByRemote and not any(f.startswith(f"{primaryName}/") for f in failures)
    if primaryOk:
        pCommit = commitByRemote[primaryName]
        runGit(cfg, ["update-ref", f"refs/heads/{branchName}", pCommit], env=baseEnv)
        if shipMode == "wipe":
            clearShallowFile(gitDir)
        pStaged, pDeletes = remotePlans[primaryName]
        syncIndexEntries(cfg, baseEnv, repoRoot, shipMode, pCommit, primaryEntries, pStaged, pDeletes)
    if failures:
        die("; ".join(failures))
    if args.noPush:
        emit(f"committed {commitByRemote[primaryName][:10]} ({branchName}, {shipMode})")
        return
    summary = ", ".join(f"{r}/{b}={commitByRemote[r][:10]}" for r, _, _, b in activeTargets)
    emit(f"shipped {summary} ({shipMode})")

def parseNullNameStatus(raw: bytes) -> list[tuple[str, str]]:
    tokens = [t.decode("utf-8", errors="replace") for t in raw.split(b"\x00") if t]
    out: list[tuple[str, str]] = []
    idx = 0
    while idx + 1 < len(tokens):
        out.append((tokens[idx], tokens[idx + 1]))
        idx += 2
    return out


def cmdPush(args: argparse.Namespace) -> None:
    gitDir = findGitDir(required=True)
    assert gitDir is not None
    cfg = loadConfig(gitDir)
    branchName = args.branch or getCurrentBranch(cfg)
    headCommit = getHeadCommit(cfg)
    if not headCommit:
        die("no commits to push")
    targets = resolveTargets(cfg, args.remote, branchName, requireNetwork=True)
    seenHashes: set[str] = set()
    commitLines: list[str] = []
    anyAhead = False
    primaryTip = ""
    for idx, (rName, _, _, rBranch) in enumerate(targets):
        remoteRef = f"refs/remotes/{rName}/{rBranch}"
        rTip = gitText(cfg, ["rev-parse", "--verify", remoteRef], check=False)
        if idx == 0:
            primaryTip = rTip
        logRange = f"{rTip}..HEAD" if rTip else "HEAD"
        lines = gitLines(cfg, ["log", "--format=%H\t%h\t%an\t%ae\t%cn\t%ce\t%aI\t%s", logRange], check=True)
        if lines:
            anyAhead = True
        for line in lines:
            h = line.split("\t", 1)[0]
            if h not in seenHashes:
                seenHashes.add(h)
                commitLines.append(line)
    if not anyAhead and not args.force:
        emit("noop: up to date")
        return
    ident = cfg["identity"]
    enforceIso = ident.get("enforceIsolatedIdentity", True)
    globalEmail = getGlobalGitValue("user.email").lower() if enforceIso else ""
    globalName = getGlobalGitValue("user.name").lower() if enforceIso else ""
    compiledRules = [] if args.noScan else compileScanRules(cfg)
    findings: list[str] = []
    identityViolations: list[str] = []
    commitSummary: list[str] = []
    for line in commitLines:
        parts = line.split("\t", 7)
        if len(parts) < 8:
            continue
        fullHash, shortHash, aName, aEmail, cName, cEmail, aIso, subj = parts
        commitSummary.append(f"  {shortHash}  {aIso}  {aName} <{aEmail}>  {subj}")
        if enforceIso:
            if globalEmail and (aEmail.lower() == globalEmail or cEmail.lower() == globalEmail):
                identityViolations.append(f"{shortHash} email matches global config")
            if globalName and (aName.lower() == globalName or cName.lower() == globalName):
                identityViolations.append(f"{shortHash} name matches global config")
        if not args.noScan:
            dtProc = runGit(cfg, ["diff-tree", "--no-commit-id", "--name-status", "--no-renames", "-r", "--root", "-z", fullHash])
            for stCode, pathStr in parseNullNameStatus(dtProc.stdout):
                if stCode.startswith(("A", "M", "T")):
                    blobProc = runGit(cfg, ["cat-file", "-p", f"{fullHash}:{pathStr}"], check=False)
                    if blobProc.returncode == 0:
                        for hit in scanBytes(f"{shortHash}:{pathStr}", blobProc.stdout, cfg, compiledRules):
                            findings.append(hit)
    if identityViolations:
        emit("identity check failed:")
        for v in identityViolations:
            emit(f"  {v}")
        sys.exit(2)
    if findings:
        emit(f"scan blocked ({len(findings)} finding(s)):")
        for f in findings:
            emit(f"  {f}")
        sys.exit(2)
    if primaryTip:
        diffProc = runGit(cfg, ["diff", "--name-status", "--no-renames", "-z", primaryTip, "HEAD"])
        changedFiles = parseNullNameStatus(diffProc.stdout)
    else:
        changedFiles = [("A", pKey) for pKey in sorted(getHeadTreeEntries(cfg, headCommit).keys())]
    forceTag = " [FORCE]" if args.force else ""
    emit("=== PUSH PREVIEW ===")
    emit(f"branch   : {branchName}{forceTag}")
    emit(f"targets  : {len(targets)}")
    for rName, rCfg, rUrl, rBranch in targets:
        rProxy = str(rCfg["network"].get("proxy", "")).strip() or "(none)"
        rSsh = str(rCfg["identity"].get("sshKey", "")).strip() or "(none)"
        _, _, rTok = resolveAuthToken(rCfg)
        emit(f"  - {rName} ({rBranch}) -> {rUrl} [proxy={rProxy} ssh={rSsh} token={rTok}]")
    emit(f"commits  : {len(commitSummary)}")
    for cLine in commitSummary:
        emit(cLine)
    emit(f"files    : {len(changedFiles)}")
    for stCode, pathStr in changedFiles:
        emit(f"  {stCode}  {pathStr}")
    if args.dryRun:
        emit("dry-run: push skipped")
        return
    if not confirmAction("push to remote(s)", args.yes):
        emit("aborted")
        return
    fails = pushTargets(targets, {r: f"refs/heads/{branchName}" for r, _, _, _ in targets}, force=args.force)
    if fails:
        die("; ".join(fails))
    emit(f"pushed {headCommit[:10]} -> {len(targets)} target(s)")


def cmdErase(args: argparse.Namespace) -> None:
    if args.count < 1:
        die("count must be >= 1")
    gitDir = findGitDir(required=True)
    assert gitDir is not None
    cfg = loadConfig(gitDir)
    branchName = args.branch or getCurrentBranch(cfg)
    headCommit = getHeadCommit(cfg)
    if not headCommit:
        die("no commits in HEAD")
    targets: list[tuple[str, dict, str, str]] = []
    if args.localOnly:
        verifyGuard(cfg, "", requireNetwork=False)
    else:
        targets = resolveTargets(cfg, args.remote, branchName, requireNetwork=True)
    if (gitDir / "shallow").is_file() and args.unshallow:
        if args.localOnly:
            die("cannot --unshallow with --local-only")
        pName, pCfg, _, _ = targets[0]
        runGit(pCfg, ["fetch", "--no-tags", "--unshallow", pName])
    totalCommits = int(gitText(cfg, ["rev-list", "--count", "HEAD"]))
    if args.count >= totalCommits:
        if (gitDir / "shallow").is_file():
            die(f"shallow repo has only {totalCommits} commit(s); pass --unshallow")
        die(f"count {args.count} >= total {totalCommits}; use flatten or burn")
    dropping = gitLines(cfg, ["log", "-n", str(args.count), "--format=%h  %aI  %s", "HEAD"])
    newTipLine = gitText(cfg, ["show", "-s", "--format=%h  %aI  %s", f"HEAD~{args.count}"])
    targetDesc = "local-only" if args.localOnly else (", ".join(f"{r}/{b}" for r, _, _, b in targets) + " [FORCE]")
    resetDesc = "mixed (keep files)" if args.keepFiles else "hard (discard files)"
    emit("=== ERASE PREVIEW ===")
    emit(f"branch   : {branchName}")
    emit(f"target   : {targetDesc}")
    emit(f"reset    : {resetDesc}")
    emit(f"new HEAD : {newTipLine}")
    emit(f"erasing  : {len(dropping)} commit(s)")
    for line in dropping:
        emit(f"  - {line}")
    if not args.localOnly:
        emit("warn: remote hosts may retain dangling commits in server cache until gc")
    if args.dryRun:
        emit("dry-run: erase skipped")
        return
    if not confirmAction(f"erase last {args.count} commit(s)", args.yes):
        emit("aborted")
        return
    resetFlag = "--mixed" if args.keepFiles else "--hard"
    runGit(cfg, ["reset", resetFlag, f"HEAD~{args.count}"])
    pruneLocalObjects(cfg)
    if not args.localOnly:
        fails = pushTargets(targets, {r: f"refs/heads/{branchName}" for r, _, _, _ in targets}, force=True)
        if fails:
            die("; ".join(fails))
    emit(f"erased {args.count} commit(s); HEAD={getHeadCommit(cfg)[:10]}")


def cmdFlatten(args: argparse.Namespace) -> None:
    gitDir = findGitDir(required=True)
    assert gitDir is not None
    cfg = loadConfig(gitDir)
    branchName = args.branch or getCurrentBranch(cfg)
    headCommit = getHeadCommit(cfg)
    if not headCommit:
        die("no commits in HEAD")
    totalCommits = int(gitText(cfg, ["rev-list", "--count", "HEAD"]))
    targets: list[tuple[str, dict, str, str]] = []
    if args.localOnly:
        verifyGuard(cfg, "", requireNetwork=False)
    else:
        targets = resolveTargets(cfg, args.remote, branchName, requireNetwork=True)
    commitTs, tzOff, _ = resolveTimestamp(cfg, None)
    ident = cfg["identity"]
    iName = ident.get("name", "")
    iEmail = ident.get("email", "")
    tMode = cfg["time"]["mode"]
    targetDesc = "local-only" if args.localOnly else (", ".join(f"{r}/{b}" for r, _, _, b in targets) + " [FORCE]")
    emit("=== FLATTEN PREVIEW ===")
    emit(f"branch   : {branchName} ({totalCommits} commit(s) -> 1 root commit)")
    emit(f"target   : {targetDesc}")
    emit(f"identity : {iName} <{iEmail}>")
    emit(f"time     : {formatTimestamp(commitTs, tzOff)} (mode={tMode})")
    emit(f"message  : {args.message}")
    if not args.localOnly:
        emit("warn: remote hosts may retain prior commits in server cache until gc")
    if args.dryRun:
        emit("dry-run: flatten skipped")
        return
    if not confirmAction("flatten entire branch history", args.yes):
        emit("aborted")
        return
    treeOid = gitText(cfg, ["rev-parse", "HEAD^{tree}"])
    commitEnv = buildGitEnv(cfg, commitTs=commitTs, tzOffset=tzOff)
    newCommit = gitText(cfg, commitTreeArgs(cfg, treeOid, None, args.message), env=commitEnv)
    runGit(cfg, ["update-ref", f"refs/heads/{branchName}", newCommit])
    clearShallowFile(gitDir)
    pruneLocalObjects(cfg)
    if not args.localOnly:
        refMap: dict[str, str] = {}
        for rName, rCfg, _, _ in targets:
            rIdent = rCfg["identity"]
            if (rIdent.get("name", ""), rIdent.get("email", ""), resolveSigning(rCfg)) == (iName, iEmail, resolveSigning(cfg)):
                refMap[rName] = newCommit
            else:
                rEnv = buildGitEnv(rCfg, commitTs=commitTs, tzOffset=tzOff)
                refMap[rName] = gitText(rCfg, commitTreeArgs(rCfg, treeOid, None, args.message), env=rEnv)
        fails = pushTargets(targets, refMap, force=True)
        if fails:
            die("; ".join(fails))
    emit(f"flattened {totalCommits} -> 1 ({newCommit[:10]})")


def cmdPurge(args: argparse.Namespace) -> None:
    if not args.paths:
        die("specify repo paths to purge")
    gitDir = findGitDir(required=True)
    assert gitDir is not None
    cfg = loadConfig(gitDir)
    branchName = args.branch or getCurrentBranch(cfg)
    headCommit = getHeadCommit(cfg)
    if not headCommit:
        die("no commits in HEAD")
    dirtyTracked = gitLines(cfg, ["status", "--porcelain", "--untracked-files=no"], check=True)
    if dirtyTracked:
        die("tracked working tree changes exist; commit or stash first")
    normPaths = [normalizeRepoPath(pKey) for pKey in args.paths]
    targets: list[tuple[str, dict, str, str]] = []
    if args.localOnly:
        verifyGuard(cfg, "", requireNetwork=False)
    else:
        targets = resolveTargets(cfg, args.remote, branchName, requireNetwork=True)
    if (gitDir / "shallow").is_file():
        if args.unshallow:
            if args.localOnly:
                die("cannot --unshallow with --local-only")
            pName, pCfg, _, _ = targets[0]
            runGit(pCfg, ["fetch", "--no-tags", "--unshallow", pName])
        else:
            die("shallow repo; history incomplete for purge (pass --unshallow)")
    revScope = ["--all"] if args.allBranches else [f"refs/heads/{branchName}"]
    affected = gitLines(cfg, ["log", "--format=%h  %aI  %s"] + revScope + ["--"] + normPaths, check=True)
    if not affected:
        emit("noop: paths not found in history")
        return
    scopeDesc = "all branches" if args.allBranches else branchName
    targetDesc = "local-only" if args.localOnly else (", ".join(f"{r}/{b}" for r, _, _, b in targets) + " [FORCE]")
    pathList = ", ".join(normPaths)
    emit("=== PURGE PREVIEW ===")
    emit(f"scope    : {scopeDesc}")
    emit(f"target   : {targetDesc}")
    emit(f"paths    : {pathList}")
    emit(f"affected : {len(affected)} commit(s)")
    for line in affected[:20]:
        emit(f"  - {line}")
    if len(affected) > 20:
        emit(f"  ... (+{len(affected) - 20} more)")
    if not args.localOnly:
        emit("warn: remote hosts may retain purged blobs in server cache until gc")
    if args.dryRun:
        emit("dry-run: purge skipped")
        return
    if not confirmAction("rewrite history and purge paths", args.yes):
        emit("aborted")
        return
    quotedTargets = " ".join(shlex.quote(pKey) for pKey in normPaths)
    indexFilter = f"git rm -rf --cached --ignore-unmatch -- {quotedTargets}"
    fbEnv = buildGitEnv(cfg, extraEnv={"FILTER_BRANCH_SQUELCH_WARNING": "1"})
    runGit(cfg, ["filter-branch", "--force", "--index-filter", indexFilter, "--prune-empty", "--tag-name-filter", "cat", "--"] + revScope, env=fbEnv)
    pruneLocalObjects(cfg)
    if not args.localOnly:
        fails = pushTargets(targets, {r: f"refs/heads/{branchName}" for r, _, _, _ in targets}, force=True, allBranches=args.allBranches)
        if fails:
            die("; ".join(fails))
    emit(f"purged {len(normPaths)} path(s) across {len(affected)} commit(s)")


def cmdBurn(args: argparse.Namespace) -> None:
    if args.localOnly and args.remoteOnly:
        die("cannot combine --local-only and --remote-only")
    gitDir = findGitDir(required=True)
    assert gitDir is not None
    cfg = loadConfig(gitDir)
    branchName = args.branch or getCurrentBranch(cfg)
    targets: list[tuple[str, dict, str, str]] = []
    if args.localOnly:
        verifyGuard(cfg, "", requireNetwork=False)
    else:
        targets = resolveTargets(cfg, args.remote, branchName, requireNetwork=True)
    commitTs, tzOff, _ = resolveTimestamp(cfg, None)
    remoteDesc = "skip (--local-only)" if args.localOnly else (", ".join(f"{r}/{b}" for r, _, _, b in targets) + " -> empty commit [FORCE]")
    localDesc = "skip (--remote-only)" if args.remoteOnly else f"overwrite and delete {gitDir}"
    emit("=== BURN PREVIEW ===")
    emit(f"remote   : {remoteDesc}")
    emit(f"local    : {localDesc}")
    if not args.localOnly:
        emit("warn: remote hosts retain prior objects until server gc")
    if not args.remoteOnly:
        emit("note: ssd/cow wear-leveling may retain prior disk blocks")
    if args.dryRun:
        emit("dry-run: burn skipped")
        return
    if not confirmAction("execute irreversible burn", args.yes):
        emit("aborted")
        return
    if not args.localOnly:
        emptyTree = gitText(cfg, ["mktree"], stdinData=b"")
        refMap: dict[str, str] = {}
        for rName, rCfg, _, _ in targets:
            rEnv = buildGitEnv(rCfg, commitTs=commitTs, tzOffset=tzOff)
            refMap[rName] = gitText(rCfg, commitTreeArgs(rCfg, emptyTree, None, "init"), env=rEnv)
        fails = pushTargets(targets, refMap, force=True)
        if fails:
            die("; ".join(fails))
    if not args.remoteOnly:
        overwriteAndRemoveDir(gitDir)
        emit(f"local removed: {gitDir}")

def cmdRelay(args: argparse.Namespace) -> None:
    relayProxy(args.proxyUrl, args.targetHost, args.targetPort)


def cmdCred(args: argparse.Namespace) -> None:
    _ = sys.stdin.read()
    if args.action != "get":
        return
    token = os.environ.get("SGIT_AUTH_TOKEN", "")
    user = os.environ.get("SGIT_AUTH_USER", "x-access-token")
    if not token:
        return
    sys.stdout.write(f"username={user}\npassword={token}\n")
    sys.stdout.flush()


def cmdLogin(args: argparse.Namespace) -> None:
    gitDir = None if args.isGlobal else findGitDir(required=True)
    targetPath = globalConfigPath if args.isGlobal else (gitDir / repoConfigFileName)
    rawData = loadJsonFile(targetPath)
    remoteName = args.remote.strip() if args.remote else ""
    if remoteName and not args.isGlobal:
        ensureOriginSeeded(rawData, remoteName)
        remotesDict = rawData.setdefault("remotes", {})
        rEntry = remotesDict.get(remoteName)
        if not isinstance(rEntry, dict):
            rEntry = {"enabled": True}
            remotesDict[remoteName] = rEntry
        ident = rEntry.get("identity")
        if not isinstance(ident, dict):
            ident = {}
            rEntry["identity"] = ident
        if args.proxy is not None:
            rNet = rEntry.get("network")
            if not isinstance(rNet, dict):
                rNet = {}
                rEntry["network"] = rNet
            rNet["proxy"] = args.proxy.strip()
        if args.remoteUrl:
            rEntry["url"] = args.remoteUrl.strip()
    else:
        ident = rawData.get("identity")
        if not isinstance(ident, dict):
            ident = {}
            rawData["identity"] = ident
    if args.clear:
        ident["token"] = ""
        ident["tokenEnv"] = ""
        writeJsonFile(targetPath, rawData)
        emit(f"cleared token in {targetPath}")
        return
    if args.authUser is not None:
        ident["authUser"] = args.authUser.strip()
    elif not ident.get("authUser") and not remoteName:
        ident["authUser"] = "x-access-token"
    if args.signingKey is not None:
        ident["signingKey"] = args.signingKey.strip()
        if args.signingKey.strip():
            ident["gpgSign"] = True
    if args.signFormat is not None:
        ident["signFormat"] = args.signFormat
    if args.gpgSign:
        ident["gpgSign"] = True
    if args.tokenEnv is not None:
        ident["tokenEnv"] = args.tokenEnv.strip()
        ident["token"] = ""
    else:
        if not sys.stdin.isatty():
            tokenVal = sys.stdin.readline().strip()
        else:
            tokenVal = getpass.getpass("token: ").strip()
        if not tokenVal:
            die("empty token")
        ident["token"] = tokenVal
        ident["tokenEnv"] = ""
    writeJsonFile(targetPath, rawData)
    if args.remoteUrl and not args.isGlobal:
        rTarget = remoteName or "origin"
        hasRemote = runRawGit(["git", "remote", "get-url", rTarget], check=False).returncode == 0
        if hasRemote:
            runRawGit(["git", "remote", "set-url", rTarget, args.remoteUrl], check=True)
        else:
            runRawGit(["git", "remote", "add", rTarget, args.remoteUrl], check=True)
    scopeTag = f"remote={remoteName}" if remoteName else "default"
    emit(f"saved auth ({scopeTag}) in {targetPath}")


def cmdRemote(args: argparse.Namespace) -> None:
    gitDir = findGitDir(required=True)
    assert gitDir is not None
    cfgPath = gitDir / repoConfigFileName
    action = args.remoteCmd or "list"
    if action == "list":
        cfg = loadConfig(gitDir)
        branch = getCurrentBranch(cfg)
        remotesDict = cfg.get("remotes", {})
        names = list(remotesDict.keys()) if isinstance(remotesDict, dict) and remotesDict else ["origin"]
        for rName in names:
            entry = remotesDict.get(rName, {}) if isinstance(remotesDict, dict) else {}
            en = entry.get("enabled", True) if isinstance(entry, dict) else True
            rCfg = buildRemoteConfig(cfg, rName)
            rUrl = getRemoteEffectiveUrl(cfg, rName, required=False) or "(none)"
            rBranch = getRemoteEffectiveBranch(cfg, rName, branch)
            authUser, _, tokSrc = resolveAuthToken(rCfg)
            rSsh = str(rCfg["identity"].get("sshKey", "")).strip() or "(none)"
            sOn, sFmt, sKey = resolveSigning(rCfg)
            sDesc = f"{sFmt}:{sKey}" if sOn else "off"
            rProxy = str(rCfg["network"].get("proxy", "")).strip() or "(none)"
            enTag = "on" if en else "off"
            emit(f"{rName} [{enTag}] ({rBranch}) -> {rUrl}")
            emit(f"  auth: ssh={rSsh} token={tokSrc}({authUser}) sign={sDesc} proxy={rProxy}")
        return
    rawData = loadJsonFile(cfgPath)
    remotesDict = rawData.get("remotes")
    if not isinstance(remotesDict, dict):
        remotesDict = {}
        rawData["remotes"] = remotesDict
    if action == "add":
        ensureOriginSeeded(rawData, args.name)
        entry = remotesDict.get(args.name)
        if not isinstance(entry, dict):
            entry = {}
            remotesDict[args.name] = entry
        entry["url"] = args.url.strip()
        entry["enabled"] = True
        if args.branch is not None:
            entry["branch"] = args.branch.strip()
        rIdent = entry.get("identity")
        if not isinstance(rIdent, dict):
            rIdent = {}
        if args.authorName is not None:
            rIdent["name"] = args.authorName.strip()
        if args.authorEmail is not None:
            rIdent["email"] = args.authorEmail.strip()
        if args.sshKey is not None:
            rIdent["sshKey"] = args.sshKey.strip()
        if args.authUser is not None:
            rIdent["authUser"] = args.authUser.strip()
        if args.tokenEnv is not None:
            rIdent["tokenEnv"] = args.tokenEnv.strip()
            rIdent["token"] = ""
        if args.tokenPrompt:
            tokVal = (sys.stdin.readline() if not sys.stdin.isatty() else getpass.getpass(f"token ({args.name}): ")).strip()
            if not tokVal:
                die("empty token")
            rIdent["token"] = tokVal
            rIdent["tokenEnv"] = ""
        if args.signingKey is not None:
            rIdent["signingKey"] = args.signingKey.strip()
            if args.signingKey.strip():
                rIdent["gpgSign"] = True
        if args.signFormat is not None:
            rIdent["signFormat"] = args.signFormat
        if args.gpgSign:
            rIdent["gpgSign"] = True
        if rIdent:
            entry["identity"] = rIdent
        if args.proxy is not None:
            rNet = entry.get("network")
            if not isinstance(rNet, dict):
                rNet = {}
            rNet["proxy"] = args.proxy.strip()
            entry["network"] = rNet
        writeJsonFile(cfgPath, rawData)
        hasR = runRawGit(["git", "remote", "get-url", args.name], check=False).returncode == 0
        if hasR:
            runRawGit(["git", "remote", "set-url", args.name, args.url.strip()], check=True)
        else:
            runRawGit(["git", "remote", "add", args.name, args.url.strip()], check=True)
        emit(f"added remote {args.name} -> {args.url.strip()}")
        return
    if action == "remove":
        remotesDict.pop(args.name, None)
        writeJsonFile(cfgPath, rawData)
        runRawGit(["git", "remote", "remove", args.name], check=False)
        emit(f"removed remote {args.name}")
        return
    if action in ("enable", "disable"):
        if args.name not in remotesDict or not isinstance(remotesDict[args.name], dict):
            die(f"unknown remote in config: {args.name}")
        remotesDict[args.name]["enabled"] = (action == "enable")
        writeJsonFile(cfgPath, rawData)
        emit(f"{action}d remote {args.name}")
        return

def buildParser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sgit")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pInit = sub.add_parser("init")
    pInit.add_argument("--global", dest="isGlobal", action="store_true")
    pInit.add_argument("--name")
    pInit.add_argument("--email")
    pInit.add_argument("--ssh-key", dest="sshKey")
    pInit.add_argument("--auth-user", dest="authUser")
    pInit.add_argument("--token-env", dest="tokenEnv")
    pInit.add_argument("--signing-key", dest="signingKey")
    pInit.add_argument("--sign-format", dest="signFormat", choices=["auto", "ssh", "openpgp"])
    pInit.add_argument("--gpg-sign", dest="gpgSign", action="store_true")
    pInit.add_argument("--time-mode", dest="timeMode", choices=["midnight_utc", "utc", "fixed", "real"])
    pInit.add_argument("--fixed-time", dest="fixedTime")
    pInit.add_argument("--proxy")
    pInit.add_argument("--branch", default="main")
    pInit.add_argument("--remote", default="origin")
    pInit.add_argument("--remote-url", dest="remoteUrl")
    pInit.add_argument("--non-interactive", dest="nonInteractive", action="store_true")
    pInit.set_defaults(handler=cmdInit)

    pCfg = sub.add_parser("config")
    pCfg.add_argument("--global", dest="isGlobal", action="store_true")
    pCfg.add_argument("--set", dest="setItems", action="append")
    pCfg.add_argument("--add-regex", dest="addRegex", action="append")
    pCfg.set_defaults(handler=cmdConfig)

    pStatus = sub.add_parser("status")
    pStatus.add_argument("-r", "--remote")
    pStatus.set_defaults(handler=cmdStatus)

    pScan = sub.add_parser("scan")
    pScan.add_argument("paths", nargs="*")
    pScan.set_defaults(handler=cmdScan)

    pShip = sub.add_parser("ship")
    pShip.add_argument("paths", nargs="*")
    pShip.add_argument("--into")
    pShip.add_argument("--map", dest="maps", action="append")
    pShip.add_argument("--rm", dest="removals", action="append")
    pShip.add_argument("-m", "--message", required=True)
    pShip.add_argument("-r", "--remote")
    pShip.add_argument("-b", "--branch")
    pShip.add_argument("--no-push", dest="noPush", action="store_true")
    pShip.add_argument("--wipe", action="store_true")
    pShip.add_argument("--local-base", dest="localBase", action="store_true")
    pShip.add_argument("--no-scan", dest="noScan", action="store_true")
    pShip.add_argument("--include-ignored", dest="includeIgnored", action="store_true")
    pShip.add_argument("-y", "--yes", action="store_true")
    pShip.add_argument("--dry-run", dest="dryRun", action="store_true")
    pShip.set_defaults(handler=cmdShip)

    pPush = sub.add_parser("push")
    pPush.add_argument("-r", "--remote")
    pPush.add_argument("-b", "--branch")
    pPush.add_argument("--force", action="store_true")
    pPush.add_argument("--no-scan", dest="noScan", action="store_true")
    pPush.add_argument("-y", "--yes", action="store_true")
    pPush.add_argument("--dry-run", dest="dryRun", action="store_true")
    pPush.set_defaults(handler=cmdPush)

    pErase = sub.add_parser("erase")
    pErase.add_argument("count", type=int)
    pErase.add_argument("-r", "--remote")
    pErase.add_argument("-b", "--branch")
    pErase.add_argument("--keep-files", dest="keepFiles", action="store_true")
    pErase.add_argument("--unshallow", action="store_true")
    pErase.add_argument("--local-only", dest="localOnly", action="store_true")
    pErase.add_argument("-y", "--yes", action="store_true")
    pErase.add_argument("--dry-run", dest="dryRun", action="store_true")
    pErase.set_defaults(handler=cmdErase)

    pFlatten = sub.add_parser("flatten")
    pFlatten.add_argument("-m", "--message", default="init")
    pFlatten.add_argument("-r", "--remote")
    pFlatten.add_argument("-b", "--branch")
    pFlatten.add_argument("--local-only", dest="localOnly", action="store_true")
    pFlatten.add_argument("-y", "--yes", action="store_true")
    pFlatten.add_argument("--dry-run", dest="dryRun", action="store_true")
    pFlatten.set_defaults(handler=cmdFlatten)

    pPurge = sub.add_parser("purge")
    pPurge.add_argument("paths", nargs="+")
    pPurge.add_argument("-r", "--remote")
    pPurge.add_argument("-b", "--branch")
    pPurge.add_argument("--all-branches", dest="allBranches", action="store_true")
    pPurge.add_argument("--unshallow", action="store_true")
    pPurge.add_argument("--local-only", dest="localOnly", action="store_true")
    pPurge.add_argument("-y", "--yes", action="store_true")
    pPurge.add_argument("--dry-run", dest="dryRun", action="store_true")
    pPurge.set_defaults(handler=cmdPurge)

    pBurn = sub.add_parser("burn")
    pBurn.add_argument("-r", "--remote")
    pBurn.add_argument("-b", "--branch")
    pBurn.add_argument("--local-only", dest="localOnly", action="store_true")
    pBurn.add_argument("--remote-only", dest="remoteOnly", action="store_true")
    pBurn.add_argument("-y", "--yes", action="store_true")
    pBurn.add_argument("--dry-run", dest="dryRun", action="store_true")
    pBurn.set_defaults(handler=cmdBurn)

    pRelay = sub.add_parser("_relay")
    pRelay.add_argument("proxyUrl")
    pRelay.add_argument("targetHost")
    pRelay.add_argument("targetPort", type=int)
    pRelay.set_defaults(handler=cmdRelay)

    pLogin = sub.add_parser("login")
    pLogin.add_argument("--global", dest="isGlobal", action="store_true")
    pLogin.add_argument("-r", "--remote")
    pLogin.add_argument("--user", dest="authUser")
    pLogin.add_argument("--token-env", dest="tokenEnv")
    pLogin.add_argument("--remote-url", dest="remoteUrl")
    pLogin.add_argument("--proxy")
    pLogin.add_argument("--signing-key", dest="signingKey")
    pLogin.add_argument("--sign-format", dest="signFormat", choices=["auto", "ssh", "openpgp"])
    pLogin.add_argument("--gpg-sign", dest="gpgSign", action="store_true")
    pLogin.add_argument("--clear", action="store_true")
    pLogin.set_defaults(handler=cmdLogin)

    pRemote = sub.add_parser("remote")
    rSub = pRemote.add_subparsers(dest="remoteCmd")
    pRemote.set_defaults(handler=cmdRemote, remoteCmd="list")
    pRList = rSub.add_parser("list")
    pRList.set_defaults(handler=cmdRemote)
    pRAdd = rSub.add_parser("add")
    pRAdd.add_argument("name")
    pRAdd.add_argument("url")
    pRAdd.add_argument("-b", "--branch")
    pRAdd.add_argument("--name", dest="authorName")
    pRAdd.add_argument("--email", dest="authorEmail")
    pRAdd.add_argument("--ssh-key", dest="sshKey")
    pRAdd.add_argument("--user", dest="authUser")
    pRAdd.add_argument("--token-env", dest="tokenEnv")
    pRAdd.add_argument("--token-prompt", dest="tokenPrompt", action="store_true")
    pRAdd.add_argument("--signing-key", dest="signingKey")
    pRAdd.add_argument("--sign-format", dest="signFormat", choices=["auto", "ssh", "openpgp"])
    pRAdd.add_argument("--gpg-sign", dest="gpgSign", action="store_true")
    pRAdd.add_argument("--proxy")
    pRAdd.set_defaults(handler=cmdRemote)
    pRRm = rSub.add_parser("remove")
    pRRm.add_argument("name")
    pRRm.set_defaults(handler=cmdRemote)
    pREn = rSub.add_parser("enable")
    pREn.add_argument("name")
    pREn.set_defaults(handler=cmdRemote)
    pRDis = rSub.add_parser("disable")
    pRDis.add_argument("name")
    pRDis.set_defaults(handler=cmdRemote)
    pCred = sub.add_parser("_cred")
    pCred.add_argument("action")
    pCred.set_defaults(handler=cmdCred)

    return parser


def main() -> None:
    parser = buildParser()
    args = parser.parse_args()
    args.handler(args)


if __name__ == "__main__":
    main()
