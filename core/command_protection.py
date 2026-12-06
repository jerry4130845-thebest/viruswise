"""Audit literal download intent from explicitly configured HTTP(S) origins.

This module does not collect evidence, execute commands, or enforce policy.
A match says nothing about network activity, completion, or maliciousness.
An absent match is not a safety verdict.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address
import re
from typing import Iterable, Literal, Optional, Sequence, Tuple


__all__ = ["CommandDecision", "CommandProtection"]

_Status = Literal["disabled", "insufficient_evidence", "unsupported", "no_match", "match"]
_Origin = Tuple[str, str, int]
_POWERSHELL = frozenset({"powershell.exe", "pwsh.exe"})
_SHELLS = _POWERSHELL | {"cmd.exe"}
_MAX_COMMAND = 32767

# Accept a deliberately narrow URL grammar, without relying on a client's
# repair or normalization of ambiguous authorities. Only the origin is compared.
_URL = re.compile(
    r"(https?)://([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?"
    r"(/[a-z0-9._~/-]*)?(\?[a-z0-9._~/?=&+-]+)?",
    re.ASCII | re.IGNORECASE,
)
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_FILE_PART = re.compile(r"[a-z0-9_][a-z0-9_. -]*", re.ASCII | re.IGNORECASE)
_DEVICE = re.compile(r"(?:aux|con|nul|prn|com[0-9]|lpt[0-9])", re.ASCII)

# Match only a single inline command payload with fixed progress suppression,
# a module-qualified cmdlet, named literal values, and basic parsing.
_PS_DOWNLOAD = re.compile(
    r"[ \t]*\$ProgressPreference[ \t]*=[ \t]*'SilentlyContinue'[ \t]*;[ \t]*"
    r"Microsoft\.PowerShell\.Utility\\Invoke-WebRequest[ \t]+"
    r"-UseBasicParsing[ \t]+-Uri[ \t]+'([^']+)'[ \t]+-OutFile[ \t]+'([^']+)'[ \t]*",
    re.ASCII | re.IGNORECASE,
)


@dataclass(frozen=True)
class CommandDecision:
    """Safe to report: only a status and, on a match, a fixed rule ID."""

    status: _Status
    rule_id: Optional[str] = None


def _origin(value: str, *, policy_entry: bool = False) -> Optional[_Origin]:
    if not isinstance(value, str) or len(value) > _MAX_COMMAND:
        return None
    match = _URL.fullmatch(value)
    if match is None:
        return None
    scheme, host, port_text, path, query = match.groups()
    if policy_entry and (path not in (None, "/") or query is not None):
        return None
    scheme, host = scheme.lower(), host.lower()
    labels = host.split(".")
    if not all(_HOST_LABEL.fullmatch(label) for label in labels):
        return None
    # Support ordinary DNS names and canonical dotted IPv4, not alternate
    # numeric forms whose interpretation can differ across HTTP clients.
    if not labels[-1][0].isalpha():
        try:
            if str(IPv4Address(host)) != host:
                return None
        except ValueError:
            return None
    port = int(port_text) if port_text else (443 if scheme == "https" else 80)
    return (scheme, host, port) if port <= 65535 else None


def _is_file_operand(value: str) -> bool:
    """Recognize a plain Windows path operand, not resolved file identity."""
    value = value.replace("/", "\\")
    if re.match(r"[a-zA-Z]:\\", value):
        value = value[3:]
    return all(
        _FILE_PART.fullmatch(part)
        and not part.endswith((" ", "."))
        and not _DEVICE.fullmatch(part.partition(".")[0].rstrip().lower())
        for part in value.split("\\")
    )


def _powershell_download(args: Tuple[str, ...]) -> Optional[_Origin]:
    flags = tuple(arg.lower() for arg in args[:-1])
    if len(flags) != 3 or flags[-1] != "-command":
        return None
    if set(flags[:2]) != {"-noprofile", "-noninteractive"}:
        return None
    match = _PS_DOWNLOAD.fullmatch(args[-1])
    if match is not None and _is_file_operand(match[2]):
        return _origin(match[1])
    return None


def _curl_download(args: Tuple[str, ...]) -> Optional[_Origin]:
    # Observe the child's actual arguments, not a guess from shell source.
    # Require configuration-file loading to be disabled as the first option.
    if len(args) != 5 or args[0] not in {"-q", "--disable"}:
        return None
    if args[1] not in {"-s", "--silent"} or args[2] not in {"-o", "--output"}:
        return None
    return _origin(args[4]) if _is_file_operand(args[3]) else None


class CommandProtection:
    """Static, default-off policy keyed by exact (scheme, host, port).

    Supply an iterable of bare HTTP(S) origins, optionally with a trailing
    slash. A malformed entry rejects the entire policy with a redacted error.
    This is a literal initial URL comparison, not a DNS or redirect check.
    """

    def __init__(self, configured_origins: Iterable[str] = ()) -> None:
        if isinstance(configured_origins, str):
            raise ValueError("Expected an iterable of individual HTTP(S) origins")
        origins = set()
        for value in configured_origins:
            origin = _origin(value, policy_entry=True)
            if origin is None:
                raise ValueError("Invalid configured HTTP(S) origin")
            origins.add(origin)
        self._origins = frozenset(origins)

    def evaluate(
        self,
        executable: Optional[str],
        arguments: Optional[Sequence[str]],
        *,
        image_verified: bool = False,
        verified_parent_shell: Optional[str] = None,
    ) -> CommandDecision:
        """Classify an observation without retaining raw evidence.

        Use the verified image's basename, never argv[0]. Verification must
        establish that the image is the expected executable, not merely that
        it has a familiar name. Bind the complete argv tail (a list or tuple
        excluding argv[0]) and the verified image to the same process instance.
        Do not reconstruct argv from joined command text. For PowerShell use
        one intact inline payload argument.
        For curl, provide a shell basename only if direct parentage and the
        parent's image identity were independently verified. This module
        cannot verify the evidence or the lifetime of either process.
        """
        if not self._origins:
            return CommandDecision("disabled")
        if image_verified is not True or not isinstance(executable, str) or not executable:
            return CommandDecision("insufficient_evidence")
        if not isinstance(arguments, (list, tuple)):
            return CommandDecision("insufficient_evidence")
        if len(arguments) > _MAX_COMMAND or any(
            not isinstance(arg, str) or "\x00" in arg for arg in arguments
        ):
            return CommandDecision("insufficient_evidence")
        if sum(len(arg) + 1 for arg in arguments) > _MAX_COMMAND:
            return CommandDecision("unsupported")

        image = executable.lower()
        args = tuple(arguments)
        if image in _POWERSHELL:
            origin = _powershell_download(args)
            rule_id = "powershell_quiet_literal_download"
        elif image == "curl.exe":
            if not isinstance(verified_parent_shell, str):
                return CommandDecision("insufficient_evidence")
            if verified_parent_shell.lower() not in _SHELLS:
                return CommandDecision("unsupported")
            origin = _curl_download(args)
            rule_id = "shell_child_quiet_literal_download"
        elif image == "cmd.exe":
            # Do not interpret a CMD command string or identify it as the
            # downloader. The separately observed child is evaluated above.
            return CommandDecision("unsupported")
        else:
            return CommandDecision("no_match")

        if origin is None:
            return CommandDecision("unsupported")
        if origin not in self._origins:
            return CommandDecision("no_match")
        return CommandDecision("match", rule_id)
