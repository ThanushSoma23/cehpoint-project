"""Read-only check_ip_reputation investigation tool."""

import ipaddress
import json
from pathlib import Path
from typing import Any

from app.agent.tools.schemas import CheckIpReputationInput, CheckIpReputationOutput
from app.config import settings

_VALID_VERDICTS = frozenset({"known_bad", "known_good", "unknown"})


def _match_indicator(target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address, indicator: str) -> bool:
    try:
        if "/" in indicator:
            network = ipaddress.ip_network(indicator, strict=False)
            return target_ip in network
        return target_ip == ipaddress.ip_address(indicator)
    except ValueError:
        return False


def _scan_reputation_file(
    path: Path,
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> CheckIpReputationOutput | None:
    try:
        payload: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None

    if isinstance(payload, dict):
        for indicator, entry in payload.items():
            if not isinstance(indicator, str) or not isinstance(entry, dict):
                continue
            if _match_indicator(target_ip, indicator.strip()):
                verdict = str(entry.get("verdict", "unknown")).strip().lower()
                if verdict not in _VALID_VERDICTS:
                    verdict = "unknown"
                reason = str(entry.get("reason", f"Matched local reputation entry {indicator}.")).strip()
                source = str(entry.get("source", f"local_file:{path.name}")).strip()
                return CheckIpReputationOutput(
                    ip_address=str(target_ip),
                    verdict=verdict,  # type: ignore[arg-type]
                    reason=reason,
                    source=source,
                )
    elif isinstance(payload, list):
        for entry in payload:
            if not isinstance(entry, dict):
                continue
            indicator = entry.get("indicator") or entry.get("ip") or entry.get("cidr")
            if not isinstance(indicator, str):
                continue
            if _match_indicator(target_ip, indicator.strip()):
                verdict = str(entry.get("verdict", "unknown")).strip().lower()
                if verdict not in _VALID_VERDICTS:
                    verdict = "unknown"
                reason = str(entry.get("reason", f"Matched local reputation entry {indicator}.")).strip()
                source = str(entry.get("source", f"local_file:{path.name}")).strip()
                return CheckIpReputationOutput(
                    ip_address=str(target_ip),
                    verdict=verdict,  # type: ignore[arg-type]
                    reason=reason,
                    source=source,
                )

    return None


def run_check_ip_reputation(
    params: CheckIpReputationInput,
    reputation_dir: Path | None = None,
) -> CheckIpReputationOutput:
    """Check local static reputation datasets; return 'unknown' if no reliable dataset exists."""
    target_dir = reputation_dir if reputation_dir is not None else settings.reputation_data_dir
    target_ip = ipaddress.ip_address(params.ip_address)

    dataset_files: list[Path] = []
    if target_dir.is_dir():
        dataset_files = sorted(
            path for path in target_dir.iterdir() if path.is_file() and path.suffix.lower() == ".json"
        )

    for dataset_file in dataset_files:
        matched = _scan_reputation_file(dataset_file, target_ip)
        if matched is not None:
            return matched

    if not dataset_files:
        return CheckIpReputationOutput(
            ip_address=str(target_ip),
            verdict="unknown",
            reason=(
                f"No reliable local IP reputation dataset is configured; reputation for "
                f"{target_ip} cannot be determined without external intelligence."
            ),
            source="local_reputation_store (no dataset configured)",
        )

    return CheckIpReputationOutput(
        ip_address=str(target_ip),
        verdict="unknown",
        reason=f"IP {target_ip} was not present in configured local reputation datasets.",
        source=f"local_reputation_store ({', '.join(p.name for p in dataset_files)})",
    )
