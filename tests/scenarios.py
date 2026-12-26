"""Synthetic telemetry. Addresses are documentation or lab values; nothing here is live."""

import random

from layerwatch.detection.baseline import BUCKET_US
from layerwatch.util import US, iso, now_us

C2 = "45.77.1.2"


def start_time(hours_ago=3):
    now = now_us()
    return now - now % BUCKET_US - hours_ago * 6 * BUCKET_US


def event(layer, index, ts, host="ws-1", **fields):
    return {"layer": layer, "event_id": f"{host}-{layer}-{index}", "ts": iso(ts), "host_id": host, **fields}


def intrusion(start, host="ws-1", minutes=10, seed=7):
    """Office document -> encoded PowerShell -> DNS -> self-signed TLS -> 30 s beacon."""
    rng = random.Random(seed)
    guid = f"{host}-ps"
    out = [
        event(
            "host",
            1,
            start + US,
            host,
            pid=410,
            ppid=300,
            process_guid=guid,
            parent_process_guid=f"{host}-word",
            image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            parent_image=r"C:\Program Files\Microsoft Office\WINWORD.EXE",
            command_line="powershell.exe -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA",
        ),
        event(
            "dns", 1, start + 2 * US, host, qname="cdn.update-check.example", answers=[C2], process_guid=guid
        ),
    ]
    for i in range(minutes * 2):
        ts = start + (5 + i * 30) * US + rng.randrange(-2 * US, 2 * US)
        out.append(
            event(
                "network",
                i,
                ts,
                host,
                dst_ip=C2,
                dst_port=443,
                bytes_out=512,
                bytes_in=300,
                process_guid=guid,
            )
        )
        out.append(
            event(
                "tls",
                i,
                ts,
                host,
                dst_ip=C2,
                dst_port=443,
                server_name="cdn.update-check.example",
                self_signed=True,
                issuer="CN=localhost",
                process_guid=guid,
            )
        )
    return out


def browsing(start, host="ws-1", minutes=60, seed=11):
    rng = random.Random(seed)
    out = []
    for i in range(minutes * 6):
        ts, site = start + rng.randrange(minutes * 60 * US), rng.randrange(40)
        ip = f"93.184.{site}.10"
        out.append(
            event(
                "dns",
                f"b{seed}-{i}",
                ts,
                host,
                qname=f"www.site{site}.com",
                answers=[ip],
                process_guid="chrome",
            )
        )
        out.append(
            event(
                "network",
                f"b{seed}-{i}",
                ts + 1000,
                host,
                dst_ip=ip,
                dst_port=443,
                bytes_out=rng.randrange(500, 9000),
                bytes_in=rng.randrange(9000, 900000),
                process_guid="chrome",
            )
        )
        out.append(
            event(
                "tls",
                f"b{seed}-{i}",
                ts + 2000,
                host,
                dst_ip=ip,
                server_name=f"www.site{site}.com",
                self_signed=False,
                validation_ok=True,
                process_guid="chrome",
            )
        )
    return out
