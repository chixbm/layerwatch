"""Wire formats. Telemetry records are strict: unknown fields and wrong types are rejected."""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StringConstraints,
    TypeAdapter,
    field_validator,
    model_validator,
)

from .util import to_us

Ident = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:{}\-]{0,127}$")]
HostId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$"), AfterValidator(str.lower)
]
Short = Annotated[str, StringConstraints(min_length=1, max_length=512)]
Name = Annotated[str, StringConstraints(max_length=253), AfterValidator(lambda v: v.rstrip(".").lower())]
Count = Annotated[int, Field(ge=0, le=2**53)]
Port = Annotated[int, Field(ge=0, le=65535)]
Attribute = str | int | float | bool | None


class _Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    schema_version: Literal["1"] = "1"
    event_id: Ident
    ts: AwareDatetime
    host_id: HostId
    process_guid: Ident | None = None
    attributes: Annotated[dict[Short, Attribute], Field(max_length=32)] = {}

    def stored(self) -> dict[str, Any]:
        data = self.model_dump(mode="json", exclude_none=True, exclude={"ts"})
        for key in ("not_before", "not_after"):
            if (value := getattr(self, key, None)) is not None:
                data[key] = to_us(value)
        return {**data, "ts": to_us(self.ts)}


class NetworkEvent(_Event):
    layer: Literal["network"]
    dst_ip: IPvAnyAddress
    dst_port: Port
    protocol: Literal["tcp", "udp", "icmp"] = "tcp"
    bytes_out: Count = 0
    bytes_in: Count = 0
    duration_ms: Count = 0


class TlsEvent(_Event):
    layer: Literal["tls"]
    dst_ip: IPvAnyAddress
    dst_port: Port = 443
    server_name: Name | None = None
    tls_version: Short | None = None
    client_fingerprint: Short | None = Field(None, description="JA3 or JA4")
    cert_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{64}$")] | None = None
    issuer: Short | None = None
    subject: Short | None = None
    self_signed: bool | None = None
    validation_ok: bool | None = None
    not_before: AwareDatetime | None = None
    not_after: AwareDatetime | None = None


class DnsEvent(_Event):
    layer: Literal["dns"]
    qname: Annotated[Name, StringConstraints(min_length=1)]
    qtype: Annotated[str, StringConstraints(pattern=r"^[A-Z0-9]{1,10}$")] = "A"
    rcode: Annotated[str, StringConstraints(pattern=r"^[A-Z]{1,16}$")] = "NOERROR"
    answers: Annotated[list[IPvAnyAddress], Field(max_length=64)] = []


class HostEvent(_Event):
    layer: Literal["host"]
    pid: Count
    ppid: Count | None = None
    parent_process_guid: Ident | None = None
    image: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    parent_image: Annotated[str, StringConstraints(max_length=1024)] | None = None
    command_line: Annotated[str, StringConstraints(max_length=8192)] | None = None
    user: Short | None = None
    signed: bool | None = None
    image_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{64}$")] | None = None


TelemetryEvent = Annotated[NetworkEvent | TlsEvent | DnsEvent | HostEvent, Field(discriminator="layer")]
EVENT_ADAPTER: TypeAdapter[TelemetryEvent] = TypeAdapter(TelemetryEvent)
KNOWN_FIELDS = {f for m in (NetworkEvent, TlsEvent, DnsEvent, HostEvent) for f in m.model_fields}


class _AccountEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    schema_version: Literal["1"] = "1"
    event_id: Ident
    ts: AwareDatetime
    account_id: Annotated[Ident, Field(description="Use an opaque id, not a name or email")]


Permille = Annotated[int, Field(ge=0, le=1000)]


class AccessEvent(_AccountEvent):
    kind: Literal["signup", "login"]
    ip: IPvAnyAddress
    network_type: Literal[
        "residential", "mobile", "business", "hosting", "vpn", "proxy", "tor", "unknown"
    ] = "unknown"
    device_id: Short | None = None
    latitude: Annotated[float, Field(ge=-90, le=90)] | None = None
    longitude: Annotated[float, Field(ge=-180, le=180)] | None = None


class IdentityEvent(_AccountEvent):
    kind: Literal["identity"]
    payout: Short | None = None
    document: Short | None = None
    phone: Short | None = None
    email: Short | None = None


class WorkEvent(_AccountEvent):
    kind: Literal["work"]
    task_id: Ident
    seconds_spent: Count
    expected_seconds: Count | None = None
    quality_permille: Permille | None = None
    pasted_permille: Permille | None = None
    answer: Annotated[str, StringConstraints(max_length=8192)] | None = None


ACCOUNT_ADAPTER: TypeAdapter[AccessEvent | IdentityEvent | WorkEvent] = TypeAdapter(
    Annotated[AccessEvent | IdentityEvent | WorkEvent, Field(discriminator="kind")]
)

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
Scope = Literal["ingest", "read", "admin"]


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IngestResult(BaseModel):
    request_id: str
    received: int
    accepted: int
    duplicates: int = Field(description="Records already stored with identical content")
    quarantined: int
    windows_queued: int


class AccountIngestResult(BaseModel):
    request_id: str
    received: int
    accepted: int
    duplicates: int
    quarantined: int
    accounts_queued: int


class CaseReview(_Request):
    decision: Literal["confirmed", "dismissed"]
    note: Annotated[str, StringConstraints(min_length=10, max_length=1000)]


class KeyCreate(_Request):
    name: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    scopes: Annotated[list[Scope], Field(min_length=1, max_length=3)]
    expires_in_days: Annotated[int, Field(ge=1, le=365)] = 90


class KeyRotate(_Request):
    grace_hours: Annotated[int, Field(ge=0, le=168)] = 24
    expires_in_days: Annotated[int, Field(ge=1, le=365)] = 90


class SuppressionCreate(_Request):
    name: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    reason: Annotated[str, StringConstraints(min_length=10, max_length=1000)]
    host_pattern: Annotated[str, StringConstraints(pattern=r"^[a-z0-9._:\-*]{1,128}$")] | None = None
    entity_pattern: (
        Annotated[str, StringConstraints(pattern=r"^(ip|domain|proc):[A-Za-z0-9._:{}\-*]{1,253}$")] | None
    ) = None
    rule_codes: (
        Annotated[
            list[Annotated[str, StringConstraints(pattern=r"^[A-Z0-9_]{3,64}$")]],
            Field(min_length=1, max_length=20),
        ]
        | None
    ) = None
    max_severity: Severity = "high"
    expires_in_days: Annotated[int, Field(ge=1, le=365)] = 30

    @model_validator(mode="after")
    def _is_specific(self) -> "SuppressionCreate":
        patterns = [p for p in (self.host_pattern, self.entity_pattern) if p]
        if self.rule_codes is None and not any(p.split(":")[-1].strip("*.") for p in patterns):
            raise ValueError("a suppression needs a specific host_pattern, entity_pattern or rule_codes")
        return self


class ExportRequest(_Request):
    start: AwareDatetime
    end: AwareDatetime

    @field_validator("end")
    @classmethod
    def _ordered(cls, end: datetime, info: Any) -> datetime:
        if "start" in info.data and end <= info.data["start"]:
            raise ValueError("end must be after start")
        return end
