
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, ConfigDict


class SecurityEvent(BaseModel):
    """
    Schema for labelled historical security events.
    """

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime

    user_id: str = Field(min_length=1)

    event_type: str = Field(min_length=1)

    resource: str = Field(min_length=1)

    source_ip: str = Field(min_length=1)

    label: Literal[0, 1]


class IncomingSecurityEvent(BaseModel):
    """
    Schema for incoming live security telemetry.
    """

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime

    user_id: str = Field(min_length=1)

    event_type: str = Field(min_length=1)

    resource: str = Field(min_length=1)

    source_ip: str = Field(min_length=1)


class AlertStatusUpdate(BaseModel):
    """
    Schema for alert investigation status updates.
    """

    model_config = ConfigDict(extra="forbid")

    status: Literal[
        "New",
        "Investigating",
        "Resolved"
    ]
