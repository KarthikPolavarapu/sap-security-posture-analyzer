"""Stateful detectors for SAP audit and authorization telemetry."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from typing import Iterator

from sap_security_analyzer.model.entities import SecurityEvent
from sap_security_analyzer.parsers.data_store import DataStore


class _BaseBehaviorDetector:
    def __init__(self, data_store: DataStore, params: dict, config: dict) -> None:
        self.data_store = data_store
        self.params = params
        self.config = config

    def events(self) -> list[SecurityEvent]:
        return sorted(self.data_store.security_events(), key=lambda event: event.timestamp)


class FailedLoginThenSuccessDetector(_BaseBehaviorDetector):
    """Detect credential guessing followed by a successful login."""

    def detect(self) -> Iterator[tuple[SecurityEvent, dict]]:
        threshold = int(self.config.get("failure_threshold", self.params.get("failure_threshold", 5)))
        window = timedelta(minutes=int(self.config.get("window_minutes", 15)))
        failures: dict[str, list[SecurityEvent]] = defaultdict(list)
        emitted: set[tuple[str, str]] = set()
        for event in self.events():
            event_type = event.event_type.upper()
            if "LOGIN" not in event_type and "LOGON" not in event_type:
                continue
            key = event.user_id or event.source_ip
            if not key:
                continue
            failures[key] = [item for item in failures[key] if event.timestamp - item.timestamp <= window]
            if event.is_failure:
                failures[key].append(event)
                continue
            if event.is_success and len(failures[key]) >= threshold:
                marker = (key, event.timestamp.isoformat())
                if marker in emitted:
                    continue
                emitted.add(marker)
                attempts = failures[key]
                yield event, {
                    "user_id": event.user_id,
                    "source_ip": event.source_ip,
                    "failed_attempts": len(attempts),
                    "window_minutes": int(window.total_seconds() // 60),
                    "first_failure": attempts[0].timestamp.isoformat(),
                    "success_timestamp": event.timestamp.isoformat(),
                    "event_ids": [item.event_id for item in [*attempts, event]],
                }
                failures[key].clear()


class PrivilegedAfterHoursDetector(_BaseBehaviorDetector):
    """Detect successful privileged transaction use outside configured hours."""

    DEFAULT_PRIVILEGED = {
        "SU01", "SU10", "PFCG", "SE16", "SE16N", "SM59", "STMS", "SE38",
        "SA38", "SE80", "SCC4", "RZ10", "RZ11", "SM20", "SM21", "SNOTE",
    }

    def detect(self) -> Iterator[tuple[SecurityEvent, dict]]:
        privileged = {
            str(value).upper()
            for value in self.config.get("privileged_transactions", self.DEFAULT_PRIVILEGED)
        }
        start_hour = int(self.config.get("business_start_hour", 7))
        end_hour = int(self.config.get("business_end_hour", 20))
        timezone_name = str(self.config.get("business_timezone", "UTC"))
        try:
            business_timezone = ZoneInfo(timezone_name)
        except ZoneInfoNotFoundError:
            business_timezone = timezone.utc
            timezone_name = "UTC"
        for event in self.events():
            if not event.is_success or event.transaction.upper() not in privileged:
                continue
            local_time = event.timestamp.astimezone(business_timezone)
            local_hour = local_time.hour
            if start_hour <= local_hour < end_hour:
                continue
            yield event, {
                "user_id": event.user_id,
                "transaction": event.transaction,
                "source_ip": event.source_ip,
                "event_timestamp": event.timestamp.isoformat(),
                "observed_local_time": local_time.isoformat(),
                "business_timezone": timezone_name,
                "business_hours": f"{start_hour:02d}:00-{end_hour:02d}:00",
                "event_id": event.event_id,
            }


class LockedOrDormantAccountActivityDetector(_BaseBehaviorDetector):
    """Detect successful activity by locked or long-inactive identities."""

    def detect(self) -> Iterator[tuple[SecurityEvent, dict]]:
        dormant_days = int(self.config.get("dormancy_days", 90))
        seen: set[tuple[str, str]] = set()
        for event in self.events():
            if not event.user_id or not event.is_success:
                continue
            user = self.data_store.user(event.user_id)
            if user is None:
                continue
            reasons = []
            days_since_login = None
            if user.is_locked:
                reasons.append("account_locked")
            if user.last_login is not None:
                event_utc = event.timestamp.astimezone(timezone.utc)
                login_time = user.last_login
                if login_time.tzinfo is None:
                    login_time = login_time.replace(tzinfo=timezone.utc)
                else:
                    login_time = login_time.astimezone(timezone.utc)
                days_since_login = (event_utc - login_time).days
                if days_since_login >= dormant_days:
                    reasons.append("dormant_account")
            if not reasons:
                continue
            marker = (event.user_id, ",".join(reasons))
            if marker in seen:
                continue
            seen.add(marker)
            yield event, {
                "user_id": event.user_id,
                "reasons": reasons,
                "days_since_recorded_login": days_since_login,
                "transaction": event.transaction,
                "event_type": event.event_type,
                "event_timestamp": event.timestamp.isoformat(),
                "source_ip": event.source_ip,
                "event_id": event.event_id,
            }


class PrivilegeChangeThenUseDetector(_BaseBehaviorDetector):
    """Detect a role/privilege change followed quickly by privileged execution."""

    def detect(self) -> Iterator[tuple[SecurityEvent, dict]]:
        window = timedelta(minutes=int(self.config.get("window_minutes", 60)))
        privileged = {
            str(value).upper()
            for value in self.config.get(
                "privileged_transactions",
                PrivilegedAfterHoursDetector.DEFAULT_PRIVILEGED,
            )
        }
        changes: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in self.events():
            event_type = event.event_type.upper()
            if any(token in event_type for token in ("ROLE_ASSIGN", "ROLE_CHANGE", "PRIVILEGE_CHANGE")):
                target = event.object_name or event.user_id
                if target:
                    changes[target].append(event)
                continue
            if not event.is_success or event.transaction.upper() not in privileged:
                continue
            candidates = [
                item for item in changes.get(event.user_id, [])
                if timedelta(0) <= event.timestamp - item.timestamp <= window
            ]
            if not candidates:
                continue
            change = candidates[-1]
            yield event, {
                "user_id": event.user_id,
                "transaction": event.transaction,
                "role_or_privilege": change.message or change.object_name,
                "change_timestamp": change.timestamp.isoformat(),
                "use_timestamp": event.timestamp.isoformat(),
                "minutes_between": round((event.timestamp - change.timestamp).total_seconds() / 60, 1),
                "change_event_id": change.event_id,
                "use_event_id": event.event_id,
                "source_ip": event.source_ip,
            }
