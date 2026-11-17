"""Parsers and validators for API request values.

These turn raw JSON and form values into checked Python values, and abort the
request with 400 Bad Request when a value is invalid. They hold no state and
were moved out of router.py, which still imports them under the same names.
"""
import ipaddress
import re
from http.client import BAD_REQUEST
from typing import Any, Dict, List, Optional

from flask import abort, request

from arpvpn.common.models.tenant import Invitation, Tenant
from arpvpn.common.models.user import User
from arpvpn.core.config.web import config as web_config
from arpvpn.web.api_schema import ApiSchemaValidationError, get_api_request_schema
from arpvpn.web.validators import is_valid_tls_server_name

EMAIL_ADDRESS_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def parse_json_payload(allow_empty: bool = False) -> Dict[str, Any]:
    payload = request.get_json(silent=True)
    if payload is None and allow_empty:
        payload = {}
    if not isinstance(payload, dict):
        abort(BAD_REQUEST, "Invalid payload.")
    endpoint_name = str(request.endpoint or "").rsplit(".", 1)[-1]
    schema = get_api_request_schema(endpoint_name)
    if schema is not None:
        try:
            payload = schema.validate(payload)
        except ApiSchemaValidationError as exc:
            abort(BAD_REQUEST, str(exc))
    return payload


def parse_tls_mode(mode_value: Any) -> str:
    mode = str(mode_value or "").strip()
    if not mode:
        abort(BAD_REQUEST, "TLS mode is required.")
    if mode not in web_config.TLS_MODES:
        abort(BAD_REQUEST, "Unknown TLS mode.")
    return mode


def parse_tls_server_name(
    value: Any,
    *,
    allow_ipv4: bool,
    allow_localhost: bool,
    field_name: str = "server_name",
) -> str:
    server_name = str(value or "").strip()
    if not server_name:
        abort(BAD_REQUEST, f"{field_name} is required.")
    if not is_valid_tls_server_name(server_name, allow_ipv4=allow_ipv4, allow_localhost=allow_localhost):
        if allow_ipv4:
            abort(
                BAD_REQUEST,
                f"{field_name} must be a valid IPv4 address or fully-qualified hostname "
                "(example: vpn.example.com).",
            )
        abort(BAD_REQUEST, f"{field_name} must be a fully-qualified hostname (example: vpn.example.com).")
    return server_name


def parse_json_bool(payload: Dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in payload:
        return default
    value = payload.get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off"):
            return False
    abort(BAD_REQUEST, f"Invalid boolean value for '{key}'.")


def parse_non_empty_string(value: Any, field_name: str) -> str:
    candidate = str(value or "").strip()
    if not candidate:
        abort(BAD_REQUEST, f"{field_name} is required.")
    return candidate


def parse_optional_string(value: Any) -> str:
    return str(value or "").strip()


def parse_email_address(value: Any, field_name: str = "email") -> str:
    candidate = str(value or "").strip().lower()
    if not candidate:
        abort(BAD_REQUEST, f"{field_name} is required.")
    if not EMAIL_ADDRESS_PATTERN.fullmatch(candidate):
        abort(BAD_REQUEST, f"{field_name} must be a valid email address.")
    return candidate


def parse_string_list_value(value: Any, field_name: str) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = value.split(",")
    elif isinstance(value, list):
        values = value
    else:
        abort(BAD_REQUEST, f"{field_name} must be a list or comma-separated string.")
    normalized: List[str] = []
    for item in values:
        candidate = str(item or "").strip()
        if candidate:
            normalized.append(candidate)
    return normalized


def parse_ip_metadata(value: Any) -> List[str]:
    items = parse_string_list_value(value, "ips")
    for item in items:
        try:
            ipaddress.ip_address(item)
        except ValueError:
            abort(BAD_REQUEST, f"Invalid IP metadata entry: {item}")
    return items


def parse_tenant_status(value: Any) -> str:
    status = str(value or Tenant.STATUS_ACTIVE).strip().lower()
    if status not in Tenant.STATUSES:
        abort(BAD_REQUEST, "status must be active, suspended, or disabled.")
    return status


def parse_role_value(value: Any) -> str:
    role = str(value or User.ROLE_CLIENT).strip().lower()
    if role not in User.ROLES:
        abort(BAD_REQUEST, "Invalid role.")
    return role


def parse_expiry_hours(value: Any, default: int = Invitation.DEFAULT_EXPIRY_HOURS) -> int:
    if value in (None, ""):
        return default
    try:
        hours = int(value)
    except (TypeError, ValueError):
        abort(BAD_REQUEST, "expires_in_hours must be an integer.")
    if hours < 1 or hours > 24 * 30:
        abort(BAD_REQUEST, "expires_in_hours must be between 1 and 720.")
    return hours


def parse_boolean_value(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    candidate = str(value or "").strip().lower()
    if candidate in ("1", "true", "yes", "on", "y"):
        return True
    if candidate in ("0", "false", "no", "off", "n", ""):
        return False
    return default


def parse_integer_value(
    value: Any,
    field_name: str,
    *,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
    default: Optional[int] = None,
) -> int:
    if value in (None, ""):
        if default is not None:
            return default
        abort(BAD_REQUEST, f"{field_name} is required.")
    try:
        candidate = int(value)
    except (TypeError, ValueError):
        abort(BAD_REQUEST, f"{field_name} must be an integer.")
    if minimum is not None and candidate < minimum:
        abort(BAD_REQUEST, f"{field_name} must be greater than or equal to {minimum}.")
    if maximum is not None and candidate > maximum:
        abort(BAD_REQUEST, f"{field_name} must be less than or equal to {maximum}.")
    return candidate


def parse_string_or_list_lines(value: Any, field_name: str) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        items = value
    elif isinstance(value, str):
        items = [chunk for chunk in re.split(r"\r?\n", value) if chunk is not None]
    else:
        abort(BAD_REQUEST, f"{field_name} must be a list or string.")
    return [str(item or "").strip() for item in items if str(item or "").strip()]
