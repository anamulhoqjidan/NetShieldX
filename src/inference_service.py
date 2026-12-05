"""
IoT Sentinel - Week 3
Inference service.

Step 1 (this version): validate every incoming event BEFORE prediction.

A message is REJECTED (logged, never crashes the service) when:
- it is not valid JSON, or not a JSON object
- event_id or device_id is missing or empty
- "features" is missing or not a dictionary
- one of the 10 model features is missing
- a numeric feature is not a number (text, true/false, ...)
- a numeric value is impossible (negative bytes, port above 65535, ...)
- a categorical feature is not text

A message gets a WARNING (but is still accepted) when:
- a category was never seen in training (e.g. a new protocol);
  the model ignores it safely
- it contains extra fields the model does not use

A value of null / None is allowed: it means "missing" (Zeek's "-"),
and the model handles missing values the same way as in training.
"""

import json
import math


# The 10 model features, grouped by type
NUMERIC_RANGES = {
    # feature: (minimum, maximum)   None = no upper limit
    "id.orig_p": (0, 65535),
    "id.resp_p": (0, 65535),
    "duration": (0, None),
    "orig_bytes": (0, None),
    "resp_bytes": (0, None),
    "orig_pkts": (0, None),
    "resp_pkts": (0, None),
}

CATEGORICAL_FEATURES = ["proto", "service", "conn_state"]

FEATURES = list(NUMERIC_RANGES) + CATEGORICAL_FEATURES

# Categories seen in the training data
KNOWN_CATEGORIES = {
    "proto": {"icmp", "tcp", "udp"},
    "service": {"dhcp", "dns", "http", "irc", "ssh", "ssl"},
    "conn_state": {
        "OTH", "REJ", "RSTO", "RSTR", "RSTRH", "S0",
        "S1", "S2", "S3", "SF", "SH", "SHR",
    },
}


def _check_numeric(name, value, errors):
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(f"{name} must be a number, got {value!r}")
        return
    if math.isnan(value) or math.isinf(value):
        errors.append(f"{name} must be a finite number, got {value!r}")
        return
    low, high = NUMERIC_RANGES[name]
    if value < low:
        errors.append(f"{name} must be >= {low}, got {value}")
    if high is not None and value > high:
        errors.append(f"{name} must be <= {high}, got {value}")


def _check_categorical(name, value, errors, warnings):
    if value is None:
        return
    if not isinstance(value, str):
        errors.append(f"{name} must be text, got {value!r}")
        return
    if value not in KNOWN_CATEGORIES[name]:
        warnings.append(f"{name}={value!r} was not seen in training (ignored by the model)")


def validate_event(raw_message):
    """
    Check one incoming message.

    raw_message: bytes or str (the MQTT payload), or an already parsed dict.

    Returns a dictionary:
        {
            "valid": True / False,
            "event": the parsed event (or None if JSON was broken),
            "errors": [...],     reasons for rejection
            "warnings": [...],   accepted, but worth logging
        }
    """
    errors = []
    warnings = []

    # 1. Parse JSON
    if isinstance(raw_message, dict):
        event = raw_message
    else:
        try:
            if isinstance(raw_message, bytes):
                raw_message = raw_message.decode("utf-8")
            event = json.loads(raw_message)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as error:
            return {
                "valid": False,
                "event": None,
                "errors": [f"invalid JSON: {error}"],
                "warnings": [],
            }

    if not isinstance(event, dict):
        return {
            "valid": False,
            "event": None,
            "errors": ["message must be a JSON object"],
            "warnings": [],
        }

    # 2. Identity fields
    for key in ["event_id", "device_id"]:
        value = event.get(key)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{key} is missing or empty")

    # 3. Features dictionary
    features = event.get("features")
    if not isinstance(features, dict):
        errors.append("features is missing or not a dictionary")
        return {"valid": False, "event": event, "errors": errors, "warnings": warnings}

    # 4. Every model feature must be present (its value may be null)
    for name in FEATURES:
        if name not in features:
            errors.append(f"feature {name} is missing")

    # 5. Types and ranges
    for name in NUMERIC_RANGES:
        if name in features:
            _check_numeric(name, features[name], errors)

    for name in CATEGORICAL_FEATURES:
        if name in features:
            _check_categorical(name, features[name], errors, warnings)

    # 6. Extra fields are ignored, but noted
    extra = sorted(set(features) - set(FEATURES))
    if extra:
        warnings.append(f"extra features ignored: {extra}")

    return {
        "valid": not errors,
        "event": event,
        "errors": errors,
        "warnings": warnings,
    }
