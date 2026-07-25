"""
GhostRoute — OSSEM Provider Mapping for AWS CloudTrail Logs
"""

PROVIDER_NAME = "cloudtrail"
LOG_TYPE = "cloudtrail"
SCHEMA_VERSION = "1.0.0"

FIELD_MAPPINGS = {
    "eventTime": "timestamp",
    "eventSource": "cloud.service",
    "eventName": "cloud.operation",
    "requestID": "event_id",
    "sourceIPAddress": "network.source_ip",
    "userIdentity.arn": "cloud.caller_identity",
    "userIdentity.userName": "user.name",
    "responseElements.assumedRoleUser.assumedRoleId": "cloud.resource_id",
}

TYPE_CONVERSIONS = {
    "event_code": "str",
}

DEFAULT_VALUES = {
    "cloud.provider": "aws",
    "event_code": "cloudtrail_api",
    "event_name": "Cloud API Call",
}

REQUIRED_FIELDS = ["timestamp", "cloud.service", "cloud.operation"]

ATTACK_MAPPINGS = {
    "cloudtrail_api": ("Cloud Service", "Cloud Service Access Policy Modification"),
}
