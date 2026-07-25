"""
Unit tests for DeepUniversalAdapter supporting all log file formats.
"""

from ghostroute.adapters.deep_parser import DeepUniversalAdapter


def test_parse_json_logs() -> None:
    adapter = DeepUniversalAdapter()
    raw_json = '{"eventTime": "2026-07-20T03:40:00Z", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.10", "eventName": "ProcessCreate"}'

    evt = adapter.parse_record(raw_json, line_no=1, source_type="aws_cloudtrail")
    assert evt is not None
    assert evt.src_entity == "10.0.0.5"
    assert evt.dst_entity == "10.0.0.10"
    assert evt.source_type == "aws_cloudtrail"


def test_parse_key_value_logs() -> None:
    adapter = DeepUniversalAdapter()
    raw_kv = 'date="2026-07-20" time="03:40:00" src_ip="192.168.1.50" dst_ip="192.168.1.1" action="deny"'

    evt = adapter.parse_record(raw_kv, line_no=2, source_type="fortinet_kv")
    assert evt is not None
    assert evt.src_entity == "192.168.1.50"
    assert evt.dst_entity == "192.168.1.1"


def test_parse_delimited_logs() -> None:
    adapter = DeepUniversalAdapter()
    raw_csv = "2026-07-20T03:40:00Z,Logon,172.16.0.4,172.16.0.1"

    evt = adapter.parse_record(raw_csv, line_no=3, source_type="zeek_csv")
    assert evt is not None
    assert evt.src_entity == "172.16.0.4"
    assert evt.dst_entity == "172.16.0.1"


def test_parse_nested_json_files(tmp_path) -> None:
    adapter = DeepUniversalAdapter()
    nested_json = {
        "messageType": "DATA_MESSAGE",
        "logEvents": [
            {
                "id": "1",
                "timestamp": 1721447000000,
                "message": '{"eventTime":"2026-07-20T03:40:00Z","src_ip":"192.168.1.10","dst_ip":"192.168.1.20","eventName":"ConsoleLogin"}'
            }
        ]
    }
    import json
    f = tmp_path / "cloudwatch_log.json"
    f.write_text(json.dumps(nested_json))

    events = list(adapter.parse(f, source_type="cloudwatch"))
    assert len(events) == 1
    assert events[0].src_entity == "192.168.1.10"
    assert events[0].dst_entity == "192.168.1.20"

