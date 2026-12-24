from mini_siem import AlertStore, Correlator, Event, normalize_event


def event(second, event_type, **kwargs):
    return Event(timestamp=float(second), source="test", event_type=event_type, **kwargs)


def test_normalization():
    normalized = normalize_event({
        "@timestamp": "2026-01-01T00:00:00Z",
        "event_type": "login_failed",
        "src_ip": "10.0.0.1",
        "dst_port": "22",
    })
    assert normalized.src_ip == "10.0.0.1"
    assert normalized.dst_port == 22


def test_brute_force_alert():
    correlator = Correlator({"brute_force_threshold": 3, "brute_force_window": 60})
    alerts = []
    for second in (1, 2, 3):
        alerts.extend(correlator.process(event(
            second, "login_failed", username="admin", src_ip="10.0.0.5"
        )))
    assert any(alert["rule_id"] == "AUTH-BRUTE-FORCE" for alert in alerts)


def test_port_scan_alert():
    correlator = Correlator({"port_scan_threshold": 3, "port_scan_window": 60})
    alerts = []
    for second, port in enumerate((80, 443, 8080), start=1):
        alerts.extend(correlator.process(event(
            second, "network_connection", src_ip="10.0.0.5", dst_ip="10.0.0.9", dst_port=port
        )))
    assert any(alert["rule_id"] == "NET-PORT-SCAN" for alert in alerts)


def test_port_scan_ports_are_scoped_to_destination():
    correlator = Correlator({"port_scan_threshold": 3, "port_scan_window": 60})
    alerts = []
    for second, (destination, port) in enumerate((
        ("10.0.0.9", 80),
        ("10.0.0.10", 443),
        ("10.0.0.11", 8080),
    ), start=1):
        alerts.extend(correlator.process(event(
            second, "network_connection", src_ip="10.0.0.5",
            dst_ip=destination, dst_port=port,
        )))
    assert not any(alert["rule_id"] == "NET-PORT-SCAN" for alert in alerts)


def test_success_after_failures_uses_configured_window():
    correlator = Correlator({"brute_force_window": 300, "post_failure_window": 10})
    correlator.process(event(
        1, "login_failed", username="admin", src_ip="10.0.0.5"
    ))
    expired = correlator.process(event(
        20, "login_success", username="admin", src_ip="10.0.0.5", status="success"
    ))
    assert not any(
        alert["rule_id"] == "AUTH-SUCCESS-AFTER-FAILURES" for alert in expired
    )

    correlator.process(event(
        21, "login_failed", username="admin", src_ip="10.0.0.5"
    ))
    current = correlator.process(event(
        25, "login_success", username="admin", src_ip="10.0.0.5", status="success"
    ))
    assert any(
        alert["rule_id"] == "AUTH-SUCCESS-AFTER-FAILURES" for alert in current
    )


def test_malware_network_correlation():
    correlator = Correlator({"malware_chain_window": 600})
    correlator.process(event(1, "malware_detected", host="workstation-01"))
    alerts = correlator.process(event(
        20, "network_connection", host="workstation-01", dst_ip="203.0.113.5"
    ))
    assert any(alert["rule_id"] == "MALWARE-NETWORK-CHAIN" for alert in alerts)
    assert all("block" not in str(alert).lower() for alert in alerts)

def test_alert_store_filters_by_severity(tmp_path):
    store = AlertStore(str(tmp_path / "siem.db"))
    try:
        store.save_alert({
            "fingerprint": "high-alert",
            "rule_id": "TEST-HIGH",
            "severity": "high",
            "title": "High alert",
            "evidence": {"source": "test"},
        })
        store.save_alert({
            "fingerprint": "low-alert",
            "rule_id": "TEST-LOW",
            "severity": "low",
            "title": "Low alert",
            "evidence": {"source": "test"},
        })

        alerts = store.recent_alerts(severity="HIGH", limit=1)

        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "TEST-HIGH"
    finally:
        store.close()



def test_future_dated_events_do_not_trigger_current_window():
    correlator = Correlator({"brute_force_threshold": 3, "brute_force_window": 60})
    correlator.process(event(100, "login_failed", src_ip="10.0.0.5"))
    correlator.process(event(101, "login_failed", src_ip="10.0.0.5"))
    alerts = correlator.process(event(50, "login_failed", src_ip="10.0.0.5"))
    assert not any(alert["rule_id"] == "AUTH-BRUTE-FORCE" for alert in alerts)


def test_normalize_event_rejects_invalid_destination_ports():
    import pytest
    from mini_siem import normalize_event

    for value in (-1, 0, 65536, 22.5, "not-a-port"):
        with pytest.raises(ValueError, match="Invalid destination port"):
            normalize_event({"timestamp": 1, "dst_port": value})


def test_normalize_event_accepts_valid_destination_port():
    from mini_siem import normalize_event

    assert normalize_event({"timestamp": 1, "dst_port": "443"}).dst_port == 443
