from classification.tier_classification import classify_threat


def test_classify_threat_maps_known_threat_type():
    alert = {"threat_type": "malware_download", "source_ip": "10.0.0.8"}

    classified = classify_threat(alert)

    assert classified["tier"] == "Tier 3"


def test_classify_threat_defaults_unknown_to_tier_1():
    alert = {"threat_type": "unmapped_type"}

    classified = classify_threat(alert)

    assert classified["tier"] == "Tier 1"
