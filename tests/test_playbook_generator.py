from generator.playbook_generator import generate_playbook


def test_generate_playbook_uses_mapped_steps():
    alert = {"threat_type": "suspicious_dns", "tier": "Tier 2", "source_ip": "10.0.0.9"}

    playbook = generate_playbook(alert)

    assert playbook["threat_type"] == "suspicious_dns"
    assert playbook["tier"] == "Tier 2"
    assert playbook["source_ip"] == "10.0.0.9"
    assert playbook["response_steps"][0] == "Check domain reputation"


def test_generate_playbook_falls_back_for_unknown_threat():
    alert = {"threat_type": "something_new", "tier": "Tier 1", "source_ip": "10.0.0.9"}

    playbook = generate_playbook(alert)

    assert playbook["response_steps"] == ["Investigate manually"]
