from app.engines.scoring import ScoreInputs, calculate_threat_score, risk_level


def test_score_bounds():
    low = calculate_threat_score(ScoreInputs(reputation=0, feed_count=0, confidence=0))
    high = calculate_threat_score(ScoreInputs(reputation=100, feed_count=5, confidence=100,
                                              historical_sightings=10, malware_associated=True))
    assert 0 <= low <= 100
    assert high == 100.0


def test_risk_levels():
    assert risk_level(10) == "Low"
    assert risk_level(40) == "Medium"
    assert risk_level(60) == "High"
    assert risk_level(90) == "Critical"


def test_malware_bump():
    base = calculate_threat_score(ScoreInputs(reputation=50, confidence=50))
    bumped = calculate_threat_score(ScoreInputs(reputation=50, confidence=50, malware_associated=True))
    assert bumped > base
