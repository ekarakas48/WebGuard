from app.services.scoring import calculate_security_score


def test_perfect_score():

    result = calculate_security_score([], [], [], [])

    assert result["score"] == 100
    assert result["grade"] == "A"


def test_high_severity():

    findings = [
        {"issue": "Test", "severity": "high"}
    ]

    result = calculate_security_score([], findings, [], [])

    assert result["score"] == 85
    assert result["grade"] == "B"


def test_multiple_findings():

    findings = [
        {"issue": "A", "severity": "high"},
        {"issue": "B", "severity": "medium"},
        {"issue": "C", "severity": "low"}
    ]

    result = calculate_security_score([], findings, [], [])

    assert result["score"] == 74
    assert result["grade"] == "C"


def test_score_never_negative():

    findings = [
        {"issue": f"Test {i}", "severity": "high"}
        for i in range(20)
    ]

    result = calculate_security_score([], findings, [], [])

    assert result["score"] == 0


def test_present_headers_not_penalized():

    headers = [
        {
            "header": "Content-Security-Policy",
            "status": "present"
        }
    ]

    result = calculate_security_score(headers, [], [], [])

    assert result["score"] == 100