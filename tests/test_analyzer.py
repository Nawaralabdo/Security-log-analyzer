from analyzer import analyze_log


def test_total_entries():
    result = analyze_log("sample_logs.csv")
    assert result["total"] == 10


def test_failed_logins():
    result = analyze_log("sample_logs.csv")
    assert result["failed"] == 7


def test_alerts():
    result = analyze_log("sample_logs.csv")
    assert result["alerts"] == {"192.0.2.10": 5}

def test_no_alerts():
    result = analyze_log("tests/clean_logs.csv")
    assert result["alerts"] == {}    