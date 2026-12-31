
from utils.database import (
    initialize_database,
    save_scan,
    get_history,
    get_statistics
)


def test_database_initialization(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(str(db_path))

    assert db_path.exists()


def test_save_and_retrieve_scan(tmp_path):
    db_path = str(tmp_path / "test.db")

    initialize_database(db_path)

    result = {
        "url": "https://example.com",
        "score": 20,
        "level": "Low Risk",
        "findings": ["No major warning signs detected."]
    }

    save_scan(result, "Test message", db_path)

    history = get_history(db_path=db_path)

    assert len(history) == 1
    assert history[0]["url"] == "https://example.com"
    assert history[0]["score"] == 20
    assert history[0]["message"] == "Test message"


def test_scan_statistics(tmp_path):
    db_path = str(tmp_path / "test.db")

    initialize_database(db_path)

    scans = [
        {
            "url": "https://example.com",
            "score": 10,
            "level": "Low Risk",
            "findings": []
        },
        {
            "url": "https://test.com",
            "score": 40,
            "level": "Moderate Risk",
            "findings": []
        },
        {
            "url": "https://suspicious.com",
            "score": 80,
            "level": "Very High Risk",
            "findings": []
        }
    ]

    for scan in scans:
        save_scan(scan, db_path=db_path)

    stats = get_statistics(db_path)

    assert stats["total_scans"] == 3
    assert stats["average_score"] == 43.3
    assert stats["low_risk_scans"] == 1
    assert stats["moderate_risk_scans"] == 1
    assert stats["high_risk_scans"] == 1


from utils.database import delete_scan, clear_history


def test_delete_individual_scan(tmp_path):
    db_path = str(tmp_path / "test.db")

    initialize_database(db_path)

    result = {
        "url": "https://example.com",
        "score": 20,
        "level": "Low Risk",
        "findings": []
    }

    scan_id = save_scan(result, db_path=db_path)

    assert delete_scan(scan_id, db_path) is True
    assert len(get_history(db_path=db_path)) == 0


def test_clear_all_history(tmp_path):
    db_path = str(tmp_path / "test.db")

    initialize_database(db_path)

    result = {
        "url": "https://example.com",
        "score": 20,
        "level": "Low Risk",
        "findings": []
    }

    save_scan(result, db_path=db_path)
    save_scan(result, db_path=db_path)

    clear_history(db_path)

    assert len(get_history(db_path=db_path)) == 0
