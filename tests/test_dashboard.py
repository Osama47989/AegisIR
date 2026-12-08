from pathlib import Path

from streamlit.testing.v1 import AppTest


ROOT = Path(__file__).resolve().parents[1]

DASHBOARD = ROOT / "dashboard" / "app.py"


def test_dashboard_exists():

    assert DASHBOARD.is_file()


def test_dashboard_syntax():

    source = DASHBOARD.read_text(
        encoding="utf-8-sig"
    )

    compile(
        source,
        str(DASHBOARD),
        "exec"
    )


def test_dashboard_loads():

    app = AppTest.from_file(
        str(DASHBOARD),
        default_timeout=30
    )

    app.run()

    assert len(app.exception) == 0


def test_dashboard_title():

    app = AppTest.from_file(
        str(DASHBOARD),
        default_timeout=30
    )

    app.run()

    assert any(
        "AegisIR" in title.value
        for title in app.title
    )