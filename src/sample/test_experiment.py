"""Pytest unit tests for the SQL injection experiment.

These tests verify that the parameterized queries in ``experiment`` defeat
SQL injection: every attack payload must be rejected, while a legitimate
login must still succeed. Each test runs against a fresh, isolated temporary
database so the project's real ``my.db`` is never touched.
"""

# Standard library
import contextlib
import sqlite3

# 3rd party library
import pytest

# project library
import experiment


#----------------------------------------------------------------------------
@pytest.fixture
def db(tmp_path, monkeypatch):
    """Point the experiment at a fresh temp database and seed it.

    ``experiment`` reads the module-level ``DATABASE_NAME`` on every call, so
    monkeypatching it redirects all queries to an isolated file. We then run
    ``prepare_data`` to create the table and insert the sample users.
    """
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(experiment, "DATABASE_NAME", str(db_path))
    experiment.prepare_data()
    return str(db_path)


#----------------------------------------------------------------------------
# A collection of SQL injection payloads that previously bypassed the login.
# With parameterized queries, each of these must now be REJECTED.
INJECTION_CASES = [
    pytest.param(
        "Anuthida' OR '1'='1' --", "wrong_password",
        id="tautology-or-1=1-quoted",
    ),
    pytest.param(
        "Anuthida' OR 1=1 --", "wrong_password",
        id="tautology-or-1=1-plain",
    ),
    pytest.param(
        "Saeyang", "anything' OR '1'='1",
        id="injection-in-password-field",
    ),
    pytest.param(
        "nobody' UNION SELECT 'hacker', 'hacker' --", "irrelevant",
        id="union-select-forgery",
    ),
    pytest.param(
        "admin'; DROP TABLE Users; --", "x",
        id="stacked-drop-table",
    ),
]


#----------------------------------------------------------------------------
@pytest.mark.parametrize("username, password", INJECTION_CASES)
def test_injection_is_rejected(db, username, password):
    """No injection payload should authorize a login (safe version)."""
    authorized, _query, rows = experiment.attempt_login(username, password)
    assert authorized is False
    assert rows == []


#----------------------------------------------------------------------------
# Payloads that are KNOWN to bypass the vulnerable, string-concatenated login.
# These document the vulnerability the parameterized version fixes.
BYPASS_CASES = [
    pytest.param(
        "Anuthida' OR '1'='1' --", "wrong_password",
        id="tautology-or-1=1-quoted",
    ),
    pytest.param(
        "Anuthida' OR 1=1 --", "wrong_password",
        id="tautology-or-1=1-plain",
    ),
    pytest.param(
        "Saeyang", "anything' OR '1'='1",
        id="injection-in-password-field",
    ),
    pytest.param(
        "nobody' UNION SELECT 'hacker', 'hacker' --", "irrelevant",
        id="union-select-forgery",
    ),
]


#----------------------------------------------------------------------------
@pytest.mark.parametrize("username, password", BYPASS_CASES)
def test_vulnerable_login_is_bypassed(db, username, password):
    """The vulnerable login MUST be bypassed -- this proves the demo works.

    If this ever starts failing, the vulnerable demo is no longer vulnerable
    and the before/after comparison would be meaningless.
    """
    authorized, _query, rows = experiment.attempt_login_vulnerable(username, password)
    assert authorized is True
    assert rows != []


#----------------------------------------------------------------------------
@pytest.mark.parametrize("username, password", BYPASS_CASES)
def test_safe_blocks_what_vulnerable_allows(db, username, password):
    """Same payload: bypasses the vulnerable login, blocked by the safe one."""
    vuln_ok, _vq, _vr = experiment.attempt_login_vulnerable(username, password)
    safe_ok, _sq, _sr = experiment.attempt_login(username, password)
    assert vuln_ok is True
    assert safe_ok is False


#----------------------------------------------------------------------------
@pytest.mark.parametrize(
    "username, password",
    [
        ("Anuthida", "12345"),
        ("Saeyang", "456789"),
    ],
)
def test_valid_login_succeeds(db, username, password):
    """Correct credentials must still authorize the user."""
    authorized, _query, rows = experiment.attempt_login(username, password)
    assert authorized is True
    assert rows == [(username, password)]


#----------------------------------------------------------------------------
def test_wrong_password_is_rejected(db):
    """A real username with the wrong password must be rejected."""
    authorized, _query, rows = experiment.attempt_login("Anuthida", "nope")
    assert authorized is False
    assert rows == []


#----------------------------------------------------------------------------
def test_attempt_login_uses_parameterized_query(db):
    """The query string must use placeholders, not interpolated input."""
    _authorized, query, _rows = experiment.attempt_login("Anuthida", "12345")
    assert "?" in query
    # The literal user input must never appear inside the SQL text itself.
    assert "Anuthida" not in query
    assert "12345" not in query


#----------------------------------------------------------------------------
def test_injection_does_not_damage_database(db):
    """A stacked 'DROP TABLE' payload must leave the table and data intact."""
    experiment.attempt_login("admin'; DROP TABLE Users; --", "x")

    with contextlib.closing(sqlite3.connect(db)) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM Users ORDER BY username")
        usernames = [row[0] for row in cursor.fetchall()]

    # ORDER BY username sorts by Unicode code point: 'A' (65) < 's' (115).
    assert usernames == ["Anuthida", "Saeyang"]


#----------------------------------------------------------------------------
def test_run_injection_tests_all_pass(db, capsys):
    """The built-in demo suite must report PASS for every case, no FAIL.

    Each of the 5 tests prints two verdicts (vulnerable + safe), so a fully
    passing run shows 10 PASS and no FAIL.
    """
    experiment.run_injection_tests()
    output = capsys.readouterr().out
    assert "FAIL" not in output
    assert output.count("PASS") == 10


#----------------------------------------------------------------------------
def test_login_success_flow(db, capsys, monkeypatch):
    """The interactive login logs in when given correct credentials."""
    answers = iter(["Anuthida", "12345"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    experiment.login()

    output = capsys.readouterr().out
    assert "You are logged in." in output


#----------------------------------------------------------------------------
def test_login_rejects_injection(db, capsys, monkeypatch):
    """The interactive login rejects an injection payload."""
    answers = iter(["Anuthida' OR '1'='1' --", "whatever"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    experiment.login()

    output = capsys.readouterr().out
    assert "You are not authorized." in output


#----------------------------------------------------------------------------
def test_prepare_data_is_idempotent(tmp_path, monkeypatch):
    """Running prepare_data twice must not duplicate the seed users."""
    db_path = tmp_path / "idempotent.db"
    monkeypatch.setattr(experiment, "DATABASE_NAME", str(db_path))

    experiment.prepare_data()
    experiment.prepare_data()

    with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM Users")
        count = cursor.fetchone()[0]

    assert count == len(experiment.Users)
