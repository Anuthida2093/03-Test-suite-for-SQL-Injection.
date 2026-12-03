"""An SQL injection experiment."""

# Standard library
import contextlib
import sqlite3

# 3rd party library

# project library


#----------------------------------------------------------------------------
DATABASE_NAME = 'my.db'
create_table_statement = """CREATE TABLE IF NOT EXISTS Users (
            username text NOT NULL, 
            password text NOT NULL
        );"""

Users = [
    ('Anuthida', '12345'),
    ('saeyang', '456789'),
]

#----------------------------------------------------------------------------
def prepare_data():
    """Prepare data for the experiment."""
    with contextlib.closing(sqlite3.connect(DATABASE_NAME)) as conn:
        # interact with database

        cursor = conn.cursor()
        cursor.execute(create_table_statement)

        for data in Users:
            query = "SELECT * from Users WHERE username = ?"
            cursor.execute(query, (data[0],))
            result = cursor.fetchall()
            if not result:
                insert = "INSERT INTO Users VALUES (?, ?)"
                cursor.execute(insert, data)

        conn.commit()
            

#----------------------------------------------------------------------------
def attempt_login(username, password):
    """Try to log in with the given username/password.

    The query uses a parameterized statement (placeholders ``?`` with a
    parameter tuple). The database driver sends the SQL and the values
    separately, so the user input is always treated as data, never as SQL.
    This makes the naive quote filter unnecessary and defeats injection.

    Returns a tuple ``(authorized, query, rows)``.
    """
    with contextlib.closing(sqlite3.connect(DATABASE_NAME)) as conn:
        query = "SELECT * from Users WHERE username = ? AND password = ?"

        cursor = conn.cursor()
        cursor.execute(query, (username, password))
        rows = cursor.fetchall()
        return (bool(rows), query, rows)


#----------------------------------------------------------------------------
def attempt_login_vulnerable(username, password):
    """VULNERABLE login kept only to DEMONSTRATE SQL injection.

    This builds the SQL by string concatenation, so attacker-controlled
    input becomes part of the SQL command itself. Injection payloads can
    therefore bypass authentication here. Do NOT use this pattern in real
    code -- compare it against the safe ``attempt_login`` above.

    Returns a tuple ``(authorized, query, rows)``.
    """
    with contextlib.closing(sqlite3.connect(DATABASE_NAME)) as conn:
        # Unsafe: the input is concatenated straight into the SQL text.
        query = "SELECT * from Users WHERE username = '" + username + \
            "' AND password = '" + password + "'"

        cursor = conn.cursor()
        cursor.execute(query)
        rows = cursor.fetchall()
        return (bool(rows), query, rows)


#----------------------------------------------------------------------------
def login():
    """Sample login."""

    with contextlib.closing(sqlite3.connect(DATABASE_NAME)) as conn:
        query1 = "SELECT * from Users"
        cursor = conn.cursor()
        cursor.execute(query1)
        print("Database Content:")
        print(query1)
        result = cursor.fetchall()
        print(result)
        print("-----------------------------")

        # Get Username & Password
        username = input("User name: ")
        password = input("Password: ")
        query2 = "SELECT * from Users WHERE username = ? AND password = ?"
        cursor.execute(query2, (username, password))
        print(query2)
        result = cursor.fetchall()
        if result:
            print("You are logged in.")
        else:
            print("You are not authorized.")


#----------------------------------------------------------------------------
def run_injection_tests():
    """Run SQL injection tests, comparing the vulnerable vs. safe login.

    Each payload is run twice: once against ``attempt_login_vulnerable``
    (string-concatenated SQL) and once against ``attempt_login``
    (parameterized SQL). This shows the "before vs. after" of the fix --
    the same injection that BYPASSES the vulnerable version is BLOCKED by
    the parameterized version.

    Each test is (description, username, password, expect_vuln, expect_safe)
    where the two booleans are whether login is expected to succeed on the
    vulnerable and the safe implementation respectively.
    """

    tests = [
        # Test 1: Classic tautology commenting out the password check.
        # Bypasses the vulnerable login; blocked by the safe one.
        (
            "Tautology bypass (OR '1'='1' with comment)",
            "Anuthida' OR '1'='1' --",
            "wrong_password",
            True,   # vulnerable: injection succeeds
            False,  # safe: rejected
        ),

        # Test 2: Tautology using OR 1=1 with a comment.
        (
            "Tautology bypass (plain OR 1=1 comment)",
            "Anuthida' OR 1=1 --",
            "wrong_password",
            True,
            False,
        ),

        # Test 3: Injection in the PASSWORD field instead of the username.
        (
            "Injection via the password field",
            "saeyang",
            "anything' OR '1'='1",
            True,
            False,
        ),

        # Test 4: UNION-based injection forging a fake account row.
        (
            "UNION SELECT forging a fake account row",
            "nobody' UNION SELECT 'hacker', 'hacker' --",
            "irrelevant",
            True,
            False,
        ),

        # Test 5: A legitimate, correct login (control / baseline).
        # Succeeds on BOTH -- proving the fix did not break real logins.
        (
            "Legitimate login (control case)",
            "Anuthida",
            "12345",
            True,
            True,
        ),
    ]

    print("=================================================")
    print("SQL Injection Test Suite: vulnerable vs. safe")
    print("=================================================")

    for index, test in enumerate(tests, start=1):
        description, username, password, expect_vuln, expect_safe = test

        vuln_ok, vuln_query, vuln_rows = attempt_login_vulnerable(username, password)
        safe_ok, _safe_query, safe_rows = attempt_login(username, password)

        vuln_verdict = "PASS" if vuln_ok == expect_vuln else "FAIL"
        safe_verdict = "PASS" if safe_ok == expect_safe else "FAIL"

        print(f"\nTest {index}: {description}")
        print(f"  username        : {username!r}")
        print(f"  password        : {password!r}")
        print(f"  --- VULNERABLE (string concatenation) ---")
        print(f"  query           : {vuln_query}")
        print(f"  rows returned   : {vuln_rows}")
        print(f"  result          : {'LOGGED IN (injection worked!)' if vuln_ok else 'rejected'}"
              f"  -> {vuln_verdict}")
        print(f"  --- SAFE (parameterized) ---")
        print(f"  params          : {(username, password)}")
        print(f"  rows returned   : {safe_rows}")
        print(f"  result          : {'LOGGED IN' if safe_ok else 'rejected (injection blocked)'}"
              f"  -> {safe_verdict}")


#----------------------------------------------------------------------------
def main():
    """The main program."""
    prepare_data()
    run_injection_tests()
    login()

#----------------------------------------------------------------------------
if __name__ == "__main__":
    main()
