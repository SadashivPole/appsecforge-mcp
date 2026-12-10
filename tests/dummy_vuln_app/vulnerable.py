# Intentionally vulnerable test application for AppSecForge-MCP Phase 0.
# Targets: TruffleHog (hardcoded secret) + Semgrep (SQL injection).

import sqlite3

# FAKE hardcoded AWS credentials (scanner target - NOT a real key)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# FAKE GitHub personal access token (scanner target - NOT a real token)
GITHUB_TOKEN = "ghp_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9g"


def get_user(username):
    # SQL injection: unsanitized string concatenation into a query.
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()


if __name__ == "__main__":
    get_user("admin")
