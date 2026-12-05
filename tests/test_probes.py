import pytest

from netlog_collector.probes import SECRET_CATEGORIES, classify


@pytest.mark.parametrize("path,expected", [
    ("/.env", "env-file"),
    ("/.env.email", "env-file"),
    ("/app/.ENV.yaml", "env-file"),
    ("/.env.bak", "env-file"),
    ("/.git/config", "vcs"),
    ("/.svn/entries", "vcs"),
    ("/aws_credentials.ini", "cloud-credentials"),
    ("/.aws/credentials", "cloud-credentials"),
    ("/id_rsa", "keys"),
    ("/server.pem", "keys"),
    ("/.ssh/authorized_keys", "keys"),
    ("/dbdump.sql", "db-dump"),
    ("/db.zip", "db-dump"),
    ("/backup.sql.gz", "db-dump"),
    ("/wp-config.php", "config"),
    ("/wp-config.php.save", "config"),
    ("/config.json", "config"),
    ("/.htpasswd", "config"),
    ("/index.php.bak", "backup"),
    ("/www.zip", "backup"),
    ("/logs/error.log", "logs"),
    ("/errors.log", "logs"),
    ("/../../etc/passwd", "system"),
    ("/%2e%2e/%2e%2e/etc/passwd", "system"),
    ("/%252e%252e/etc/passwd", "system"),
    ("/phpmyadmin/", "admin-probe"),
    ("/wp-login.php", "admin-probe"),
])
def test_probe_paths_get_a_category(path, expected):
    assert classify(path) == expected


@pytest.mark.parametrize("path", [
    "/", "/login", "/static/app.js", "/manifest.json", "/config/integrations",
    "/api/webhook/0123456789abcdef01", "/api/error_log", "/api/backup/download/abc123",
    "/api/logs/frigate", "", None,
])
def test_ordinary_paths_get_no_category(path):
    assert classify(path) is None


def test_admin_probes_are_not_secret_bearing():
    assert "admin-probe" not in SECRET_CATEGORIES
    assert {"env-file", "vcs", "cloud-credentials", "keys", "db-dump", "config", "backup", "logs",
            "system"} <= SECRET_CATEGORIES
