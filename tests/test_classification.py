from app.services.classification import classify


def test_classify_ssh():
    assert classify("ssh", None, "root") == "SSH login attempt"
    assert classify("ssh", None, None) == "SSH connection"


def test_classify_http_paths():
    assert classify("http", "/wp-login.php", None) == "WordPress probe"
    assert classify("http", "/.git/config", None) == "Secrets / config exposure"
    assert classify("http", "/phpmyadmin", None) == "Admin panel probe"
    assert classify("http", "/cgi-bin/luci", None) == "Router / IoT exploit"
    assert classify("http", "/shell", None) == "Web shell probe"
    assert classify("http", "/", None) == "Other HTTP probe"
    assert classify("http", None, None) == "Other HTTP probe"
